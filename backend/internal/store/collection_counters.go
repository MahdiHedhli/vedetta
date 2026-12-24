package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// maxCollectionCounter saturates every total at the largest integer JSON clients
// can represent exactly. It also keeps SQLite from promoting an overflowing sum
// to a floating-point value that could no longer be read back as an integer.
const maxCollectionCounter = int64(1)<<53 - 1

// ErrCollectionCounterImbalance reports accounting in which some received record
// was not given exactly one disposition.
var ErrCollectionCounterImbalance = errors.New("collection counters do not sum to received")

// ensureCollectionCounterSchema mirrors migration 031 for binary-only installs
// and repairs databases that previously started without the migration files.
func (db *DB) ensureCollectionCounterSchema() error {
	if _, err := db.Exec(collectionCountersDDL); err != nil {
		return fmt.Errorf("ensure collection counter schema: %w", err)
	}
	return nil
}

// collectionCountersDDL must stay in lockstep with migration 031.
const collectionCountersDDL = `CREATE TABLE IF NOT EXISTS collection_source_counters (
    source_id             TEXT PRIMARY KEY,
    received_total        INTEGER NOT NULL DEFAULT 0,
    inserted_total        INTEGER NOT NULL DEFAULT 0,
    duplicate_total       INTEGER NOT NULL DEFAULT 0,
    rejected_total        INTEGER NOT NULL DEFAULT 0,
    merged_total          INTEGER NOT NULL DEFAULT 0,
    failed_total          INTEGER NOT NULL DEFAULT 0,
    truncated_total       INTEGER NOT NULL DEFAULT 0,
    source_dropped_total  INTEGER NOT NULL DEFAULT 0,
    capture_dropped_total INTEGER NOT NULL DEFAULT 0,
    source_epoch          TEXT NOT NULL DEFAULT '',
    source_dropped_seen   INTEGER NOT NULL DEFAULT 0,
    capture_dropped_seen  INTEGER NOT NULL DEFAULT 0,
    previous_epoch                TEXT NOT NULL DEFAULT '',
    previous_source_dropped_seen  INTEGER NOT NULL DEFAULT 0,
    previous_capture_dropped_seen INTEGER NOT NULL DEFAULT 0,
    last_reject_reason    TEXT NOT NULL DEFAULT '',
    updated_at            TIMESTAMP NOT NULL
)`

// CollectionCounters are a source's cumulative totals.
type CollectionCounters struct {
	Received         int64  `json:"received"`
	Inserted         int64  `json:"inserted"`
	Duplicates       int64  `json:"duplicates"`
	Rejected         int64  `json:"rejected"`
	Merged           int64  `json:"merged"`
	Failed           int64  `json:"failed"`
	Truncated        int64  `json:"truncated"`
	SourceDropped    int64  `json:"source_dropped"`
	CaptureDropped   int64  `json:"capture_dropped"`
	LastRejectReason string `json:"last_reject_reason"`
}

// CollectionCounterDelta is the accounting of one delivery. Every received
// record belongs to exactly one of Inserted, Duplicates, Rejected, Merged, and
// Failed; Truncated only annotates.
type CollectionCounterDelta struct {
	Received, Inserted, Duplicates, Rejected, Merged, Failed, Truncated int64
	// LastRejectReason replaces the stored reason only when it is not empty.
	LastRejectReason string
}

// CollectionDropReport carries a source's own loss totals since Epoch began.
type CollectionDropReport struct {
	Epoch          string
	SourceDropped  int64
	CaptureDropped int64
}

// AddCollectionCounters adds one delivery to a source's totals. It is a single
// statement, so concurrent deliveries for one source cannot lose an update.
func (db *DB) AddCollectionCounters(ctx context.Context, sourceID string, delta CollectionCounterDelta, at time.Time) error {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return errors.New("add collection counters: source id is required")
	}
	values := []int64{delta.Received, delta.Inserted, delta.Duplicates, delta.Rejected, delta.Merged, delta.Failed, delta.Truncated}
	for _, value := range values {
		if value < 0 || value > maxCollectionCounter {
			return fmt.Errorf("add collection counters for %s: value %d is out of range", sourceID, value)
		}
	}
	if delta.Received != delta.Inserted+delta.Duplicates+delta.Rejected+delta.Merged+delta.Failed {
		return fmt.Errorf("%w: %s %+v", ErrCollectionCounterImbalance, sourceID, delta)
	}
	const limit = maxCollectionCounter
	_, err := db.ExecContext(ctx, `
		INSERT INTO collection_source_counters
			(source_id, received_total, inserted_total, duplicate_total, rejected_total,
			 merged_total, failed_total, truncated_total, last_reject_reason, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source_id) DO UPDATE SET
			received_total  = MIN(received_total  + excluded.received_total, ?),
			inserted_total  = MIN(inserted_total  + excluded.inserted_total, ?),
			duplicate_total = MIN(duplicate_total + excluded.duplicate_total, ?),
			rejected_total  = MIN(rejected_total  + excluded.rejected_total, ?),
			merged_total    = MIN(merged_total    + excluded.merged_total, ?),
			failed_total    = MIN(failed_total    + excluded.failed_total, ?),
			truncated_total = MIN(truncated_total + excluded.truncated_total, ?),
			last_reject_reason = CASE WHEN excluded.last_reject_reason <> ''
				THEN excluded.last_reject_reason ELSE last_reject_reason END,
			updated_at = excluded.updated_at`,
		sourceID, delta.Received, delta.Inserted, delta.Duplicates, delta.Rejected,
		delta.Merged, delta.Failed, delta.Truncated, delta.LastRejectReason, healthTime(at),
		limit, limit, limit, limit, limit, limit, limit)
	if err != nil {
		return fmt.Errorf("add collection counters for %s: %w", sourceID, err)
	}
	return nil
}

// ApplyCollectionDropReport folds a source's own loss totals into its counters.
// Within one epoch only growth is added; a new epoch starts again from zero, so
// its whole value is new. A lower value in the same epoch is a stale report and
// leaves both the total and the baseline alone. The last two epochs are remembered,
// so reports may alternate between them without counting a loss twice.
func (db *DB) ApplyCollectionDropReport(ctx context.Context, sourceID string, report CollectionDropReport, at time.Time) error {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" || report.Epoch == "" {
		return errors.New("apply collection drop report: source id and epoch are required")
	}
	if report.SourceDropped < 0 || report.SourceDropped > maxCollectionCounter ||
		report.CaptureDropped < 0 || report.CaptureDropped > maxCollectionCounter {
		return fmt.Errorf("apply collection drop report for %s: value is out of range", sourceID)
	}
	// baseline is what was already counted for the reported epoch.
	baseline := func(column string) string {
		return `CASE excluded.source_epoch WHEN source_epoch THEN ` + column +
			` WHEN previous_epoch THEN previous_` + column + ` ELSE 0 END`
	}
	// The current epoch becomes the previous one when the report is for another.
	previous := func(column, kept string) string {
		return `CASE excluded.source_epoch WHEN source_epoch THEN ` + kept + ` ELSE ` + column + ` END`
	}
	// Every right-hand side reads the row as it was before this statement.
	_, err := db.ExecContext(ctx, `
		INSERT INTO collection_source_counters
			(source_id, source_dropped_total, capture_dropped_total, source_epoch,
			 source_dropped_seen, capture_dropped_seen, updated_at)
		VALUES (?1, ?2, ?3, ?4, ?2, ?3, ?5)
		ON CONFLICT(source_id) DO UPDATE SET
			source_dropped_total = MIN(source_dropped_total +
				MAX(excluded.source_dropped_seen - `+baseline("source_dropped_seen")+`, 0), ?6),
			capture_dropped_total = MIN(capture_dropped_total +
				MAX(excluded.capture_dropped_seen - `+baseline("capture_dropped_seen")+`, 0), ?6),
			source_dropped_seen = MAX(excluded.source_dropped_seen, `+baseline("source_dropped_seen")+`),
			capture_dropped_seen = MAX(excluded.capture_dropped_seen, `+baseline("capture_dropped_seen")+`),
			previous_source_dropped_seen = `+previous("source_dropped_seen", "previous_source_dropped_seen")+`,
			previous_capture_dropped_seen = `+previous("capture_dropped_seen", "previous_capture_dropped_seen")+`,
			previous_epoch = `+previous("source_epoch", "previous_epoch")+`,
			source_epoch = excluded.source_epoch,
			updated_at = excluded.updated_at`,
		sourceID, report.SourceDropped, report.CaptureDropped, report.Epoch, healthTime(at), maxCollectionCounter)
	if err != nil {
		return fmt.Errorf("apply collection drop report for %s: %w", sourceID, err)
	}
	return nil
}

// ListCollectionCounters returns the totals of every source counted so far.
func (db *DB) ListCollectionCounters(ctx context.Context) (map[string]CollectionCounters, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT source_id, received_total, inserted_total, duplicate_total, rejected_total,
		       merged_total, failed_total, truncated_total, source_dropped_total,
		       capture_dropped_total, last_reject_reason
		FROM collection_source_counters`)
	if err != nil {
		return nil, fmt.Errorf("list collection counters: %w", err)
	}
	defer rows.Close()
	out := map[string]CollectionCounters{}
	for rows.Next() {
		var sourceID string
		var counters CollectionCounters
		if err := rows.Scan(&sourceID, &counters.Received, &counters.Inserted, &counters.Duplicates,
			&counters.Rejected, &counters.Merged, &counters.Failed, &counters.Truncated,
			&counters.SourceDropped, &counters.CaptureDropped, &counters.LastRejectReason); err != nil {
			return nil, fmt.Errorf("scan collection counters: %w", err)
		}
		out[sourceID] = counters
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list collection counters: %w", err)
	}
	return out, nil
}
