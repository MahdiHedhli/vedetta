package store

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func openCounterDB(t *testing.T, migrated bool) *DB {
	t.Helper()
	if migrated {
		t.Setenv("VEDETTA_MIGRATIONS_DIR", findMigrationsDir(t))
	}
	db, err := Open(filepath.Join(t.TempDir(), "counters.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestCollectionCountersAccumulateAndSaturate(t *testing.T) {
	db := openCounterDB(t, true)
	ctx, now := context.Background(), time.Now().UTC()
	add := func(delta CollectionCounterDelta) {
		t.Helper()
		if err := db.AddCollectionCounters(ctx, "collector", delta, now); err != nil {
			t.Fatal(err)
		}
	}
	add(CollectionCounterDelta{Received: 5, Inserted: 1, Duplicates: 1, Rejected: 1, Merged: 1, Failed: 1, Truncated: 1, LastRejectReason: "field_too_long"})
	add(CollectionCounterDelta{Received: 2, Inserted: 2})
	got, err := db.ListCollectionCounters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := CollectionCounters{Received: 7, Inserted: 3, Duplicates: 1, Rejected: 1, Merged: 1, Failed: 1, Truncated: 1, LastRejectReason: "field_too_long"}
	if len(got) != 1 || got["collector"] != want {
		t.Fatalf("counters = %+v, want %+v", got, want)
	}

	add(CollectionCounterDelta{Received: maxCollectionCounter, Inserted: maxCollectionCounter})
	add(CollectionCounterDelta{Received: maxCollectionCounter, Inserted: maxCollectionCounter})
	got, err = db.ListCollectionCounters(ctx)
	if err != nil {
		t.Fatalf("totals overflowed out of the integer range: %v", err)
	}
	if got["collector"].Received != maxCollectionCounter || got["collector"].Inserted != maxCollectionCounter {
		t.Fatalf("totals did not saturate: %+v", got["collector"])
	}
}

func TestCollectionCountersSurviveReopen(t *testing.T) {
	t.Setenv("VEDETTA_MIGRATIONS_DIR", findMigrationsDir(t))
	path := filepath.Join(t.TempDir(), "reopen.db")
	ctx := context.Background()
	for round := int64(1); round <= 2; round++ {
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddCollectionCounters(ctx, "collector", CollectionCounterDelta{Received: 2, Inserted: 1, Rejected: 1}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		// The same report after a Core restart is still not new loss.
		if err := db.ApplyCollectionDropReport(ctx, "collector", CollectionDropReport{Epoch: "e", SourceDropped: 5}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		got, err := db.ListCollectionCounters(ctx)
		if want := (CollectionCounters{Received: 2 * round, Inserted: round, Rejected: round, SourceDropped: 5}); err != nil || got["collector"] != want {
			t.Fatalf("round %d: counters = %+v err=%v, want %+v", round, got["collector"], err, want)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// A heartbeat that arrives after the sensor restarted, or two processes that share an
// identity, make reports alternate between two epochs. Each loss still counts once.
func TestDropReportsMayAlternateBetweenTwoEpochs(t *testing.T) {
	db := openCounterDB(t, true)
	for i, step := range []struct {
		epoch                       string
		source, capture             int64
		wantSource, wantCaptureLoss int64
	}{
		{"a", 100, 10, 100, 10},
		{"b", 1, 2, 101, 12},
		{"a", 100, 10, 101, 12}, // late, nothing new
		{"b", 1, 2, 101, 12},
		{"a", 105, 11, 106, 13},
		{"b", 2, 2, 107, 13},
		{"a", 90, 0, 107, 13}, // lower values are stale here too
		{"a", 106, 11, 108, 13},
		{"c", 5, 5, 113, 18}, // replaces b, the older of the two
		{"a", 106, 11, 113, 18},
		{"c", 6, 5, 114, 18},
	} {
		if err := db.ApplyCollectionDropReport(t.Context(), "sensor:a", CollectionDropReport{Epoch: step.epoch, SourceDropped: step.source, CaptureDropped: step.capture}, time.Time{}); err != nil {
			t.Fatal(err)
		}
		all, err := db.ListCollectionCounters(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := all["sensor:a"]; got.SourceDropped != step.wantSource || got.CaptureDropped != step.wantCaptureLoss {
			t.Fatalf("step %d (%s): dropped %d/%d, want %d/%d", i, step.epoch, got.SourceDropped, got.CaptureDropped, step.wantSource, step.wantCaptureLoss)
		}
	}
}

func TestCollectionCountersRefuseInvalidInput(t *testing.T) {
	db := openCounterDB(t, true)
	ctx := context.Background()
	if err := db.AddCollectionCounters(ctx, "collector", CollectionCounterDelta{Received: 2, Inserted: 1}, time.Time{}); !errors.Is(err, ErrCollectionCounterImbalance) {
		t.Errorf("an unaccounted record was accepted: %v", err)
	}
	if err := db.AddCollectionCounters(ctx, "collector", CollectionCounterDelta{Inserted: -1, Failed: 1}, time.Time{}); err == nil {
		t.Error("a negative count was accepted")
	}
	if err := db.AddCollectionCounters(ctx, " ", CollectionCounterDelta{}, time.Time{}); err == nil {
		t.Error("an empty source id was accepted")
	}
	if err := db.ApplyCollectionDropReport(ctx, "sensor:a", CollectionDropReport{Epoch: "e", SourceDropped: -1}, time.Time{}); err == nil {
		t.Error("a negative drop total was accepted")
	}
	if err := db.ApplyCollectionDropReport(ctx, "sensor:a", CollectionDropReport{}, time.Time{}); err == nil {
		t.Error("a report without an epoch was accepted")
	}
	if got, err := db.ListCollectionCounters(ctx); err != nil || len(got) != 0 {
		t.Fatalf("refused input left rows: %+v err=%v", got, err)
	}
}

func TestCollectionCountersConcurrentWritersLoseNothing(t *testing.T) {
	db := openCounterDB(t, true)
	const workers, rounds = 8, 10
	var wg sync.WaitGroup
	errs := make(chan error, workers*rounds*2)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range rounds {
				errs <- db.AddCollectionCounters(context.Background(), "sensor:a", CollectionCounterDelta{Received: 1, Inserted: 1}, time.Time{})
				errs <- db.ApplyCollectionDropReport(context.Background(), "sensor:a", CollectionDropReport{Epoch: "e", SourceDropped: int64(i + 1)}, time.Time{})
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, err := db.ListCollectionCounters(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c := got["sensor:a"]; c.Received != workers*rounds || c.SourceDropped != rounds {
		t.Fatalf("counters = %+v, want received %d and source_dropped %d", c, workers*rounds, rounds)
	}
}

// The embedded schema used without migration files must match migration 031.
func TestCollectionCountersSchemaParity(t *testing.T) {
	columns := func(db *DB) string {
		t.Helper()
		rows, err := db.Query(`SELECT name || ':' || type || ':' || "notnull" || ':' || COALESCE(dflt_value, 'none') || ':' || pk
			FROM pragma_table_info('collection_source_counters') ORDER BY cid`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var column string
			if err := rows.Scan(&column); err != nil {
				t.Fatal(err)
			}
			out = append(out, column)
		}
		return strings.Join(out, "\n")
	}
	embedded := openCounterDB(t, false)
	if _, err := embedded.ListCollectionCounters(context.Background()); err != nil {
		t.Fatalf("first use without migration files: %v", err)
	}
	migrated := openCounterDB(t, true)
	if got, want := columns(embedded), columns(migrated); want == "" || got != want {
		t.Fatalf("embedded schema:\n%s\nmigration 031:\n%s", got, want)
	}
}

// Open must leave the table in place on both paths, like every other table the
// binary owns, so that no reader or writer has to create it.
func TestCollectionCountersTableExistsAfterOpen(t *testing.T) {
	exists := func(db *DB) bool {
		t.Helper()
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='collection_source_counters'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count == 1
	}
	t.Run("without migration files", func(t *testing.T) {
		if !exists(openCounterDB(t, false)) {
			t.Fatal("the embedded schema has no counters table")
		}
	})
	t.Run("missing from an older database", func(t *testing.T) {
		t.Setenv("VEDETTA_MIGRATIONS_DIR", findMigrationsDir(t))
		path := filepath.Join(t.TempDir(), "older.db")
		db, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`DROP TABLE collection_source_counters`); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if db, err = Open(path); err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if !exists(db) {
			t.Fatal("reopening did not restore the counters table")
		}
	})
}
