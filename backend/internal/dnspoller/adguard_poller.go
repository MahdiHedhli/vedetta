package dnspoller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// AdGuardPoller periodically fetches DNS queries from an AdGuard Home instance
// and ingests them as Vedetta events.
type AdGuardPoller struct {
	client       *AdGuardHTTPClient
	db           *store.DB
	processor    *processing.Processor
	activityLog  *api.ActivityLog
	interval     time.Duration
	lastPollTime time.Time
	// started is set once a first batch is stored. A zero lastPollTime cannot stand
	// for that: rows dated too far ahead are stored without setting it.
	started bool
	// A burst larger than one bounded fetch is drained oldest-ward over later
	// polls. The committed timestamp does not move until the continuation reaches
	// the prior watermark, so no unseen middle of the burst can be skipped.
	backfillCursor  string
	backfillMaxTime time.Time
	// All cursors live in memory. The first poll after a Core restart therefore
	// starts from the newest rows again, and older rows missed while Core was down
	// are re-read separately, one bounded batch per poll, so that they never hold
	// back current ones. catchUpFloor is the oldest event already stored from this
	// source: anything before it predates the installation or has expired.
	catchUpCursor string
	catchUpFloor  time.Time
	catchUpLeft   int  // batches still allowed; zero when no catch-up is active
	catchUpUnseen bool // the last batch read held rows that were not stored yet
	mu            sync.Mutex
	stopCh        chan struct{}
	doneCh        chan struct{}
}

const (
	adGuardWatermarkFutureSkew = time.Hour
	adGuardCatchUpBatches      = 10
	// A few refused rows can be most of a quiet poll. Root queries have no name.
	adGuardMinRefused = 10

	// Bounds shared with the sensor's DNS answer contract.
	adGuardMaxAnswers       = 32
	adGuardMaxAnswerRecords = 16
	adGuardMaxAnswerBytes   = 255
	adGuardMaxTypeBytes     = 32
)

// adGuardAnswerRecord has the same shape as a sensor answer record.
type adGuardAnswerRecord struct {
	Type string `json:"type"`
	TTL  int64  `json:"ttl"`
	Data string `json:"data"`
}

// UnmarshalJSON decodes rows one at a time so that a single unreadable row cannot
// make its whole page, and every row behind it, unavailable. An unreadable row
// stays in place without a name, which keeps the page length meaningful to the
// paging code and makes the row unusable as an event. A row without a readable
// time has a zero one; see fetchBatch.
func (r *AdGuardResponse) UnmarshalJSON(data []byte) error {
	var wire struct {
		Data   []json.RawMessage `json:"data"`
		Oldest string            `json:"oldest"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*r = AdGuardResponse{Oldest: wire.Oldest}
	if wire.Data == nil {
		return nil // The client reports the missing array.
	}
	r.Data = make([]AdGuardQuery, len(wire.Data))
	for i, raw := range wire.Data {
		if err := json.Unmarshal(raw, &r.Data[i]); err != nil || r.Data[i].Time.IsZero() {
			var timed struct {
				Time time.Time `json:"time"`
			}
			if json.Unmarshal(raw, &timed) != nil {
				timed.Time = time.Time{}
			}
			r.Data[i] = AdGuardQuery{Time: timed.Time}
		}
	}
	return nil
}

// NewAdGuardPoller creates a new DNS poller for AdGuard Home.
func NewAdGuardPoller(
	client *AdGuardHTTPClient,
	db *store.DB,
	processor *processing.Processor,
	activityLog *api.ActivityLog,
	interval time.Duration,
) *AdGuardPoller {
	if interval == 0 {
		interval = 60 * time.Second
	}
	return &AdGuardPoller{
		client:      client,
		db:          db,
		processor:   processor,
		activityLog: activityLog,
		interval:    interval,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
	}
}

// Start begins the polling loop in a background goroutine.
func (p *AdGuardPoller) Start() {
	go p.run()
}

// Stop gracefully stops the poller.
func (p *AdGuardPoller) Stop() {
	close(p.stopCh)
	<-p.doneCh
}

// SetInterval updates the polling interval (thread-safe).
func (p *AdGuardPoller) SetInterval(interval time.Duration) {
	if interval <= 0 {
		return
	}
	p.mu.Lock()
	p.interval = interval
	p.mu.Unlock()
}

// run is the main polling loop.
func (p *AdGuardPoller) run() {
	defer close(p.doneCh)

	p.activityLog.Info("ingest", fmt.Sprintf("AdGuard poller started — polling every %s", p.interval))

	// Initial poll immediately
	p.pollOnce()

	// Then poll on interval
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			p.pollOnce()
		case <-p.stopCh:
			p.activityLog.Info("ingest", "AdGuard poller stopped")
			return
		}
	}
}

// pollOnce runs one contained poll cycle.
func (p *AdGuardPoller) pollOnce() {
	runPollCycle(p.db, p.activityLog, "adguard", "AdGuard Home", p.poll)
}

// poll collects current queries, then spends at most one more batch on rows missed
// before the last Core restart. Current rows go first so that a long catch-up or a
// slow source does not delay them. The log can only be read from newer to older, so
// caught-up rows reach the detectors after newer ones, as the later parts of a burst
// do. A detector that depends on order has to go by event time.
func (p *AdGuardPoller) poll() {
	if p.pollNewest() {
		p.catchUp()
	}
}

// fetchBatch reads one bounded batch. Rows arrive newest first, so a row without a
// readable time takes the time of the row before it. Rows ahead of every readable
// one keep a zero time, which means "may be new" to the functions below: they never
// pass for old rows, and never end a traversal.
func (p *AdGuardPoller) fetchBatch(cursor string) (adGuardQueryBatch, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	batch, err := p.client.fetchQueryBatch(ctx, adGuardMaxQueries, cursor)
	for i := 1; i < len(batch.Queries); i++ {
		if batch.Queries[i].Time.IsZero() {
			batch.Queries[i].Time = batch.Queries[i-1].Time
		}
	}
	return batch, err
}

// pollNewest fetches new queries and ingests them. It reports whether the source
// answered with usable data.
func (p *AdGuardPoller) pollNewest() bool {
	// AdGuard doesn't support time-range filtering in the same way as Pi-hole,
	// so we fetch the most recent queries and track them by timestamp
	// to avoid re-processing.

	_ = p.db.MarkCollectionAttempt(context.Background(), "adguard", "dns_poller", "AdGuard Home", time.Now().UTC())
	p.mu.Lock()
	lastTime, starting := p.lastPollTime, !p.started
	startCursor := p.backfillCursor
	cycleMaxTime := p.backfillMaxTime
	p.mu.Unlock()

	batch, err := p.fetchBatch(startCursor)
	if err != nil {
		_ = p.db.MarkCollectionError(context.Background(), "adguard", "dns_poller", "AdGuard Home", "query fetch failed", time.Now().UTC())
		p.activityLog.Warn("ingest", fmt.Sprintf("AdGuard unreachable: %v", err))
		log.Printf("dnspoller/adguard: fetch error: %v", err)
		return false
	}
	queries := batch.Queries

	if len(queries) == 0 {
		// An empty continuation completes the bounded traversal. Never advance a
		// new/idle poll to Core's wall clock: the watermark stays in AdGuard's clock
		// domain so clock skew cannot make a later real record look old.
		if startCursor != "" && batch.Complete {
			p.commitAdGuardBatch(true, cycleMaxTime, "")
		}
		_ = p.db.MarkCollectionSuccess(context.Background(), "adguard", "dns_poller", "AdGuard Home", 0, time.Now().UTC())
		return true
	}

	if startCursor == "" && adGuardLogMovedBack(queries, lastTime) {
		// The newest retained row is older than the last collected one: the log was
		// emptied and the appliance's clock now runs behind. Keeping the watermark
		// would skip every row until that clock catches up, so start again from the
		// newest rows. Event IDs keep anything already stored from being repeated.
		p.activityLog.Warn("ingest", "AdGuard query log now ends before the last collected query; collecting from its newest rows again")
		log.Printf("dnspoller/adguard: query log moved back behind watermark %s", lastTime.Format(time.RFC3339))
		lastTime, starting = time.Time{}, true
	}
	var storedSince time.Time
	if starting {
		storedSince = p.oldestStoredEvent()
	}

	newQueries, maxTime := adGuardQueriesSince(queries, lastTime, time.Now().UTC().Add(adGuardWatermarkFutureSkew))
	if !lastTime.IsZero() {
		// An unusable row at the watermark was reported when it was new. It stays the
		// newest row while the source is idle, which is not a failure.
		newQueries = slices.DeleteFunc(newQueries, func(query AdGuardQuery) bool {
			return query.Time.Equal(lastTime) && !query.usable()
		})
	}
	if maxTime.After(cycleMaxTime) {
		cycleMaxTime = maxTime
	}
	// The first poll starts from the bounded newest prefix: historical query
	// retention must not delay current detection for dozens of poll intervals.
	// Once a watermark exists, a burst is drained until traversal reaches that
	// timestamp (or the retained log ends), so post-bootstrap events are not lost.
	completeCycle := lastTime.IsZero() || batch.Complete || adGuardBatchReachesWatermark(queries, lastTime)

	if len(newQueries) == 0 {
		p.commitAdGuardBatch(completeCycle, cycleMaxTime, batch.NextCursor)
		_ = p.db.MarkCollectionSuccess(context.Background(), "adguard", "dns_poller", "AdGuard Home", 0, time.Now().UTC())
		return true
	}

	inserted, duplicates, findingEvents, err := p.ingest(newQueries)
	if err != nil {
		errorText := "event processing failed"
		if errors.Is(err, errNoUsableAdGuardRows) {
			// Do not acknowledge a timestamp whose records were all invalid. A fixed
			// adapter or corrected upstream record must still be eligible next poll;
			// likewise, do not advance a backfill cursor past invalid evidence.
			errorText = "query log rows were not usable"
		}
		_ = p.db.MarkCollectionError(context.Background(), "adguard", "dns_poller", "AdGuard Home", errorText, time.Now().UTC())
		p.activityLog.Error("ingest", fmt.Sprintf("Failed to insert DNS queries: %v", err))
		log.Printf("dnspoller/adguard: insert error: %v", err)
		return false
	}

	p.commitAdGuardBatch(completeCycle, cycleMaxTime, batch.NextCursor)
	if starting {
		p.beginCatchUp(batch, storedSince, inserted > 0)
	}
	accepted := inserted + duplicates
	_ = p.db.MarkCollectionSuccess(context.Background(), "adguard", "dns_poller", "AdGuard Home", int64(accepted), time.Now().UTC())
	if refused := len(newQueries) - accepted; refused >= adGuardMinRefused && refused > accepted {
		// Collection went on, but too little of the log is readable to call it healthy.
		_ = p.db.MarkCollectionError(context.Background(), "adguard", "dns_poller", "AdGuard Home", "most query log rows were refused", time.Now().UTC())
	}

	// Log success
	msg := fmt.Sprintf("Ingested %d DNS queries from AdGuard (%d duplicates, %d produced findings)", accepted, duplicates, findingEvents)
	if !completeCycle {
		msg += " — bounded backlog will continue next poll"
	}
	p.activityLog.Info("ingest", msg)
	log.Printf("dnspoller/adguard: %s", msg)
	return true
}

var errNoUsableAdGuardRows = errors.New("no query-log row had a usable time, client, and name")

// ingest converts and processes rows. Unusable rows are skipped and reported.
func (p *AdGuardPoller) ingest(queries []AdGuardQuery) (inserted, duplicates, findingEvents int, err error) {
	events := make([]models.Event, 0, len(queries))
	for _, query := range queries {
		event := p.adguardQueryToEvent(query)
		if event == nil {
			continue
		}
		event.EventID, err = adGuardStoredEventID(query, event.EventID, func(id string) (bool, error) {
			return p.db.ProcessedEventExists(context.Background(), id)
		})
		if err != nil {
			return 0, 0, 0, err
		}
		events = append(events, *event)
	}
	if skipped := len(queries) - len(events); skipped > 0 {
		accounting := processing.BatchAccounting{Received: skipped}
		accounting.Reject(processing.RejectMalformedRecord, skipped)
		recordPollerAccounting(context.Background(), p.processor, "adguard", accounting)
		msg := fmt.Sprintf("Skipped %d AdGuard query-log rows without a usable time, client, or name", skipped)
		p.activityLog.Warn("ingest", msg)
		log.Printf("dnspoller/adguard: %s", msg)
	}
	if len(events) == 0 {
		return 0, 0, 0, errNoUsableAdGuardRows
	}
	return processPollerEvents(context.Background(), p.processor, events, "adguard")
}

// oldestStoredEvent returns the time of the oldest stored AdGuard event, or zero
// when there is none, which is what a first installation looks like.
func (p *AdGuardPoller) oldestStoredEvent() time.Time {
	stored, err := p.db.QueryEvents(store.EventQueryParams{Origin: "adguard", Order: "asc", Limit: 1})
	if err != nil {
		p.activityLog.Warn("ingest", "AdGuard restart catch-up skipped: stored events could not be read; queries missed while Core was stopped may be a coverage gap")
		log.Printf("dnspoller/adguard: read oldest stored event: %v", err)
		return time.Time{}
	}
	if len(stored.Events) == 0 {
		return time.Time{}
	}
	return stored.Events[0].Timestamp
}

// beginCatchUp schedules the rows older than the first batch after a restart. A
// first installation has no floor and deliberately leaves older history alone.
// unseen reports whether the first batch held rows that were not stored yet.
func (p *AdGuardPoller) beginCatchUp(batch adGuardQueryBatch, floor time.Time, unseen bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.catchUpCursor, p.catchUpFloor, p.catchUpLeft, p.catchUpUnseen = "", time.Time{}, 0, unseen
	if batch.Complete || adGuardBatchReachesWatermark(batch.Queries, floor) {
		return
	}
	p.catchUpCursor, p.catchUpFloor, p.catchUpLeft = batch.NextCursor, floor, adGuardCatchUpBatches
}

// catchUp re-reads one older batch after a Core restart. It does not stop at the
// first batch that is already stored, because a burst that was still draining when
// Core stopped leaves its unseen rows behind stored ones. Every attempt uses up one
// allowed batch, so the work ends even if the source keeps failing.
func (p *AdGuardPoller) catchUp() {
	p.mu.Lock()
	cursor, floor, left, unseen := p.catchUpCursor, p.catchUpFloor, p.catchUpLeft, p.catchUpUnseen
	if left > 0 {
		p.catchUpLeft-- // before the attempt, so that one cut short counts too
	}
	p.mu.Unlock()
	if left == 0 {
		return
	}
	left--

	batch, err := p.fetchBatch(cursor)
	inserted, done := 0, false
	if err == nil {
		done = batch.Complete || adGuardBatchReachesWatermark(batch.Queries, floor)
		if rows, _ := adGuardQueriesSince(batch.Queries, floor, time.Time{}); len(rows) > 0 {
			inserted, _, _, err = p.ingest(rows)
			if errors.Is(err, errNoUsableAdGuardRows) {
				err = nil // Reported by ingest; older rows may still be usable.
			}
		}
	}
	if err != nil {
		p.activityLog.Warn("ingest", fmt.Sprintf("AdGuard restart catch-up attempt failed: %v", err))
		log.Printf("dnspoller/adguard: catch-up error: %v", err)
		// A failed attempt says nothing new about older rows: unseen stays as it was.
		done, unseen = false, unseen || inserted > 0
	} else {
		cursor, unseen = batch.NextCursor, inserted > 0
		if inserted > 0 {
			p.activityLog.Info("ingest", fmt.Sprintf("Recovered %d AdGuard queries from before the last restart", inserted))
		}
	}
	if done {
		left = 0
	} else if left == 0 && unseen {
		msg := fmt.Sprintf("AdGuard restart catch-up reached its limit of %d queries; a coverage gap may remain before %s",
			adGuardCatchUpBatches*adGuardMaxQueries, cursor)
		p.activityLog.Warn("ingest", msg)
		log.Printf("dnspoller/adguard: %s", msg)
	}
	p.mu.Lock()
	p.catchUpCursor, p.catchUpLeft, p.catchUpUnseen = cursor, left, unseen
	p.mu.Unlock()
}

func (p *AdGuardPoller) commitAdGuardBatch(complete bool, cycleMax time.Time, nextCursor string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.started = true
	if complete {
		p.lastPollTime = cycleMax
		p.backfillCursor = ""
		p.backfillMaxTime = time.Time{}
		return
	}
	p.backfillCursor = nextCursor
	p.backfillMaxTime = cycleMax
}

func adGuardBatchReachesWatermark(queries []AdGuardQuery, watermark time.Time) bool {
	if watermark.IsZero() {
		return true
	}
	for _, query := range queries {
		if !query.Time.IsZero() && !query.Time.After(watermark) {
			return true
		}
	}
	return false
}

// adGuardLogMovedBack reports a log whose newest row is older than the watermark.
// While the log is intact the row that set the watermark is still in it.
func adGuardLogMovedBack(queries []AdGuardQuery, watermark time.Time) bool {
	for _, query := range queries {
		if query.Time.IsZero() || !query.Time.Before(watermark) {
			return false
		}
	}
	return len(queries) > 0
}

// adGuardQueriesSince retains a one-timestamp overlap. AdGuard does not expose
// a durable cursor, and several records can share the same timestamp. The
// deterministic event IDs make replaying that boundary safe while preventing a
// same-timestamp record first visible on a later snapshot from being skipped.
// The returned watermark is derived only from upstream timestamps.
func adGuardQueriesSince(queries []AdGuardQuery, watermark, latestAdvance time.Time) ([]AdGuardQuery, time.Time) {
	selected := make([]AdGuardQuery, 0, len(queries))
	maxTime := watermark
	for _, query := range queries {
		if !query.Time.IsZero() && query.Time.Before(watermark) {
			continue
		}
		selected = append(selected, query)
		// Process a future-skewed record (the unified processor clamps its event
		// time), but never let it poison the poll cursor and strand normal traffic.
		if query.Time.After(maxTime) && (latestAdvance.IsZero() || !query.Time.After(latestAdvance)) {
			maxTime = query.Time
		}
	}
	return selected, maxTime
}

// usable reports whether the row has what an event needs.
func (q AdGuardQuery) usable() bool {
	return q.Question.Name != "" && q.Client != "" && !q.Time.IsZero()
}

// adguardQueryToEvent converts an AdGuard query to a Vedetta Event.
// Returns nil if the query is invalid or should be skipped.
func (p *AdGuardPoller) adguardQueryToEvent(q AdGuardQuery) *models.Event {
	if !q.usable() {
		return nil
	}

	// Normalize query type
	queryType := normalizeQueryType(q.Question.Type)

	// Map AdGuard status to blocked boolean
	blocked := q.IsBlocked()

	// Keep the first answer in the legacy projection and preserve every answer
	// for typed IOC evaluation. A response can contain a CNAME followed by one or
	// more addresses; checking only Answer[0] misses destination-IP intelligence.
	var resolvedIP string
	truncated := false
	records := make([]adGuardAnswerRecord, 0, min(len(q.Answer), adGuardMaxAnswerRecords))
	answers := make([]string, 0, min(len(q.Answer), adGuardMaxAnswers))
	for _, answer := range q.Answer {
		if answer.Value == "" {
			continue
		}
		if len(answers) == adGuardMaxAnswers {
			truncated = true
			break
		}
		answers = append(answers, answer.Value)
		if resolvedIP == "" {
			resolvedIP = answer.Value
		}
		if len(records) == adGuardMaxAnswerRecords {
			truncated = true
			continue
		}
		record, cut := newAdGuardAnswerRecord(answer)
		records = append(records, record)
		truncated = truncated || cut
	}
	originalAnswers := make([]string, 0, min(len(q.OriginalAnswer), adGuardMaxAnswers))
	for _, answer := range q.OriginalAnswer {
		if answer.Value != "" && len(originalAnswers) < adGuardMaxAnswers {
			originalAnswers = append(originalAnswers, answer.Value)
		}
	}

	event := &models.Event{
		EventID:        stableAdGuardEventID(q),
		Timestamp:      q.Time.UTC(),
		EventType:      "dns_query",
		SourceHash:     "", // Core processor derives the per-install HMAC.
		SourceIP:       q.Client,
		Domain:         q.Question.Name,
		QueryType:      queryType,
		ResolvedIP:     resolvedIP,
		Blocked:        blocked,
		AnomalyScore:   0.0, // Will be set by enricher
		Tags:           []string{},
		Geo:            "",
		DeviceVendor:   "",
		NetworkSegment: "default",
		DNSSource:      "adguard",
	}

	metadata := map[string]any{
		"adguard_reason": q.Reason,
		"elapsed_ms":     q.ElapsedMs,
	}
	if len(answers) > 0 {
		metadata["dns_answers"] = answers
		metadata["dns_answer_records"] = records
	}
	if truncated {
		metadata["dns_answers_truncated"] = true
	}
	if len(originalAnswers) > 0 {
		metadata["dns_original_answers"] = originalAnswers
	}
	if q.Upstream != "" {
		metadata["upstream"] = q.Upstream
	}
	if len(q.Rules) > 0 {
		metadata["adguard_rules"] = q.Rules
	}
	if q.Rule != "" {
		metadata["adguard_rule"] = q.Rule
	}
	if q.FilterID != 0 {
		metadata["adguard_filter_id"] = q.FilterID
	}
	if q.ClientInfo.Name != "" {
		metadata["client_name"] = q.ClientInfo.Name
	}
	if raw, err := json.Marshal(metadata); err == nil {
		event.Metadata = string(raw)
	}

	return event
}

// stableAdGuardEventID derives the event ID from the parts of a row that do not
// change when the same row is read again later:
//   - client_info is looked up when the log is read, so renaming a device changes
//     it on rows that are already stored;
//   - AdGuard Home 1.0 stopped returning rule and filterId, which 0.107 filled from
//     the first entry of rules, so upgrading it changes rows retained in its log.
func stableAdGuardEventID(q AdGuardQuery) string {
	q.ClientInfo = AdGuardClient{}
	return adGuardEventID(q.withDeprecatedRule())
}

// withDeprecatedRule fills rule and filterId from rules the way 0.107 does.
func (q AdGuardQuery) withDeprecatedRule() AdGuardQuery {
	if q.Rule == "" && q.FilterID == 0 && len(q.Rules) > 0 && q.Rules[0].Text != "" {
		q.Rule, q.FilterID = q.Rules[0].Text, int(q.Rules[0].FilterListID)
	}
	return q
}

// adGuardStoredEventID returns the ID an earlier build stored the row under, or
// stable when there is none, so that upgrading Core does not add a second copy.
// Earlier builds used the ID of the row as they received it: with the client's name,
// and with the rule and filterId that AdGuard Home 0.107 sent. When AdGuard Home was
// upgraded at the same time, those two have to be filled in again to find it. A row
// whose client was renamed in between cannot be recognised.
func adGuardStoredEventID(q AdGuardQuery, stable string, stored func(string) (bool, error)) (string, error) {
	checked := stable
	for _, id := range [...]string{adGuardEventID(q), adGuardEventID(q.withDeprecatedRule())} {
		if id == stable || id == checked {
			continue
		}
		found, err := stored(id)
		if err != nil {
			return "", err
		}
		if found {
			return id, nil
		}
		checked = id
	}
	return stable, nil
}

// newAdGuardAnswerRecord bounds one answer and reports whether anything was cut.
// The value is AdGuard's presentation text for the record type. For TXT the record
// holds only the size, the same shape as a sensor record; dns_answers in the same
// event still holds the text.
func newAdGuardAnswerRecord(answer AdGuardAnswer) (adGuardAnswerRecord, bool) {
	kind, kindCut := boundedPrintable(strings.ToUpper(strings.TrimSpace(answer.Type)), adGuardMaxTypeBytes)
	if kind == "" {
		kind = "UNKNOWN"
	}
	record := adGuardAnswerRecord{Type: kind, TTL: min(max(int64(answer.TTL), 0), math.MaxUint32)}
	if kind == "TXT" || kind == "SPF" {
		record.Data = fmt.Sprintf("length=%d", txtRDataLength(answer.Value))
		return record, kindCut
	}
	data, dataCut := boundedPrintable(answer.Value, adGuardMaxAnswerBytes)
	record.Data = data
	return record, kindCut || dataCut
}

// boundedPrintable escapes bytes outside printable ASCII as \DDD. Text over the
// limit ends at the last whole space-separated part when there is one, so that a
// cut service parameter never reads as a different value.
func boundedPrintable(value string, limit int) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		piece := value[i : i+1]
		if piece[0] < 0x20 || piece[0] > 0x7e {
			piece = fmt.Sprintf("\\%03d", piece[0])
		}
		if out.Len()+len(piece) > limit {
			text := out.String()
			if value[i] != ' ' {
				if space := strings.LastIndexByte(text, ' '); space > 0 {
					text = text[:space]
				}
			}
			return text, true
		}
		out.WriteString(piece)
	}
	return out.String(), false
}

// txtRDataLength returns the wire size of TXT data written as quoted strings: each
// string's bytes plus its length byte, with \X and \DDD counting as one byte.
func txtRDataLength(value string) int {
	size, quoted := 0, false
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c == '"':
			quoted = !quoted
			if quoted {
				size++
			}
		case c == ' ' && !quoted:
		case c == '\\':
			size++
			if i+3 < len(value) && isDigit(value[i+1]) && isDigit(value[i+2]) && isDigit(value[i+3]) {
				i += 3
			} else {
				i++
			}
		default:
			size++
		}
	}
	return size
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
