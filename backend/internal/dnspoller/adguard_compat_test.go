package dnspoller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// fakeAdGuard answers GET /control/querylog the way AdGuard Home does. Paging
// follows internal/querylog/search.go and searchparams.go at tags v0.107.80 and
// v1.0.1-v1.0.3: rows newest first, older_than strictly exclusive, and oldest set
// to the last returned row's time or "" when nothing matched.
type fakeAdGuard struct {
	*httptest.Server
	mu        sync.Mutex
	rows      []map[string]any // append order, oldest first
	requests  int
	onRequest func(request int, w http.ResponseWriter, r *http.Request) (handled bool)
}

func newFakeAdGuard(t *testing.T) *fakeAdGuard {
	t.Helper()
	fake := &fakeAdGuard{}
	fake.Server = httptest.NewServer(fake)
	t.Cleanup(fake.Close)
	return fake
}

func (f *fakeAdGuard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	request, hook := f.requests, f.onRequest
	f.mu.Unlock()
	if hook != nil && hook(request, w, r) {
		return
	}
	query := r.URL.Query()
	limit, err := strconv.Atoi(query.Get("limit"))
	if err != nil || r.URL.Path != "/control/querylog" {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	var olderThan time.Time
	if value := query.Get("older_than"); value != "" {
		if olderThan, err = time.Parse(time.RFC3339Nano, value); err != nil {
			http.Error(w, "bad older_than", http.StatusBadRequest)
			return
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	page, oldest, reached := []map[string]any{}, "", olderThan.IsZero()
	for i := len(f.rows) - 1; i >= 0 && len(page) < limit; i-- {
		value, _ := f.rows[i]["time"].(string)
		at, parseErr := time.Parse(time.RFC3339Nano, value)
		if parseErr == nil {
			reached = olderThan.IsZero() || at.Before(olderThan)
		}
		if !reached { // A row without a readable time keeps its place in the log.
			continue
		}
		page = append(page, f.rows[i])
		if parseErr == nil {
			oldest = value
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": page, "oldest": oldest})
}

func (f *fakeAdGuard) add(rows ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = append(f.rows, rows...)
}

func (f *fakeAdGuard) replace(rows ...map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows = rows
}

func (f *fakeAdGuard) hook(hook func(int, http.ResponseWriter, *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.onRequest, f.requests = hook, 0
}

func adGuardRow(at time.Time, name string) map[string]any {
	return map[string]any{
		"time": at.Format(time.RFC3339Nano), "client": "192.0.2.10", "elapsedMs": "1.25",
		"reason": "NotFilteredNotFound", "rules": []any{}, "client_info": map[string]any{"name": ""},
		"question": map[string]any{"name": name, "type": "A", "class": "IN"},
	}
}

func adGuardRows(start time.Time, prefix string, count int) []map[string]any {
	rows := make([]map[string]any, count)
	for i := range rows {
		rows[i] = adGuardRow(start.Add(time.Duration(i)*time.Millisecond), fmt.Sprintf("%s-%d.example", prefix, i))
	}
	return rows
}

type adGuardHarness struct {
	t      *testing.T
	db     *store.DB
	log    *api.ActivityLog
	poller *AdGuardPoller
	fake   *fakeAdGuard
}

func newAdGuardHarness(t *testing.T) *adGuardHarness {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "adguard.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	h := &adGuardHarness{t: t, db: db, fake: newFakeAdGuard(t)}
	h.restartCore()
	return h
}

// restartCore drops every in-memory cursor and keeps the event store.
func (h *adGuardHarness) restartCore() {
	h.log = api.NewActivityLog(200)
	processor := processing.NewProcessor(h.db, dnsintel.NewEnricher(nil))
	h.poller = NewAdGuardPoller(NewAdGuardHTTPClient(h.fake.URL, "synthetic-user", "synthetic-password"), h.db, processor, h.log, time.Hour)
}

func (h *adGuardHarness) poll(times int) {
	for range times {
		h.poller.poll()
	}
}

func (h *adGuardHarness) wantStored(want int) {
	h.t.Helper()
	result, err := h.db.QueryEvents(store.EventQueryParams{Origin: "adguard", Limit: 1})
	if err != nil {
		h.t.Fatal(err)
	}
	if result.Total != want {
		h.t.Fatalf("stored AdGuard events = %d, want %d", result.Total, want)
	}
}

func (h *adGuardHarness) wantHealth(want string) {
	h.t.Helper()
	sources, err := h.db.ListCollectionSourceHealth(context.Background(), 0)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, source := range sources {
		if source.SourceID == "adguard" {
			if source.Status != want {
				h.t.Fatalf("collection health = %q (%s), want %q", source.Status, source.Error, want)
			}
			return
		}
	}
	h.t.Fatal("no adguard collection health recorded")
}

// storeAsEarlierBuild stores the rows of the log the way builds before stable IDs
// did: under the ID of the row exactly as received.
func (h *adGuardHarness) storeAsEarlierBuild() {
	h.t.Helper()
	queries, err := h.poller.client.FetchQueries(context.Background(), 100)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, query := range queries {
		event := h.poller.adguardQueryToEvent(query)
		event.EventID = adGuardEventID(query)
		result := h.poller.processor.ProcessBatch(context.Background(), []processing.IngressEnvelope{{Event: *event, Origin: "adguard"}})
		if !result[0].Inserted {
			h.t.Fatalf("seed row not stored: %+v", result[0])
		}
	}
}

func (h *adGuardHarness) activity() string {
	raw, err := json.Marshal(h.log.Recent(200))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

func adGuardBase() time.Time { return time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second) }

// The two fixtures hold the same six synthetic rows in the shape each release
// line returns; each file's _source member names the upstream tag and file.
// 1.0.x no longer returns the deprecated top-level rule and filterId members.
func TestAdGuardVersionShapesProduceTheSameEvents(t *testing.T) {
	type projection struct {
		ID, Domain, Type, Resolved, Client string
		Blocked                            bool
		Records                            any
	}
	perVersion := map[string][]projection{}
	for _, file := range []string{"querylog-v0.107.80.json", "querylog-v1.0.x.json"} {
		body, err := os.ReadFile(filepath.Join("testdata", "adguard", file))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if user, password, ok := r.BasicAuth(); !ok || user != "synthetic-user" || password != "synthetic-password" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write(body)
		}))
		queries, err := NewAdGuardHTTPClient(server.URL, "synthetic-user", "synthetic-password").FetchQueries(context.Background(), 100)
		server.Close()
		if err != nil || len(queries) != 6 {
			t.Fatalf("%s: rows=%d err=%v", file, len(queries), err)
		}
		for _, query := range queries {
			event := (&AdGuardPoller{}).adguardQueryToEvent(query)
			if event == nil {
				t.Fatalf("%s: row %q produced no event", file, query.Question.Name)
			}
			var metadata map[string]any
			if err := json.Unmarshal([]byte(event.Metadata), &metadata); err != nil {
				t.Fatal(err)
			}
			perVersion[file] = append(perVersion[file], projection{
				event.EventID, event.Domain, event.QueryType, event.ResolvedIP, event.SourceIP, event.Blocked, metadata["dns_answer_records"],
			})
		}
	}
	old, current := perVersion["querylog-v0.107.80.json"], perVersion["querylog-v1.0.x.json"]
	if !reflect.DeepEqual(old, current) {
		t.Fatalf("release lines disagree\n0.107.80: %+v\n1.0.x:    %+v", old, current)
	}
	var blocked []string
	for _, row := range current {
		if row.Blocked {
			blocked = append(blocked, row.Domain)
		}
	}
	if !reflect.DeepEqual(blocked, []string{"ads.example", "chat.example"}) {
		t.Fatalf("blocked = %v", blocked)
	}
	record := func(kind, data string, ttl float64) any {
		return map[string]any{"type": kind, "ttl": ttl, "data": data}
	}
	if want := []any{record("HTTPS", `1 . alpn="h2,h3" ipv4hint="192.0.2.80" ipv6hint="2001:db8::80"`, 300)}; !reflect.DeepEqual(current[0].Records, want) {
		t.Fatalf("HTTPS records = %v", current[0].Records)
	}
	// Two strings of 11 and 6 bytes, each with its length byte.
	if want := []any{record("TXT", "length=19", 300)}; !reflect.DeepEqual(current[2].Records, want) {
		t.Fatalf("TXT records = %v", current[2].Records)
	}
	if want := []any{record("CNAME", "edge.cdn.example.", 120), record("A", "198.51.100.20", 60), record("A", "198.51.100.21", 60)}; !reflect.DeepEqual(current[4].Records, want) {
		t.Fatalf("address records = %v", current[4].Records)
	}
	if current[5].Records != nil {
		t.Fatalf("empty answer produced records %v", current[5].Records)
	}
}

func TestAdGuardAnswerRecordsAreBounded(t *testing.T) {
	query := AdGuardQuery{Time: adGuardBase(), Client: "192.0.2.10", Question: AdGuardQuestion{Name: "many.example", Type: "HTTPS"}}
	query.Answer = append(query.Answer,
		AdGuardAnswer{Type: "HTTPS", Value: "1 . key65400=\"" + strings.Repeat("a", 200) + "\" key65401=\"" + strings.Repeat("b", 200) + "\"", TTL: -4},
		AdGuardAnswer{Type: "CNAME", Value: "line\nbreak\x1b.example.", TTL: 30},
	)
	for i := range 38 {
		query.Answer = append(query.Answer, AdGuardAnswer{Type: "A", Value: fmt.Sprintf("198.51.100.%d", i), TTL: 60})
	}
	decode := func(query AdGuardQuery) (metadata struct {
		Answers   []string `json:"dns_answers"`
		Truncated *bool    `json:"dns_answers_truncated"`
		Records   []struct {
			Type string `json:"type"`
			TTL  int64  `json:"ttl"`
			Data string `json:"data"`
		} `json:"dns_answer_records"`
	}) {
		event := (&AdGuardPoller{}).adguardQueryToEvent(query)
		if err := json.Unmarshal([]byte(event.Metadata), &metadata); err != nil {
			t.Fatal(err)
		}
		return metadata
	}
	got := decode(query)
	if len(got.Answers) != 32 || len(got.Records) != 16 || got.Truncated == nil || !*got.Truncated {
		t.Fatalf("answers=%d records=%d truncated=%v", len(got.Answers), len(got.Records), got.Truncated)
	}
	// A parameter that does not fit is dropped whole.
	if want := "1 . key65400=\"" + strings.Repeat("a", 200) + "\""; got.Records[0].Data != want || got.Records[0].TTL != 0 {
		t.Fatalf("long record = %+v", got.Records[0])
	}
	if got.Records[1].Data != `line\010break\027.example.` {
		t.Fatalf("unprintable bytes kept: %q", got.Records[1].Data)
	}
	query.Answer = query.Answer[2:4]
	if got := decode(query); len(got.Answers) != 2 || len(got.Records) != 2 || (got.Truncated != nil && *got.Truncated) {
		t.Fatalf("small answer = %+v", got)
	}
}

func TestAdGuardBurstAcrossPagesWithRowsArrivingMidPagination(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	h.fake.add(adGuardRows(base, "before", 5)...)
	h.poll(1)
	h.wantStored(5)

	h.fake.add(adGuardRows(base.Add(time.Minute), "burst", 1250)...)
	arrivals := 0
	h.fake.hook(func(request int, _ http.ResponseWriter, _ *http.Request) bool {
		if request <= 15 { // One new row lands before each page is read.
			arrivals++
			h.fake.add(adGuardRow(base.Add(time.Hour+time.Duration(request)*time.Second), fmt.Sprintf("arrival-%d.example", request)))
		}
		return false
	})
	h.poll(1)
	if !h.poller.lastPollTime.Before(base.Add(time.Minute)) {
		t.Fatalf("watermark moved to %s before the burst was drained", h.poller.lastPollTime)
	}
	h.poll(3)
	h.wantStored(5 + 1250 + arrivals)
	h.wantHealth("healthy")
}

func TestAdGuardCoreRestartReplaysWithoutDuplicates(t *testing.T) {
	h := newAdGuardHarness(t)
	h.fake.add(adGuardRows(adGuardBase(), "steady", 150)...)
	h.poll(2)
	h.wantStored(150)
	h.restartCore()
	h.poll(3)
	h.wantStored(150)
}

func TestAdGuardCoreRestartRecoversRowsBeyondTheNewestBatch(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	h.fake.add(adGuardRows(base, "before", 3)...)
	h.poll(1)
	h.restartCore()
	h.fake.add(adGuardRows(base.Add(time.Minute), "outage", 2500)...)
	h.poll(1)
	if want := base.Add(time.Minute + 2499*time.Millisecond); !h.poller.lastPollTime.Equal(want) {
		t.Fatalf("live watermark = %s, want %s while older rows are pending", h.poller.lastPollTime, want)
	}
	// Live collection continues while the older rows are recovered.
	h.fake.add(adGuardRow(base.Add(time.Hour), "live.example"))
	h.poll(2)
	h.wantStored(3 + 2500 + 1)
	if strings.Contains(h.activity(), "coverage gap") {
		t.Fatalf("complete recovery reported a gap: %s", h.activity())
	}
}

func TestAdGuardCoreRestartReportsGapAtCatchUpBound(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	h.fake.add(adGuardRows(base, "before", 3)...)
	h.poll(1)
	h.restartCore()
	h.fake.add(adGuardRows(base.Add(time.Minute), "outage", 3500)...)
	h.poll(1)                // newest batch and one older batch
	h.poller.catchUpLeft = 1 // allow only one more
	h.poll(4)
	h.wantStored(3 + 3000)
	if !strings.Contains(h.activity(), "coverage gap") {
		t.Fatalf("bounded catch-up did not report the gap: %s", h.activity())
	}
}

func TestAdGuardFirstInstallLeavesOlderHistoryAlone(t *testing.T) {
	h := newAdGuardHarness(t)
	h.fake.add(adGuardRows(adGuardBase(), "history", 1300)...)
	h.poll(3)
	h.wantStored(1000)
	h.restartCore()
	h.poll(3)
	h.wantStored(1000)
}

// client_info is looked up when the log is read, so the same row can carry a
// different name after a device is renamed.
func TestAdGuardClientRenameDoesNotDuplicateReplayedRows(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "named", 20)
	h.fake.add(rows...)
	h.poll(1)
	h.fake.mu.Lock()
	for _, row := range rows {
		row["client_info"] = map[string]any{"name": "renamed-device"}
	}
	h.fake.mu.Unlock()
	h.poll(1)
	h.restartCore()
	h.poll(1)
	h.wantStored(20)
}

func TestAdGuardUpgradeTo1xDoesNotDuplicateReplayedRows(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "blocked", 20)
	for _, row := range rows {
		row["reason"] = "FilteredBlackList"
		row["rules"] = []any{map[string]any{"filter_list_id": 7, "text": "||blocked.example^"}}
		row["rule"], row["filterId"] = "||blocked.example^", 7
	}
	h.fake.add(rows...)
	h.poll(1)
	h.fake.mu.Lock()
	for _, row := range rows {
		delete(row, "rule")
		delete(row, "filterId")
	}
	h.fake.mu.Unlock()
	h.restartCore()
	h.poll(1)
	h.wantStored(20)
}

// Earlier builds derived the event ID from the row exactly as received. Rows they
// stored must still be recognised by the first poll after an upgrade.
func TestAdGuardRowsStoredByEarlierBuildsAreNotDuplicated(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "earlier", 10)
	for _, row := range rows {
		row["client_info"] = map[string]any{"name": "tablet"}
		row["rules"] = []any{map[string]any{"filter_list_id": 7, "text": "||earlier.example^"}}
	}
	h.fake.add(rows...)
	h.storeAsEarlierBuild()
	h.poll(2)
	h.wantStored(10)
}

func TestAdGuardUpstreamRestartWithEmptiedLog(t *testing.T) {
	for name, offset := range map[string]time.Duration{
		"newer rows": 30 * time.Minute,
		// A board without a battery-backed clock can come back earlier than it left.
		"clock behind": -30 * time.Minute,
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdGuardHarness(t)
			base := adGuardBase()
			h.fake.add(adGuardRows(base, "before", 20)...)
			h.poll(1)
			watermark := h.poller.lastPollTime
			h.fake.replace()
			h.poll(1)
			h.wantHealth("healthy")
			if !h.poller.lastPollTime.Equal(watermark) {
				t.Fatalf("empty log moved the watermark to %s", h.poller.lastPollTime)
			}
			h.fake.add(adGuardRows(base.Add(offset), "after", 30)...)
			h.poll(2)
			h.wantStored(50)
			h.fake.add(adGuardRow(base.Add(offset+time.Minute), "later.example"))
			h.poll(1)
			h.wantStored(51)
		})
	}
}

func TestAdGuardTimeoutMidPaginationKeepsWatermark(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	h.fake.add(adGuardRows(base, "before", 3)...)
	h.poll(1)
	watermark := h.poller.lastPollTime
	h.fake.add(adGuardRows(base.Add(time.Minute), "slow", 450)...)
	h.fake.hook(func(request int, _ http.ResponseWriter, r *http.Request) bool {
		if request == 3 {
			<-r.Context().Done()
			return true
		}
		return false
	})
	h.poller.client.httpClient.Timeout = time.Second
	h.poll(1)
	h.wantStored(3)
	h.wantHealth("error")
	if !h.poller.lastPollTime.Equal(watermark) || h.poller.backfillCursor != "" {
		t.Fatalf("failed poll moved state: watermark %s cursor %q", h.poller.lastPollTime, h.poller.backfillCursor)
	}
	h.poll(1)
	h.wantStored(453)
	h.wantHealth("healthy")
}

func TestAdGuardUnusableResponsesKeepWatermarkAndRecover(t *testing.T) {
	fullPage, err := json.Marshal(adGuardRows(adGuardBase().Add(time.Hour), "stuck", adGuardPageSize))
	if err != nil {
		t.Fatal(err)
	}
	reply := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	for name, handler := range map[string]http.HandlerFunc{
		"missing data":    reply(200, `{"oldest":""}`),
		"null data":       reply(200, `{"data":null,"oldest":""}`),
		"data not a list": reply(200, `{"data":{"time":"x"},"oldest":""}`),
		"numeric oldest":  reply(200, `{"data":[],"oldest":7}`),
		"cut short":       reply(200, `{"data":[{"time":"2026-`),
		"HTML page":       reply(200, `<!doctype html><title>Login</title>`),
		"empty body":      reply(200, ``),
		"unauthorized":    reply(401, `Unauthorized`),
		"server error":    reply(500, `internal error`),
		"redirect":        func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login.html", http.StatusFound) },
		"repeated cursor": reply(200, `{"data":`+string(fullPage)+`,"oldest":"2026-12-20T08:00:00Z"}`),
		"oversized body": func(w http.ResponseWriter, _ *http.Request) {
			chunk := []byte(strings.Repeat(" ", 1<<20))
			for range pollerMaxResponseBytes>>20 + 1 {
				if _, err := w.Write(chunk); err != nil {
					return
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdGuardHarness(t)
			base := adGuardBase()
			h.fake.add(adGuardRows(base, "before", 3)...)
			h.poll(1)
			watermark := h.poller.lastPollTime
			h.fake.add(adGuardRows(base.Add(time.Minute), "after", 4)...)
			h.fake.hook(func(_ int, w http.ResponseWriter, r *http.Request) bool { handler(w, r); return true })
			h.poll(1)
			h.wantStored(3)
			h.wantHealth("error")
			if !h.poller.lastPollTime.Equal(watermark) {
				t.Fatalf("unusable response moved the watermark to %s", h.poller.lastPollTime)
			}
			if strings.Contains(h.activity(), "synthetic-password") {
				t.Fatal("activity log contains the credential")
			}
			h.fake.hook(nil)
			h.poll(1)
			h.wantStored(7)
			h.wantHealth("healthy")
		})
	}
}

func TestAdGuardOneMalformedRowDoesNotBlockTheOthers(t *testing.T) {
	for name, damage := range map[string]func(map[string]any){
		"client is an object":  func(row map[string]any) { row["client"] = map[string]any{} },
		"question is a string": func(row map[string]any) { row["question"] = "x" },
		"time is not a time":   func(row map[string]any) { row["time"] = "yesterday" },
		"time is missing":      func(row map[string]any) { delete(row, "time") },
		"answer is a string":   func(row map[string]any) { row["answer"] = "x" },
		"name is empty":        func(row map[string]any) { row["question"] = map[string]any{"name": ""} },
	} {
		t.Run(name, func(t *testing.T) {
			h := newAdGuardHarness(t)
			base := adGuardBase()
			h.fake.add(adGuardRows(base, "before", 3)...)
			h.poll(1)
			// The damaged row is on the first of three pages: a page that looked short, or
			// a row that looked older than the watermark, would end the traversal early.
			rows := adGuardRows(base.Add(time.Minute), "after", 1150)
			damage(rows[1100])
			h.fake.add(rows...)
			h.poll(2)
			h.wantStored(3 + 1149)
			h.wantHealth("healthy")
			if !strings.Contains(h.activity(), "Skipped 1 AdGuard") {
				t.Fatalf("skipped row was not reported: %s", h.activity())
			}
		})
	}
}

func TestAdGuardBatchWithoutUsableRowsIsAnError(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "damaged", 4)
	for _, row := range rows {
		row["question"] = 7
	}
	h.fake.add(rows...)
	h.poll(1)
	h.wantStored(0)
	h.wantHealth("error")
	if !h.poller.lastPollTime.IsZero() {
		t.Fatalf("unusable rows set the watermark to %s", h.poller.lastPollTime)
	}
}

func TestAdGuardEqualTimestampsAtTheWatermark(t *testing.T) {
	h := newAdGuardHarness(t)
	at := adGuardBase()
	h.fake.add(adGuardRow(at.Add(-time.Second), "older.example"), adGuardRow(at, "first.example"))
	h.poll(1)
	h.fake.add(adGuardRow(at, "same-instant.example"))
	h.poll(2)
	h.wantStored(3)

	// A row two hours ahead is stored but must not move the watermark past the rest.
	h.fake.add(adGuardRow(time.Now().UTC().Add(2*time.Hour), "ahead.example"))
	h.poll(1)
	h.fake.add(adGuardRow(at.Add(time.Second), "next.example"))
	h.poll(1)
	h.wantStored(5)
}

// Rows whose times cannot be read may be new, so they must not pass for old ones.
func TestAdGuardUnreadableTimesAreAnError(t *testing.T) {
	for name, damage := range map[string]func(map[string]any){
		"unreadable": func(row map[string]any) { row["time"] = "yesterday" },
		"missing":    func(row map[string]any) { delete(row, "time") },
	} {
		for _, count := range []int{4, adGuardPageSize} {
			t.Run(fmt.Sprintf("%s in %d rows", name, count), func(t *testing.T) {
				h := newAdGuardHarness(t)
				base := adGuardBase()
				before := adGuardRows(base, "before", 5)
				h.fake.add(before...)
				h.poll(1)
				watermark := h.poller.lastPollTime

				after := adGuardRows(base.Add(time.Minute), "after", count)
				damaged := adGuardRows(base.Add(time.Minute), "after", count)
				for _, row := range damaged {
					damage(row)
				}
				h.fake.replace(damaged...)
				h.poll(2)
				h.wantStored(5)
				h.wantHealth("error")
				if !h.poller.lastPollTime.Equal(watermark) {
					t.Fatalf("rows without a time moved the watermark to %s", h.poller.lastPollTime)
				}
				h.fake.replace(append(before, after...)...)
				h.poll(1)
				h.wantStored(5 + count)
				h.wantHealth("healthy")
			})
		}
	}
}

// A page without one readable time, below pages that have them, must not look like
// the end of a burst: the rows behind it would be skipped.
func TestAdGuardUntimedPageDoesNotEndABurst(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	h.fake.add(adGuardRows(base, "before", 5)...)
	h.poll(1)
	burst := adGuardRows(base.Add(time.Minute), "burst", 1300)
	h.fake.add(burst...)
	h.fake.hook(func(request int, w http.ResponseWriter, _ *http.Request) bool {
		if request != 3 { // Rows 201 to 300 of the first batch, counted from the newest.
			return false
		}
		page := make([]map[string]any, 0, adGuardPageSize)
		for i := range adGuardPageSize {
			row := adGuardRow(base, fmt.Sprintf("untimed-%d.example", i))
			delete(row, "time")
			page = append(page, row)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": page, "oldest": burst[1000]["time"]})
		return true
	})
	h.poll(2)
	h.wantStored(5 + 1200)
}

// The newest row stays in the log while the source is idle. It was reported when it
// was new; reading it again says nothing about the source's health.
func TestAdGuardIdleSourceWithAnUnusableNewestRowStaysHealthy(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	rows := adGuardRows(base, "before", 5)
	rows[4]["question"] = map[string]any{"name": ""}
	h.fake.add(rows...)
	h.poll(3)
	h.wantStored(4)
	h.wantHealth("healthy")
	if got := strings.Count(h.activity(), "Skipped 1 AdGuard"); got != 1 {
		t.Fatalf("the skipped row was reported %d times: %s", got, h.activity())
	}

	// A newer unusable row, with nothing usable beside it, is still an error.
	bad := adGuardRow(base.Add(time.Minute), "")
	h.fake.add(bad)
	h.poll(1)
	h.wantHealth("error")
	h.fake.add(adGuardRow(base.Add(2*time.Minute), "after.example"))
	h.poll(1)
	h.wantStored(5)
	h.wantHealth("healthy")
}

// An appliance clock more than an hour ahead never sets the watermark. That must not
// read as a restart on every poll.
func TestAdGuardClockFarAheadDoesNotRestartCatchUp(t *testing.T) {
	h := newAdGuardHarness(t)
	ahead := time.Now().UTC().Add(3 * time.Hour).Truncate(time.Second)
	h.fake.add(adGuardRows(ahead, "before", 3)...)
	h.poll(1)
	h.restartCore()
	h.fake.add(adGuardRows(ahead.Add(time.Minute), "outage", 2400)...)
	h.poll(3)
	h.wantStored(3 + 2400)

	h.fake.hook(nil) // resets the request count
	h.poll(1)
	if h.fake.requests != adGuardMaxQueries/adGuardPageSize {
		t.Fatalf("an idle poll made %d requests, want %d", h.fake.requests, adGuardMaxQueries/adGuardPageSize)
	}
	h.fake.add(adGuardRow(ahead.Add(time.Hour), "live.example"))
	h.poll(1)
	h.wantStored(3 + 2400 + 1)
	h.wantHealth("healthy")
}

// Upgrading Core and AdGuard Home at the same time changes the row and the ID rule
// together: the stored ID covers rule, filterId and the client name.
func TestAdGuardUpgradingCoreAndAdGuardTogetherDoesNotDuplicateNamedClients(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "blocked", 10)
	for _, row := range rows {
		row["client_info"] = map[string]any{"name": "tablet"}
		row["rules"] = []any{map[string]any{"filter_list_id": 7, "text": "||blocked.example^"}}
		row["rule"], row["filterId"] = "||blocked.example^", 7
	}
	h.fake.add(rows...)
	h.storeAsEarlierBuild()
	h.fake.mu.Lock()
	for _, row := range rows {
		delete(row, "rule")
		delete(row, "filterId")
	}
	h.fake.mu.Unlock()
	h.poll(2)
	h.wantStored(10)
}

func TestAdGuardStoredIDLookupFailureIsReturned(t *testing.T) {
	query := AdGuardQuery{Time: adGuardBase(), Client: "192.0.2.10", ClientInfo: AdGuardClient{Name: "tablet"},
		Question: AdGuardQuestion{Name: "named.example", Type: "A"}}
	failure := errors.New("synthetic read failure")
	id, err := adGuardStoredEventID(query, stableAdGuardEventID(query), func(string) (bool, error) { return false, failure })
	if !errors.Is(err, failure) || id != "" {
		t.Fatalf("failed lookup = %q, %v; want the read error", id, err)
	}
}

// The last allowed attempt can fail after everything reachable was already stored.
func TestAdGuardFailedLastCatchUpBatchReportsAGapOnlyWithUnseenRows(t *testing.T) {
	for name, missed := range map[string]int{"everything stored": 0, "rows missed": 2500} {
		t.Run(name, func(t *testing.T) {
			h := newAdGuardHarness(t)
			base := adGuardBase()
			h.fake.add(adGuardRow(base.Add(-time.Hour), "oldest.example"))
			h.poll(1)
			for i := range 3 { // Below the bound, so that all of it is stored.
				h.fake.add(adGuardRows(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("before-%d", i), 900)...)
				h.poll(1)
			}
			h.wantStored(1 + 2700)
			h.fake.add(adGuardRows(base.Add(time.Hour), "missed", missed)...)
			h.restartCore()
			h.poll(1) // newest batch and one older batch
			h.poller.catchUpLeft = 1
			h.fake.hook(func(_ int, w http.ResponseWriter, r *http.Request) bool {
				if r.URL.Query().Get("older_than") == h.poller.catchUpCursor {
					w.WriteHeader(http.StatusInternalServerError)
					return true
				}
				return false
			})
			h.poll(1)
			if h.poller.catchUpLeft != 0 || !strings.Contains(h.activity(), "catch-up attempt failed") {
				t.Fatalf("the last attempt did not fail as arranged: %s", h.activity())
			}
			if got, want := strings.Contains(h.activity(), "coverage gap"), missed > 0; got != want {
				t.Fatalf("gap reported = %v, want %v: %s", got, want, h.activity())
			}
		})
	}
}

func FuzzAdGuardResponseDecode(f *testing.F) {
	for _, file := range []string{"querylog-v0.107.80.json", "querylog-v1.0.x.json"} {
		body, err := os.ReadFile(filepath.Join("testdata", "adguard", file))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(body)
	}
	for _, seed := range []string{
		`{}`, `[]`, `{"data":null}`, `{"data":[null,7,"x",{}],"oldest":""}`,
		`{"data":[{"time":"2026-12-20T08:00:00Z","client":"192.0.2.1","question":{"name":"a.example","type":"TXT"},"answer":[{"type":"TXT","value":"\"a\\","ttl":-1}]}]}`,
		`{"data":[{"time":"0001-01-01T00:00:00Z","client":[],"rules":["x",{"text":1}]}]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		var response AdGuardResponse
		if json.Unmarshal(body, &response) != nil {
			return
		}
		for _, query := range response.Data {
			event := (&AdGuardPoller{}).adguardQueryToEvent(query)
			if event == nil {
				continue
			}
			if event.Timestamp.IsZero() || event.EventID == "" {
				t.Fatalf("event without a time or ID: %+v", event)
			}
			var metadata struct {
				Answers []string `json:"dns_answers"`
				Records []struct {
					Type, Data string
				} `json:"dns_answer_records"`
			}
			if err := json.Unmarshal([]byte(event.Metadata), &metadata); err != nil {
				t.Fatalf("metadata is not JSON: %v", err)
			}
			if len(metadata.Answers) > 32 || len(metadata.Records) > 16 {
				t.Fatalf("answers=%d records=%d", len(metadata.Answers), len(metadata.Records))
			}
			for _, record := range metadata.Records {
				if len(record.Data) > 255 || len(record.Type) > 32 {
					t.Fatalf("unbounded record %+v", record)
				}
				for _, c := range []byte(record.Type + record.Data) {
					if c < 0x20 || c > 0x7e {
						t.Fatalf("unprintable record %q", record)
					}
				}
				if record.Type == "TXT" && !strings.HasPrefix(record.Data, "length=") {
					t.Fatalf("TXT content kept: %q", record.Data)
				}
			}
		}
	})
}

// TestAdGuardLive reads a real AdGuard Home. It is skipped unless the owner sets
// VEDETTA_ADGUARD_LIVE_URL; VEDETTA_ADGUARD_LIVE_USER and VEDETTA_ADGUARD_LIVE_PASS
// are optional. It only issues GET /control/querylog and prints counts, never rows,
// client addresses, or credentials.
func TestAdGuardLive(t *testing.T) {
	baseURL := os.Getenv("VEDETTA_ADGUARD_LIVE_URL")
	if baseURL == "" {
		t.Skip("set VEDETTA_ADGUARD_LIVE_URL to test against a running AdGuard Home")
	}
	h := newAdGuardHarness(t)
	h.poller.client = NewAdGuardHTTPClient(baseURL, os.Getenv("VEDETTA_ADGUARD_LIVE_USER"), os.Getenv("VEDETTA_ADGUARD_LIVE_PASS"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	batch, err := h.poller.client.fetchQueryBatch(ctx, 250, "")
	if err != nil {
		// The transport error names the endpoint, so report only that it failed.
		t.Fatal("live query-log read failed; check the URL and the credential variables")
	}
	if len(batch.Queries) == 0 {
		t.Fatal("the live query log is empty; send a few DNS queries first")
	}
	usable, records := 0, 0
	for i, query := range batch.Queries {
		if i > 0 && query.Time.After(batch.Queries[i-1].Time) {
			t.Errorf("row %d is newer than the row before it", i)
		}
		if event := h.poller.adguardQueryToEvent(query); event != nil {
			usable++
			if strings.Contains(event.Metadata, `"dns_answer_records"`) {
				records++
			}
		}
	}
	if usable != len(batch.Queries) {
		t.Errorf("%d of %d live rows were not usable", len(batch.Queries)-usable, len(batch.Queries))
	}
	h.poll(1)
	h.wantHealth("healthy")
	t.Logf("live rows=%d usable=%d with answer records=%d", len(batch.Queries), usable, records)
}
