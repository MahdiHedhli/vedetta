package validation

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

var (
	repoRoot = filepath.Join("..", "..", "..")
	report   = Report{Schema: Schema, Cases: []CaseReport{}}
	cleanups []func()
)

// TestMain writes the report. With VEDETTA_VALIDATION_REQUIRED=1 a run that left
// out any case, or has nowhere to write its report, fails.
func TestMain(m *testing.M) {
	log.SetOutput(io.Discard)
	middleware.DefaultLogger = func(next http.Handler) http.Handler { return next }
	// Without this, store.Open finds no migrations from here and uses its built-in
	// schema. buildTemplate checks that the migrations were applied.
	if dir, err := filepath.Abs(filepath.Join(repoRoot, "siem", "migrations")); err == nil {
		os.Setenv("VEDETTA_MIGRATIONS_DIR", dir)
	}
	code := m.Run()
	for _, cleanup := range cleanups {
		cleanup()
	}
	path, required := os.Getenv("VEDETTA_VALIDATION_REPORT"), os.Getenv("VEDETTA_VALIDATION_REQUIRED") == "1"
	if path != "" {
		if err := os.WriteFile(path, append(mustJSON(report), '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "validation report:", err)
			code = 1
		}
	}
	if required {
		set, err := Load("testdata", repoRoot)
		if path == "" || err != nil || len(report.Cases) != set.Manifest.TotalCases {
			fmt.Fprintf(os.Stderr, "validation is required, but %d of %d cases ran (report %q, fixtures: %v)\n",
				len(report.Cases), set.Manifest.TotalCases, path, err)
			code = 1
		}
	}
	os.Exit(code)
}

// TestFixtures runs every case of every suite in the manifest.
func TestFixtures(t *testing.T) {
	set, err := Load("testdata", repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	report.ManifestSHA256 = set.ManifestSHA256
	used := map[string]bool{"": true}
	for _, fixture := range set.Fixtures {
		base := fixedBase
		if fixture.Recent {
			base = time.Now().UTC().Truncate(time.Hour).AddDate(0, 0, -10)
		}
		for _, item := range fixture.Cases {
			used[item.Driver] = true
			t.Run(item.ID, func(t *testing.T) {
				entry := CaseReport{ID: item.ID, Suite: fixture.Suite, Status: "fail"}
				defer func() {
					if !t.Failed() && !t.Skipped() && entry.EventsSent > 0 {
						entry.Status = "pass"
					}
					report.Cases = append(report.Cases, entry)
				}()
				run := &runner{core: newCore(t, base), set: set, fixture: fixture, item: item}
				run.play()
				entry.EventsSent, entry.Dispositions = run.sent.Total(), run.sent
			})
		}
	}
	for name := range drivers {
		if !used[name] {
			t.Errorf("no case uses driver %q", name)
		}
	}
}

// runner plays one case.
type runner struct {
	*core
	set     Set
	fixture Fixture
	item    Case
}

func (r *runner) play() {
	r.t.Helper()
	driver, ok := drivers[r.item.Driver]
	if !ok {
		r.t.Fatalf("unknown driver %q", r.item.Driver)
	}
	r.apply(r.item.Setup)
	driver(r)
	if got, want := r.sent, r.item.Expect.Dispositions(); got != want {
		r.t.Errorf("dispositions = %+v, want %+v", got, want)
	}
	r.checkCounters()
	r.checkDetections()
}

// batches expands the case's events and splits them into requests.
func (r *runner) batches() [][]record {
	r.t.Helper()
	var out [][]record
	last := ""
	for i, event := range r.item.Events {
		for _, item := range r.records(event, i) {
			if event.Batch != "" && event.Batch == last {
				out[len(out)-1] = append(out[len(out)-1], item)
				continue
			}
			last = event.Batch
			out = append(out, []record{item})
		}
	}
	return out
}

// pass delivers the whole case once and checks each event's disposition.
func (r *runner) pass(ctx context.Context, number int) {
	r.t.Helper()
	batches := r.batches()
	for _, batch := range batches {
		if name := batch[0].event.Cut; name != "" {
			r.deliverCut(name, batches, batch, number)
			continue
		}
		r.expectDelivery(batch, number, func() []delivery { return []delivery{r.deliver(ctx, batch)} })
	}
}

// deliverCut sends the named batch as a body that ends in the middle of a record.
func (r *runner) deliverCut(name string, batches [][]record, cut []record, number int) {
	r.t.Helper()
	index := slices.IndexFunc(batches, func(batch []record) bool { return batch[0].event.Batch == name })
	if index < 0 {
		r.t.Fatalf("no batch %q to cut", name)
	}
	path, credential, body := r.request(batches[index])
	cut[0].origin, cut[0].ref = batches[index][0].origin, ""
	r.expectDelivery(cut, number, func() []delivery {
		response := send(r.t.Context(), r.router, http.MethodPost, path, r.tokens[credential], nil, body[:len(body)*3/5])
		if response.Code != http.StatusBadRequest {
			r.t.Errorf("cut body was answered with %d", response.Code)
		}
		return []delivery{r.readResponse(cut[0].origin, response.Code, response.Body.Bytes())}
	})
}

// expectDelivery runs one delivery of a batch, or several at once that count as
// the passes from number on, and checks the response and the stored rows against
// what each event wants.
func (r *runner) expectDelivery(batch []record, number int, act func() []delivery) {
	r.t.Helper()
	before, started := r.storedRows(), time.Now().UTC().Truncate(time.Second)
	results := act()
	after := r.storedRows()

	var want Dispositions
	reasons, inserted := map[string]int{}, map[string]int{}
	overLimit := false
	for _, item := range batch {
		for i := range results {
			wanted := item.event.Want[number+i]
			if err := want.Add(wanted, 1); err != nil {
				r.t.Fatal(err)
			}
			kind, reason, _ := strings.Cut(wanted, ":")
			if reason != "" {
				reasons[reason]++
				overLimit = overLimit || strings.HasSuffix(reason, "_too_long") || strings.HasSuffix(reason, "_too_large")
			}
			if kind == "inserted" {
				inserted[item.ref]++
			}
		}
	}

	// What Core reports.
	var got processing.BatchAccounting
	for _, result := range results {
		got.Received += result.accounting.Received
		got.AddDispositions(result.accounting)
		if len(results) == 1 {
			r.checkStatus(batch[0].origin, result.status, want, overLimit)
		}
	}
	gotDispositions := Dispositions{Inserted: got.Inserted, Duplicate: got.Duplicates, Rejected: got.Rejected, Merged: got.Merged, Failed: got.Failed}
	if gotDispositions != want || got.Received != want.Total() {
		r.t.Errorf("%s: Core reports %d received as %+v, want %+v", batch[0].ref, got.Received, gotDispositions, want)
	}
	if got.RejectReasons == nil {
		got.RejectReasons = map[string]int{}
	}
	if !reflect.DeepEqual(got.RejectReasons, reasons) {
		r.t.Errorf("%s: reject reasons = %v, want %v", batch[0].ref, got.RejectReasons, reasons)
	}

	// What Core stored: exactly the inserted events, once, and nothing else.
	seen := map[string]bool{}
	for _, item := range batch {
		if item.ref == "" || seen[item.ref] {
			continue
		}
		seen[item.ref] = true
		if added := len(after[item.ref]) - len(before[item.ref]); added != inserted[item.ref] {
			r.t.Errorf("%s: %d rows were stored, want %d", item.ref, added, inserted[item.ref])
		}
		if len(after[item.ref]) > 1 {
			r.t.Errorf("%s: is stored %d times", item.ref, len(after[item.ref]))
		}
		if inserted[item.ref] == 1 && len(after[item.ref]) == 1 {
			r.checkRow(item, after[item.ref][0], started)
		}
	}
	if added := countRows(after) - countRows(before); added != want.Inserted {
		r.t.Errorf("%s: %d rows were stored in all, want %d", batch[0].ref, added, want.Inserted)
	}

	r.sent.Inserted += got.Inserted
	r.sent.Duplicate += got.Duplicates
	r.sent.Rejected += got.Rejected
	r.sent.Merged += got.Merged
	r.sent.Failed += got.Failed
	source := r.source(batch[0].origin, batch[0].sensor)
	total := r.bySource[source]
	total.Received += got.Received
	total.AddDispositions(got)
	r.bySource[source] = total
}

func countRows(rows map[string][]storedRow) int {
	total := 0
	for _, group := range rows {
		total += len(group)
	}
	return total
}

// checkStatus pins the status code, because senders decide by it what to resend.
func (r *runner) checkStatus(origin string, status int, want Dispositions, overLimit bool) {
	r.t.Helper()
	expected := http.StatusOK
	switch {
	case status == http.StatusBadRequest && want.Total() == 1 && want.Rejected == 1:
		return // checked by deliverCut
	case want.Failed > 0:
		expected = http.StatusInternalServerError
	case origin == "collector" && want.Inserted+want.Duplicate == 0 && !overLimit:
		expected = http.StatusUnprocessableEntity
	case origin == "collector":
		expected = http.StatusAccepted
	}
	if status != expected {
		r.t.Errorf("status = %d, want %d", status, expected)
	}
}

// checkRow checks the event time, the owner at that time and the fields that only
// Core may set, for every stored event of every case.
func (r *runner) checkRow(item record, row storedRow, started time.Time) {
	r.t.Helper()
	if item.storedAt.IsZero() {
		if row.timestamp.Before(started) || row.timestamp.After(time.Now()) {
			r.t.Errorf("%s: stored at %s, want the time of receipt", item.ref, row.timestamp)
		}
	} else if difference := row.timestamp.Sub(item.storedAt).Abs(); difference > time.Microsecond {
		r.t.Errorf("%s: stored at %s, want %s", item.ref, row.timestamp, item.storedAt)
	}
	owner := r.devices[item.event.Owner]
	if item.event.Owner != "" && owner == "" {
		r.t.Fatalf("%s: owner %q is not a device of this case", item.ref, item.event.Owner)
	}
	if row.deviceID != owner {
		r.t.Errorf("%s: belongs to device %q, want %q (%s)", item.ref, row.deviceID, owner, item.event.Owner)
	}
	sensor := ""
	if item.origin == "sensor_dns" {
		sensor = item.sensor
	}
	if row.origin != item.origin || row.sensorID != sensor {
		r.t.Errorf("%s: origin %q from sensor %q, want %q from %q", item.ref, row.origin, row.sensorID, item.origin, sensor)
	}
	hash := "unknown"
	if row.sourceIP != "" {
		var err error
		if hash, err = r.db.SourceHash(context.Background(), row.sourceIP); err != nil || strings.Contains(hash, row.sourceIP) {
			r.t.Fatalf("source hash %q: %v", hash, err)
		}
	}
	if row.sourceHash != hash {
		r.t.Errorf("%s: source hash is %q, want Core's %q", item.ref, row.sourceHash, hash)
	}
	for name, want := range item.event.Stored {
		if text, ok := want.(string); ok {
			want = expand(text)
		}
		if got := row.value(name); string(mustJSON(got)) != string(mustJSON(want)) {
			r.t.Errorf("%s: %s = %s, want %s", item.ref, name, mustJSON(got), mustJSON(want))
		}
	}
}

// checkCounters compares the sum of all responses with the stored counters and
// with what detection health shows, and the states that the case names.
func (r *runner) checkCounters() {
	r.t.Helper()
	response := send(r.t.Context(), r.router, http.MethodGet, "/api/v1/health/detection", r.tokens["admin"], nil, nil)
	var health struct {
		Sources []struct {
			ID       string                    `json:"id"`
			State    string                    `json:"state"`
			Counters *store.CollectionCounters `json:"counters"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &health); err != nil || response.Code != http.StatusOK {
		r.t.Fatalf("detection health: %d %v", response.Code, err)
	}
	shown, states := map[string]store.CollectionCounters{}, map[string]string{}
	for _, source := range health.Sources {
		states[source.ID] = source.State
		if source.Counters != nil {
			shown[source.ID] = *source.Counters
		}
	}
	for source, want := range r.item.Expect.Health {
		if states[source] != want {
			r.t.Errorf("%s: detection health shows the state %q, want %q", source, states[source], want)
		}
	}
	for source, sent := range r.bySource {
		if source == "unifi_rest" {
			continue // this connector has health of its own and no intake counters
		}
		want := sent.CounterDelta()
		got := r.counters(source)
		if got.Received != got.Inserted+got.Duplicates+got.Rejected+got.Merged+got.Failed {
			r.t.Errorf("%s: counters do not add up: %+v", source, got)
		}
		if got.Received != want.Received || got.Inserted != want.Inserted || got.Duplicates != want.Duplicates ||
			got.Rejected != want.Rejected || got.Merged != want.Merged || got.Failed != want.Failed {
			r.t.Errorf("%s: counters = %+v, responses add up to %+v", source, got, want)
		}
		if shown[source] != got {
			r.t.Errorf("%s: detection health shows %+v, counters are %+v", source, shown[source], got)
		}
	}
	for source, counters := range shown {
		if _, sent := r.bySource[source]; !sent && counters.Received != 0 {
			r.t.Errorf("%s: %d records were counted for a source that sent none", source, counters.Received)
		}
	}
}

// checkDetections compares all evidence and all findings with the fixture.
func (r *runner) checkDetections() {
	r.t.Helper()
	evidence := r.detections(`SELECT detector, COUNT(*), 0, 0 FROM event_detection_evidence GROUP BY detector ORDER BY detector`)
	if want := normalized(r.item.Expect.Evidence); !slices.Equal(evidence, want) {
		r.t.Errorf("evidence = %+v, want %+v", evidence, want)
	}
	findings := r.detections(`SELECT detector, COUNT(*), disposition = 'suppressed', SUM(occurrence_count)
		FROM findings GROUP BY detector, disposition ORDER BY detector, disposition`)
	want := normalized(r.item.Expect.Findings)
	for i := range min(len(findings), len(want)) {
		if want[i].Occurrences == 0 {
			findings[i].Occurrences = 0
		}
	}
	if !slices.Equal(findings, want) {
		r.t.Errorf("findings = %+v, want %+v", findings, want)
	}
}

func (r *runner) detections(query string) []Finding {
	r.t.Helper()
	rows, err := r.db.Query(query)
	if err != nil {
		r.t.Fatal(err)
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var item Finding
		if err := rows.Scan(&item.Detector, &item.Count, &item.Suppressed, &item.Occurrences); err != nil {
			r.t.Fatal(err)
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatal(err)
	}
	return out
}

func normalized(items []Finding) []Finding {
	out := append([]Finding{}, items...)
	slices.SortFunc(out, func(a, b Finding) int {
		if order := strings.Compare(a.Detector, b.Detector); order != 0 || a.Suppressed == b.Suppressed {
			return order
		} else if b.Suppressed {
			return -1
		}
		return 1
	})
	return out
}
