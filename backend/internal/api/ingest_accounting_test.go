package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// setupFileServer uses a file-backed database: a cancelled or expired context can
// retire a pooled connection, and an in-memory database dies with its connection.
func setupFileServer(t testing.TB) (*Server, *store.DB) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "accounting.db"))
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return &Server{DB: db, SetupCode: testSetupCode}, db
}

func postRaw(router http.Handler, path, token, sensorID string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if sensorID != "" {
		req.Header.Set("X-Sensor-ID", sensorID)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func postSensorDNS(t testing.TB, router http.Handler, token, sensorID string, queries []map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"sensor_id": sensorID, "queries": queries})
	if err != nil {
		t.Fatal(err)
	}
	return postRaw(router, "/api/v1/sensor/dns", token, sensorID, body)
}

func decodeBody(t testing.TB, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	return body
}

func wantFields(t testing.TB, body map[string]any, want map[string]int) {
	t.Helper()
	for key, value := range want {
		if body[key] != float64(value) {
			t.Errorf("%s = %v, want %d (body %v)", key, body[key], value, body)
		}
	}
}

func wantReasons(t testing.TB, body map[string]any, want map[string]int) {
	t.Helper()
	reasons, _ := body["reject_reasons"].(map[string]any)
	if reasons == nil || len(reasons) != len(want) {
		t.Fatalf("reject_reasons = %v, want %v", body["reject_reasons"], want)
	}
	for reason, count := range want {
		if reasons[reason] != float64(count) {
			t.Errorf("reject_reasons[%s] = %v, want %d", reason, reasons[reason], count)
		}
	}
}

type counterRow struct {
	received, inserted, duplicate, rejected, merged, failed, truncated int64
	sourceDropped, captureDropped                                      int64
	lastReason                                                         string
}

// readCounters reads the table directly so these tests also pin its column names.
func readCounters(t testing.TB, db *store.DB, sourceID string) counterRow {
	t.Helper()
	var row counterRow
	err := db.QueryRow(`SELECT received_total, inserted_total, duplicate_total, rejected_total, merged_total,
		failed_total, truncated_total, source_dropped_total, capture_dropped_total, last_reject_reason
		FROM collection_source_counters WHERE source_id = ?`, sourceID).Scan(
		&row.received, &row.inserted, &row.duplicate, &row.rejected, &row.merged,
		&row.failed, &row.truncated, &row.sourceDropped, &row.captureDropped, &row.lastReason)
	if err != nil {
		t.Fatalf("read counters for %s: %v", sourceID, err)
	}
	if row.received != row.inserted+row.duplicate+row.rejected+row.merged+row.failed {
		t.Fatalf("counter buckets for %s do not sum to received: %+v", sourceID, row)
	}
	return row
}

func eventCount(t testing.TB, db *store.DB) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

const observedMillis = int64(1773310272123)

func dnsRow(domain string, extra map[string]any) map[string]any {
	row := map[string]any{
		"timestamp": observedMillis, "domain": domain, "query_type": "A",
		"client_ip": "192.0.2.77", "server_ip": "192.0.2.53", "source": "passive_capture",
	}
	for key, value := range extra {
		row[key] = value
	}
	return row
}

func overLongDomain() string { return strings.Repeat("a.", 512) + "example" }

func TestSensorDNSAccountsEveryRow(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-accounting")
	noClient := dnsRow("no-client.example", nil)
	delete(noClient, "client_ip")
	rows := []map[string]any{
		dnsRow("valid.example", map[string]any{"observation_id": "obs-1"}),
		dnsRow("valid.example", map[string]any{"observation_id": "obs-1"}),
		noClient,
		dnsRow(overLongDomain(), nil),
		dnsRow("echo.example", map[string]any{"observation_id": "obs-2", "direction": "query"}),
		dnsRow("echo.example", map[string]any{"observation_id": "obs-3", "direction": "response", "answers": []string{"198.51.100.10"}}),
	}

	w := postSensorDNS(t, router, token, "sensor-accounting", rows)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	wantFields(t, body, map[string]int{
		"received": 6, "accepted": 3, "inserted": 2, "duplicates": 1, "rejected": 2, "merged": 1, "truncated": 0,
	})
	wantReasons(t, body, map[string]int{"missing_client": 1, "domain_too_long": 1})
	if got := eventCount(t, db); got != 2 {
		t.Errorf("stored %d events, want 2", got)
	}
	got := readCounters(t, db, "sensor:sensor-accounting")
	want := counterRow{received: 6, inserted: 2, duplicate: 1, rejected: 2, merged: 1, lastReason: "domain_too_long"}
	if got != want {
		t.Fatalf("counters = %+v, want %+v", got, want)
	}

	// Counters are cumulative per delivery: a full replay adds only duplicates.
	if w := postSensorDNS(t, router, token, "sensor-accounting", rows); w.Code != http.StatusOK {
		t.Fatalf("replay = %d: %s", w.Code, w.Body.String())
	}
	got = readCounters(t, db, "sensor:sensor-accounting")
	want = counterRow{received: 12, inserted: 2, duplicate: 4, rejected: 4, merged: 2, lastReason: "domain_too_long"}
	if got != want {
		t.Fatalf("counters after replay = %+v, want %+v", got, want)
	}
}

func TestOversizeFieldRejectedNotRetried(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		row          map[string]any
	}{
		{"domain", "domain_too_long", dnsRow(overLongDomain(), nil)},
		{"process", "field_too_long", dnsRow("process.example", map[string]any{"process": strings.Repeat("p", 257)})},
		{"query type", "field_too_long", dnsRow("type.example", map[string]any{"query_type": strings.Repeat("A", 65)})},
		{"observation id", "field_too_long", dnsRow("obs.example", map[string]any{"observation_id": strings.Repeat("o", 65)})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, db := setupFileServer(t)
			router := NewRouter(srv)
			token := registerTestSensor(t, router, "sensor-oversize")
			w := postSensorDNS(t, router, token, "sensor-oversize", []map[string]any{tc.row})
			if w.Code != http.StatusOK {
				t.Fatalf("a permanent rejection must not look retryable: %d %s", w.Code, w.Body.String())
			}
			body := decodeBody(t, w)
			wantFields(t, body, map[string]int{"received": 1, "accepted": 0, "rejected": 1})
			wantReasons(t, body, map[string]int{tc.reason: 1})
			if got := eventCount(t, db); got != 0 {
				t.Errorf("stored %d events, want none", got)
			}
			if row := readCounters(t, db, "sensor:sensor-oversize"); row.rejected != 1 || row.failed != 0 || row.lastReason != tc.reason {
				t.Errorf("counters = %+v", row)
			}
		})
	}
}

// 172 bytes on the wire, 491 as text once every byte that is not UTF-8 has
// become U+FFFD.
func TestSensorDNSKeepsLongWireNames(t *testing.T) {
	srv, db := setupFileServer(t)
	srv.Processor = processing.NewProcessor(db, dnsintel.NewEnricher(nil))
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-wire")
	domain := strings.Repeat(strings.Repeat("\xff", 40)+".", 4) + "example"
	w := postSensorDNS(t, router, token, "sensor-wire", []map[string]any{dnsRow(domain, nil)})
	wantFields(t, decodeBody(t, w), map[string]int{"received": 1, "inserted": 1, "rejected": 0})
	result, err := db.QueryEvents(store.EventQueryParams{})
	if err != nil || result.Total != 1 || !slices.Contains(result.Events[0].Tags, "dns_tunnel") {
		t.Fatalf("stored = %+v err=%v", result.Events, err)
	}
}

// Most public names answer with an alias before the address. The rebinding detector
// looks at one address per response, so it must be given one.
func TestSensorDNSDetectsRebindingBehindAlias(t *testing.T) {
	srv, db := setupFileServer(t)
	srv.Processor = processing.NewProcessor(db, dnsintel.NewEnricher(nil))
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-rebinding")
	for i, answers := range [][]string{{"alias.example", "198.51.100.10"}, {"alias.example", "192.168.1.20"}} {
		w := postSensorDNS(t, router, token, "sensor-rebinding", []map[string]any{
			dnsRow("rebind.example", map[string]any{"observation_id": fmt.Sprint("obs-", i), "timestamp": observedMillis + int64(i)*60_000, "answers": answers}),
		})
		wantFields(t, decodeBody(t, w), map[string]int{"inserted": 1})
	}
	result, err := db.QueryEvents(store.EventQueryParams{Domain: "rebind.example", Sort: "timestamp", Order: "asc"})
	if err != nil || result.Total != 2 {
		t.Fatalf("total=%d err=%v", result.Total, err)
	}
	first, second := result.Events[0], result.Events[1]
	if first.ResolvedIP != "198.51.100.10" || slices.Contains(first.Tags, "dns_rebinding") {
		t.Errorf("public response: resolved %q tags %v", first.ResolvedIP, first.Tags)
	}
	if second.ResolvedIP != "192.168.1.20" || !slices.Contains(second.Tags, "dns_rebinding") {
		t.Errorf("private response: resolved %q tags %v", second.ResolvedIP, second.Tags)
	}
	// Redelivery must find rows that were stored when ResolvedIP held the alias.
	asSent := models.Event{SourceIP: "192.0.2.77", ServerIP: "192.0.2.53", Domain: "rebind.example", QueryType: "A", DNSSource: "passive_capture"}
	if want := deterministicSensorDNSObservationEventID("sensor-rebinding", time.UnixMilli(observedMillis).UTC(), asSent,
		[]string{"alias.example", "198.51.100.10"}, "", "", "", "obs-0"); first.EventID != want {
		t.Errorf("event id = %s, want %s: it depends on the chosen answer", first.EventID, want)
	}
}

// A row that was folded into another shares its fate. Counting it as merged when the
// event was not stored would count it again for every retry.
func TestMergedRowsShareTheOutcomeOfTheirEvent(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-merged")
	if _, err := db.Exec(`CREATE TRIGGER refuse_event BEFORE INSERT ON events
		WHEN NEW.domain = 'broken.example' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	for _, domain := range []string{"stored.example", "broken.example"} {
		rows = append(rows,
			dnsRow(domain, map[string]any{"observation_id": domain + "-q", "direction": "query"}),
			dnsRow(domain, map[string]any{"observation_id": domain + "-r", "direction": "response", "answers": []string{"198.51.100.10"}}))
	}
	// Refused only by the processor, after it was merged.
	refused := strings.Repeat("\u0250", 32)
	rows = append(rows,
		dnsRow("refused.example", map[string]any{"query_type": refused, "direction": "query"}),
		dnsRow("refused.example", map[string]any{"query_type": refused, "direction": "response"}))

	w := postSensorDNS(t, router, token, "sensor-merged", rows)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want a retryable 500: %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	wantFields(t, body, map[string]int{"received": 6, "inserted": 1, "merged": 1, "failed": 2, "rejected": 2, "duplicates": 0})
	wantReasons(t, body, map[string]int{"field_too_long": 2})

	if _, err := db.Exec(`DROP TRIGGER refuse_event`); err != nil {
		t.Fatal(err)
	}
	w = postSensorDNS(t, router, token, "sensor-merged", rows)
	if w.Code != http.StatusOK {
		t.Fatalf("retry = %d: %s", w.Code, w.Body.String())
	}
	wantFields(t, decodeBody(t, w), map[string]int{"received": 6, "inserted": 1, "merged": 2, "rejected": 2, "duplicates": 1})
	want := counterRow{received: 12, inserted: 2, duplicate: 1, rejected: 4, merged: 3, failed: 2, lastReason: "field_too_long"}
	if got := readCounters(t, db, "sensor:sensor-merged"); got != want {
		t.Fatalf("counters = %+v, want %+v", got, want)
	}
}

func TestMergedRowsFailWithoutAProcessor(t *testing.T) {
	events := deduplicateGatewayEchoes([]models.Event{
		{Domain: "a.example", ResolvedIP: "192.0.2.1"}, {Domain: "a.example"}, {Domain: "b.example"},
	})
	accounting := processing.BatchAccounting{Received: 3}
	summary := (&Server{}).processEvents(t.Context(), events, "sensor_dns", "s")
	accounting.AddDispositions(summary.BatchAccounting)
	accountMerged(&accounting, events, summary.Results)
	if accounting.Failed != 3 || accounting.Merged != 0 {
		t.Fatalf("accounting = %+v", accounting)
	}
}

// Without a time, a row is stored under the time Core received it. That needs an
// observation ID: without one, a retry and a second identical query look the same.
func TestSensorDNSWithoutTimestamp(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-untimed")
	untimed := func(domain string, extra map[string]any) map[string]any {
		row := dnsRow(domain, extra)
		delete(row, "timestamp")
		return row
	}
	rows := []map[string]any{
		untimed("untimed.example", map[string]any{"observation_id": "obs-1"}),
		untimed("untimed.example", map[string]any{"observation_id": "obs-2", "timestamp": 0}),
		untimed("unidentified.example", nil),
		untimed("unidentified.example", map[string]any{"observation_id": "  "}),
	}
	before := time.Now().UTC().Add(-time.Second)
	w := postSensorDNS(t, router, token, "sensor-untimed", rows)
	wantFields(t, decodeBody(t, w), map[string]int{"received": 4, "inserted": 2, "rejected": 2})
	wantReasons(t, decodeBody(t, w), map[string]int{"missing_event_identity": 2})
	result, err := db.QueryEvents(store.EventQueryParams{})
	if err != nil || result.Total != 2 {
		t.Fatalf("total=%d err=%v", result.Total, err)
	}
	for _, event := range result.Events {
		if event.Timestamp.Before(before) || event.Timestamp.After(time.Now().Add(time.Second)) {
			t.Errorf("stored at %s, want the time of receipt", event.Timestamp)
		}
	}
	w = postSensorDNS(t, router, token, "sensor-untimed", rows)
	wantFields(t, decodeBody(t, w), map[string]int{"inserted": 0, "duplicates": 2, "rejected": 2})
}

func sensorHealth(t *testing.T, db *store.DB, sourceID string) (status, lastError string, succeeded bool) {
	t.Helper()
	health, err := db.ListCollectionSourceHealth(t.Context(), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range health {
		if source.SourceID == sourceID {
			return source.Status, source.Error, source.LastSuccess != nil
		}
	}
	return "", "", false
}

// A delivery from which nothing was accepted is no proof of healthy collection.
func TestSensorDNSWithoutAcceptedRowsIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"refused by the handler": `{"queries":[{"domain":"x.example"},7]}`,
		// This query type passes the first check and grows when it is upper-cased.
		"refused by the processor": `{"queries":[{"timestamp":1773310272123,"client_ip":"192.0.2.7","domain":"x.example","query_type":"` + strings.Repeat("\u0250", 32) + `"}]}`,
		"not decodable":            `{"queries":`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, db := setupFileServer(t)
			router := NewRouter(srv)
			token := registerTestSensor(t, router, "sensor-refused")
			postRaw(router, "/api/v1/sensor/dns", token, "sensor-refused", []byte(body))
			status, message, succeeded := sensorHealth(t, db, "sensor:sensor-refused")
			if status != "error" || message == "" || succeeded {
				t.Fatalf("health = %q %q succeeded=%v, want an error", status, message, succeeded)
			}

			if w := postSensorDNS(t, router, token, "sensor-refused", []map[string]any{dnsRow("good.example", nil), dnsRow("", nil)}); w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			if status, _, succeeded := sensorHealth(t, db, "sensor:sensor-refused"); status != "healthy" || !succeeded {
				t.Fatalf("health after an accepted row = %q succeeded=%v", status, succeeded)
			}
			// An empty delivery says nothing either way.
			if w := postSensorDNS(t, router, token, "sensor-refused", []map[string]any{}); w.Code != http.StatusOK {
				t.Fatalf("status = %d", w.Code)
			}
			if status, _, _ := sensorHealth(t, db, "sensor:sensor-refused"); status != "healthy" {
				t.Fatalf("health after an empty delivery = %q", status)
			}
		})
	}
}

func TestSensorDNSMixedBatchIsolatesBadRows(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-mixed")
	answers := make([]string, 40)
	for i := range answers {
		answers[i] = fmt.Sprintf("answer-%d.example", i)
	}
	rows := []map[string]any{
		dnsRow("first.example", nil),
		dnsRow("wrong-type.example", map[string]any{"client_ip": 7}),
		dnsRow("", nil),
		dnsRow("many-answers.example", map[string]any{"answers": answers}),
		dnsRow("ancient.example", map[string]any{"timestamp": int64(-1) << 62}),
		dnsRow("last.example", nil),
	}
	w := postSensorDNS(t, router, token, "sensor-mixed", rows)
	if w.Code != http.StatusOK {
		t.Fatalf("one bad row sank the batch: %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	wantFields(t, body, map[string]int{"received": 6, "inserted": 3, "rejected": 3, "truncated": 1, "merged": 0})
	wantReasons(t, body, map[string]int{"malformed_record": 2, "missing_domain": 1})

	result, err := db.QueryEvents(store.EventQueryParams{Domain: "many-answers.example"})
	if err != nil || result.Total != 1 {
		t.Fatalf("truncated event: total=%d err=%v", result.Total, err)
	}
	var metadata struct {
		Answers []string `json:"dns_answers"`
		Vedetta struct {
			Source struct {
				Truncated []string `json:"truncated_fields"`
			} `json:"source"`
		} `json:"_vedetta"`
	}
	if err := json.Unmarshal([]byte(result.Events[0].Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.Answers) != 32 || strings.Join(metadata.Vedetta.Source.Truncated, ",") != "dns_answers" {
		t.Fatalf("answers=%d truncated_fields=%v", len(metadata.Answers), metadata.Vedetta.Source.Truncated)
	}
}

func TestSensorDNSOverQueryLimitReturns413(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-limit")
	body := []byte(`{"sensor_id":"sensor-limit","queries":[` + strings.TrimSuffix(strings.Repeat("{},", 5001), ",") + `]}`)
	w := postRaw(router, "/api/v1/sensor/dns", token, "sensor-limit", body)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("5001 queries = %d, want 413: %s", w.Code, w.Body.String())
	}
	if row := readCounters(t, db, "sensor:sensor-limit"); row.received != 5001 || row.rejected != 5001 || row.lastReason != "request_too_large" {
		t.Fatalf("counters = %+v", row)
	}
	body = []byte(`{"sensor_id":"sensor-limit","queries":[` + strings.TrimSuffix(strings.Repeat("{},", 5000), ",") + `]}`)
	if w := postRaw(router, "/api/v1/sensor/dns", token, "sensor-limit", body); w.Code != http.StatusOK {
		t.Fatalf("5000 queries = %d, want 200", w.Code)
	}

	// An over-limit body used to be cut mid-document and misreported as bad JSON.
	body = []byte(`{"sensor_id":"sensor-limit","queries":[],"pad":"` + strings.Repeat("x", 5<<20) + `"}`)
	if w := postRaw(router, "/api/v1/sensor/dns", token, "sensor-limit", body); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413: %s", w.Code, w.Body.String())
	}
}

func TestSensorDNSAnswerRecordsAreBoundedMetadata(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-records")
	records := make([]map[string]any, 17)
	for i := range records {
		records[i] = map[string]any{"type": "HTTPS", "ttl": 300, "data": fmt.Sprintf("%d . alpn=h2,h3 ipv4hint=192.0.2.1", i)}
	}
	w := postSensorDNS(t, router, token, "sensor-records", []map[string]any{
		dnsRow("records.example", map[string]any{"query_type": "HTTPS", "answer_records": records, "answers_truncated": true}),
	})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	wantFields(t, decodeBody(t, w), map[string]int{"inserted": 1, "truncated": 1})
	result, err := db.QueryEvents(store.EventQueryParams{Domain: "records.example"})
	if err != nil || result.Total != 1 {
		t.Fatalf("total=%d err=%v", result.Total, err)
	}
	var metadata struct {
		Records []struct {
			Type string `json:"type"`
			TTL  int    `json:"ttl"`
			Data string `json:"data"`
		} `json:"dns_answer_records"`
		Truncated bool `json:"dns_answers_truncated"`
	}
	if err := json.Unmarshal([]byte(result.Events[0].Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if len(metadata.Records) != 16 || !metadata.Truncated || metadata.Records[0].Type != "HTTPS" || metadata.Records[0].TTL != 300 {
		t.Fatalf("metadata = %+v", metadata)
	}
}

// Every field is within its limit, but control characters make the encoded metadata
// larger than its own. The event, and the query merged into it, must be stored.
func TestSensorDNSStoresResponseWithLargeEncoding(t *testing.T) {
	for name, char := range map[string]string{"control characters": "\x01", "markup": "<"} {
		t.Run(name, func(t *testing.T) {
			srv, db := setupFileServer(t)
			router := NewRouter(srv)
			token := registerTestSensor(t, router, "sensor-encoding")
			text := strings.Repeat(char, 255)
			w := postSensorDNS(t, router, token, "sensor-encoding", []map[string]any{
				dnsRow("large.example", map[string]any{"query_type": "TXT", "direction": "query", "process": "kept-from-query"}),
				dnsRow("large.example", map[string]any{
					"query_type": "TXT", "direction": "response", "answers": slices.Repeat([]string{text}, 32),
					"answer_records": slices.Repeat([]map[string]any{{"type": "TXT", "ttl": 60, "data": text}}, 16),
				}),
			})
			wantFields(t, decodeBody(t, w), map[string]int{"received": 2, "inserted": 1, "merged": 1, "rejected": 0})
			result, err := db.QueryEvents(store.EventQueryParams{Domain: "large.example"})
			if err != nil || result.Total != 1 {
				t.Fatalf("total=%d err=%v", result.Total, err)
			}
			var metadata struct {
				Answers   []string `json:"dns_answers"`
				Process   string   `json:"process"`
				Truncated bool     `json:"dns_answers_truncated"`
			}
			if err := json.Unmarshal([]byte(result.Events[0].Metadata), &metadata); err != nil {
				t.Fatal(err)
			}
			if len(metadata.Answers) != 32 || metadata.Answers[0] != text || metadata.Process != "kept-from-query" || metadata.Truncated != (char != "<") {
				t.Fatalf("answers=%d process=%q truncated=%v", len(metadata.Answers), metadata.Process, metadata.Truncated)
			}
		})
	}
}

func TestIngestOverLimitReturns413(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	const limit = 10 << 20
	event := `{"event_id":"exact-limit","event_type":"dns_query","source_ip":"192.0.2.10","domain":"limit.example"}`
	exact := []byte(event + strings.Repeat(" ", limit-len(event)))

	over := postRaw(router, "/api/v1/ingest", "", "", append(append([]byte(nil), exact...), ' '))
	if over.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("limit+1 = %d, want 413: %s", over.Code, over.Body.String())
	}
	if body := decodeBody(t, over); body["error"] != "request_too_large" {
		t.Errorf("error = %v, want request_too_large", body["error"])
	}
	if got := eventCount(t, db); got != 0 {
		t.Fatalf("stored %d events from an over-limit request", got)
	}
	if row := readCounters(t, db, "collector"); row.received != 1 || row.rejected != 1 || row.lastReason != "request_too_large" {
		t.Errorf("counters = %+v", row)
	}
	if w := postRaw(router, "/api/v1/ingest", "", "", exact); w.Code != http.StatusAccepted {
		t.Fatalf("a request exactly at the limit = %d, want 202: %s", w.Code, w.Body.String())
	}
}

func TestIngestMixedBatchIsolatesOversizeEvents(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	now := time.Now().UTC().Format(time.RFC3339)
	ingestRow := func(id string, extra map[string]any) map[string]any {
		row := map[string]any{"event_id": id, "timestamp": now, "event_type": "firewall_log", "source_ip": "192.0.2.10"}
		for key, value := range extra {
			row[key] = value
		}
		return row
	}
	body, err := json.Marshal([]any{
		ingestRow("ok", nil),
		ingestRow("long-raw-log", map[string]any{"raw_log": strings.Repeat("é", 50_000)}),
		ingestRow("huge-metadata", map[string]any{"blob": strings.Repeat("b", 70_000)}),
		ingestRow("long-domain", map[string]any{"domain": overLongDomain()}),
		ingestRow("bad-type", map[string]any{"event_type": "nope"}),
		map[string]any{"event_type": "firewall_log"},
		17,
	})
	if err != nil {
		t.Fatal(err)
	}
	w := postRaw(router, "/api/v1/ingest", "", "", body)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	got := decodeBody(t, w)
	wantFields(t, got, map[string]int{
		"received": 7, "accepted": 2, "inserted": 2, "rejected": 5, "failed": 0, "truncated": 1, "missing_event_identity": 1,
	})
	wantReasons(t, got, map[string]int{
		"metadata_too_large": 1, "domain_too_long": 1, "unsupported_event_type": 1, "missing_event_identity": 1, "malformed_record": 1,
	})
	row := readCounters(t, db, "collector")
	if row.received != 7 || row.inserted != 2 || row.rejected != 5 || row.truncated != 1 {
		t.Errorf("counters = %+v", row)
	}
	if n := eventCount(t, db); n != 2 {
		t.Errorf("stored %d events, want 2", n)
	}
}

// An over-limit record stays over the limit on every redelivery, so a batch of
// nothing else must be acknowledged rather than handed back to a retrying sender.
// The rejected key of this one response includes failed records, for compatibility.
// The failed key, the reasons, and the stored counters must keep the two apart.
func TestIngestRejectedIncludesFailed(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	if _, err := db.Exec(`CREATE TRIGGER refuse_event BEFORE INSERT ON events
		WHEN NEW.domain = 'broken.example' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal([]any{
		map[string]any{"event_id": "kept", "event_type": "dns_query", "domain": "kept.example"},
		map[string]any{"event_id": "broken", "event_type": "dns_query", "domain": "broken.example"},
		map[string]any{"event_id": "refused-1", "event_type": "dns_query", "domain": overLongDomain()},
		map[string]any{"event_id": "refused-2", "event_type": "dns_query", "domain": overLongDomain()},
	})
	w := postRaw(router, "/api/v1/ingest", "", "", body)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want a retryable 500: %s", w.Code, w.Body.String())
	}
	response := decodeBody(t, w)
	wantFields(t, response, map[string]int{"received": 4, "accepted": 1, "rejected": 3, "failed": 1})
	if got := fmt.Sprint(response["reject_reasons"]); got != "map[domain_too_long:2]" {
		t.Errorf("reject_reasons = %s, want the two refused records only", got)
	}
	if row := readCounters(t, db, "collector"); row.rejected != 2 || row.failed != 1 {
		t.Errorf("stored counters = %+v, want 2 rejected and 1 failed", row)
	}
}

func TestIngestWhollyOversizeBatchIsNotRetryable(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	for _, extra := range []map[string]any{
		{"domain": overLongDomain()},          // refused by the handler
		{"blob": strings.Repeat("b", 70_000)}, // refused by the processor
	} {
		extra["event_id"], extra["event_type"] = "x", "dns_query"
		body, _ := json.Marshal([]any{extra})
		w := postRaw(router, "/api/v1/ingest", "", "", body)
		if w.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202: %s", w.Code, w.Body.String())
		}
		wantFields(t, decodeBody(t, w), map[string]int{"received": 1, "accepted": 0, "rejected": 1, "failed": 0})
	}
	health, err := db.ListCollectionSourceHealth(t.Context(), 0)
	if err != nil || len(health) != 1 || health[0].Status != "error" {
		t.Fatalf("a batch with nothing accepted must not look healthy: %+v err=%v", health, err)
	}
}

func TestIngestUndecodableRequestsAreCounted(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	for i, body := range []string{"", "[", `{"event_type":5}`, "plain text"} {
		if w := postRaw(router, "/api/v1/ingest", "", "", []byte(body)); w.Code != http.StatusBadRequest {
			t.Fatalf("%q = %d, want 400", body, w.Code)
		}
		if row := readCounters(t, db, "collector"); row.received != int64(i+1) || row.rejected != int64(i+1) || row.lastReason != "malformed_record" {
			t.Fatalf("after %q counters = %+v", body, row)
		}
	}
}

func heartbeatBody(epoch string, queue, delivery, evicted, hosts, kernel, iface int) []byte {
	return []byte(fmt.Sprintf(`{"health":{"epoch":%q,"uptime_seconds":60,
		"dns":{"captured":900,"queue_dropped":%d,"delivery_dropped":%d,"unpaired_evicted":%d},
		"hosts":{"queue_dropped":%d},
		"capture":{"supported":true,"kernel_dropped":%d,"interface_dropped":%d}}}`,
		epoch, queue, delivery, evicted, hosts, kernel, iface))
}

func TestHeartbeatHealthDeltasSurviveEpochReset(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-epoch")
	epochA, epochB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for i, step := range []struct {
		body            []byte
		source, capture int64
	}{
		{heartbeatBody(epochA, 1, 2, 3, 4, 5, 6), 7, 11},                                                                               // first report counts in full
		{heartbeatBody(epochA, 1, 2, 3, 4, 5, 6), 7, 11},                                                                               // a repeat adds nothing
		{heartbeatBody(epochA, 2, 2, 9, 5, 5, 9), 9, 14},                                                                               // the difference, without pairing evictions
		{heartbeatBody(epochA, 0, 0, 0, 0, 0, 0), 9, 14},                                                                               // going backwards is ignored
		{heartbeatBody(epochA, 2, 2, 9, 6, 5, 9), 10, 14},                                                                              // ...and does not lower the baseline
		{heartbeatBody(epochB, 3, 0, 0, 0, 0, 1), 13, 15},                                                                              // a restart counts from zero
		{heartbeatBody(epochB, 3, 0, 0, 1, 0, 1), 14, 15},                                                                              // and then by difference
		{heartbeatBody(strings.ToUpper(epochB), 3, 0, 0, 1, 0, 1), 14, 15},                                                             // hex digits have no case
		{bytes.Replace(heartbeatBody(epochB, 3, 0, 0, 1, 50, 60), []byte(`"supported":true`), []byte(`"supported":false`), 1), 14, 15}, // not measured
		{heartbeatBody(epochB, 3, 0, 0, 1, 0, 2), 14, 16},                                                                              // ...so the baseline did not move
		{[]byte(`{"health":null}`), 14, 16},                                                                                            // absent report
		{[]byte(`{"future":{"field":true}}`), 14, 16},                                                                                  // unknown fields are ignored
	} {
		if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "sensor-epoch", step.body); w.Code != http.StatusNoContent {
			t.Fatalf("step %d: %d %s", i, w.Code, w.Body.String())
		}
		row := readCounters(t, db, "sensor:sensor-epoch")
		if row.sourceDropped != step.source || row.captureDropped != step.capture {
			t.Fatalf("step %d: dropped source=%d capture=%d, want %d/%d", i, row.sourceDropped, row.captureDropped, step.source, step.capture)
		}
	}
}

func TestHeartbeatHealthOnlyAffectsAuthenticatedSensor(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	registerTestSensor(t, router, "sensor-one")
	if err := db.RegisterSensor(models.Sensor{SensorID: "sensor-two", Hostname: "two", CIDR: "192.0.2.0/24"}); err != nil {
		t.Fatal(err)
	}
	token := createTestToken(t, db, auth.ScopeSensor, "sensor-two")
	epoch := strings.Repeat("c", 32)
	if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "sensor-one", heartbeatBody(epoch, 5, 0, 0, 0, 0, 0)); w.Code != http.StatusForbidden {
		t.Fatalf("heartbeat for another sensor = %d, want 403", w.Code)
	}
	body := bytes.Replace(heartbeatBody(epoch, 5, 0, 0, 0, 0, 0), []byte(`{"health"`), []byte(`{"sensor_id":"sensor-one","health"`), 1)
	if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "", body); w.Code != http.StatusNoContent {
		t.Fatalf("heartbeat = %d", w.Code)
	}
	if row := readCounters(t, db, "sensor:sensor-two"); row.sourceDropped != 5 {
		t.Errorf("own counters = %+v", row)
	}
	var others int
	if err := db.QueryRow(`SELECT COUNT(*) FROM collection_source_counters WHERE source_id <> 'sensor:sensor-two'`).Scan(&others); err != nil || others != 0 {
		t.Fatalf("a sensor wrote %d rows for other sources (err=%v)", others, err)
	}
}

func TestHeartbeatRejectsInvalidHealthButKeepsLiveness(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-bad-health")
	for name, tc := range map[string]struct {
		body []byte
		code int
	}{
		"not json":     {[]byte(`{`), http.StatusBadRequest},
		"bad epoch":    {heartbeatBody("short", 1, 0, 0, 0, 0, 0), http.StatusBadRequest},
		"negative":     {heartbeatBody(strings.Repeat("a", 32), -1, 0, 0, 0, 0, 0), http.StatusBadRequest},
		"out of range": {bytes.Replace(heartbeatBody(strings.Repeat("a", 32), 1, 0, 0, 0, 0, 0), []byte(`"queue_dropped":1`), []byte(`"queue_dropped":18446744073709551615`), 1), http.StatusBadRequest},
		"too large":    {append(heartbeatBody(strings.Repeat("a", 32), 1, 0, 0, 0, 0, 0), bytes.Repeat([]byte(" "), 4096)...), http.StatusRequestEntityTooLarge},
	} {
		t.Run(name, func(t *testing.T) {
			before := time.Now().UTC().Add(-10 * time.Minute)
			if _, err := db.Exec(`UPDATE sensors SET last_seen = ?`, before); err != nil {
				t.Fatal(err)
			}
			if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "sensor-bad-health", tc.body); w.Code != tc.code {
				t.Fatalf("status = %d, want %d", w.Code, tc.code)
			}
			sensors, err := db.ListSensors()
			if err != nil || len(sensors) != 1 || !sensors[0].LastSeen.After(before.Add(5*time.Minute)) {
				t.Fatalf("an unusable health report hid a live sensor: %+v err=%v", sensors, err)
			}
		})
	}
}

func TestHeartbeatWithoutBodyStill204(t *testing.T) {
	srv, _ := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-old")
	for _, body := range []string{"", "{}", " \n"} {
		w := postRaw(router, "/api/v1/sensor/heartbeat", token, "sensor-old", []byte(body))
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("heartbeat body %q = %d %q, want an empty 204", body, w.Code, w.Body.String())
		}
	}
}

func TestDetectionHealthExposesCounters(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-health")
	if w := postSensorDNS(t, router, token, "sensor-health", []map[string]any{
		dnsRow("health.example", nil), dnsRow(overLongDomain(), nil),
	}); w.Code != http.StatusOK {
		t.Fatalf("sensor dns = %d", w.Code)
	}
	if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "sensor-health", heartbeatBody(strings.Repeat("d", 32), 2, 0, 0, 0, 3, 0)); w.Code != http.StatusNoContent {
		t.Fatalf("heartbeat = %d", w.Code)
	}
	if err := db.MarkCollectionSuccess(t.Context(), "collector", "push", "Collector/syslog", 0, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	sources := detectionHealthCounters(t, router, db)
	want := map[string]map[string]any{
		"sensor:sensor-health": {
			"received": 2.0, "inserted": 1.0, "duplicates": 0.0, "rejected": 1.0, "merged": 0.0, "failed": 0.0, "truncated": 0.0,
			"source_dropped": 2.0, "capture_dropped": 3.0, "last_reject_reason": "domain_too_long",
		},
		// Nothing was counted for the collector yet, which is not the same as zero.
		"collector": nil,
	}
	if len(sources) != len(want) {
		t.Fatalf("sources = %v", sources)
	}
	for id, counters := range sources {
		if (counters == nil) != (want[id] == nil) || fmt.Sprint(counters) != fmt.Sprint(want[id]) {
			t.Errorf("%s counters = %v, want %v", id, counters, want[id])
		}
	}

	// Counters that cannot be read must be left out, and health must still answer.
	if _, err := db.Exec(`DROP TABLE collection_source_counters`); err != nil {
		t.Fatal(err)
	}
	for id, counters := range detectionHealthCounters(t, router, db) {
		if counters != nil {
			t.Errorf("%s reports %v without a counters table", id, counters)
		}
	}
}

// detectionHealthCounters returns the counters of every source, nil where the
// response has none.
func detectionHealthCounters(t *testing.T, router http.Handler, db *store.DB) map[string]map[string]any {
	t.Helper()
	w := requestJSON(t, router, http.MethodGet, "/api/v1/health/detection", createTestToken(t, db, auth.ScopeAdmin, ""), nil)
	if w.Code != http.StatusOK {
		t.Fatalf("health = %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		Sources []struct {
			ID       string         `json:"id"`
			Counters map[string]any `json:"counters"`
		} `json:"sources"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	counters := map[string]map[string]any{}
	for _, source := range body.Sources {
		counters[source.ID] = source.Counters
	}
	return counters
}

// Persistence already happened when the counters are written, so a counter
// failure must not turn committed events into a redelivery.
func TestCounterWriteFailureDoesNotFailCommittedBatch(t *testing.T) {
	srv, db := setupFileServer(t)
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-counter-failure")
	if _, err := db.Exec(`DROP TABLE IF EXISTS collection_source_counters`); err != nil {
		t.Fatal(err)
	}
	// A view cannot be written to, so every counter write now fails.
	if _, err := db.Exec(`CREATE VIEW collection_source_counters AS SELECT 'x' AS source_id`); err != nil {
		t.Fatal(err)
	}
	if w := postSensorDNS(t, router, token, "sensor-counter-failure", []map[string]any{dnsRow("kept.example", nil)}); w.Code != http.StatusOK {
		t.Errorf("sensor dns = %d: %s", w.Code, w.Body.String())
	}
	if w := postRaw(router, "/api/v1/ingest", "", "", nil); w.Code == http.StatusInternalServerError {
		t.Errorf("ingest = %d", w.Code)
	}
	if w := postRaw(router, "/api/v1/sensor/heartbeat", token, "", heartbeatBody(strings.Repeat("e", 32), 1, 0, 0, 0, 0, 0)); w.Code != http.StatusNoContent {
		t.Errorf("heartbeat = %d: %s", w.Code, w.Body.String())
	}
	if got := eventCount(t, db); got != 1 {
		t.Errorf("stored %d events, want 1", got)
	}
}

func TestProcessEventsAppliesDeadline(t *testing.T) {
	srv, db := setupFileServer(t)
	var remaining time.Duration
	srv.Processor = processing.NewProcessor(db, nil, processing.WithIdentityResolver(processing.IdentityResolverFunc(
		func(ctx context.Context, _ models.Event, _ processing.IdentityContext) (processing.IdentityResolution, error) {
			deadline, ok := ctx.Deadline()
			if !ok {
				t.Error("processing context has no deadline")
			}
			remaining = time.Until(deadline)
			return processing.IdentityResolution{}, nil
		})))
	srv.processEvents(t.Context(), []models.Event{{EventID: "deadline", EventType: "dns_query", Domain: "deadline.example"}}, "sensor_dns", "s")
	if remaining <= 10*time.Second || remaining > 12*time.Second {
		t.Fatalf("processing budget = %s, want 12s", remaining)
	}
}

// Running out of time fails only what was not reached, and says so in a way the
// sender retries; the retry finds the committed events and adds no duplicates.
func TestSensorDNSDeadlineFailsOnlyUnreachedEvents(t *testing.T) {
	budget := eventProcessingBudget
	eventProcessingBudget = 500 * time.Millisecond
	t.Cleanup(func() { eventProcessingBudget = budget })

	srv, db := setupFileServer(t)
	stall := true
	srv.Processor = processing.NewProcessor(db, nil, processing.WithIdentityResolver(processing.IdentityResolverFunc(
		func(ctx context.Context, event models.Event, _ processing.IdentityContext) (processing.IdentityResolution, error) {
			if stall && event.Domain == "slow.example" {
				<-ctx.Done()
				return processing.IdentityResolution{}, ctx.Err()
			}
			return processing.IdentityResolution{}, nil
		})))
	router := NewRouter(srv)
	token := registerTestSensor(t, router, "sensor-deadline")
	rows := []map[string]any{dnsRow("fast.example", nil), dnsRow("slow.example", nil), dnsRow("later.example", nil), dnsRow("", nil)}

	w := postSensorDNS(t, router, token, "sensor-deadline", rows)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want a retryable 500: %s", w.Code, w.Body.String())
	}
	wantFields(t, decodeBody(t, w), map[string]int{"received": 4, "inserted": 1, "failed": 2, "rejected": 1})

	stall = false
	w = postSensorDNS(t, router, token, "sensor-deadline", rows)
	if w.Code != http.StatusOK {
		t.Fatalf("retry = %d: %s", w.Code, w.Body.String())
	}
	wantFields(t, decodeBody(t, w), map[string]int{"received": 4, "inserted": 2, "duplicates": 1, "rejected": 1})
	want := counterRow{received: 8, inserted: 3, duplicate: 1, rejected: 2, failed: 2, lastReason: "missing_domain"}
	if got := readCounters(t, db, "sensor:sensor-deadline"); got != want {
		t.Fatalf("counters = %+v, want %+v", got, want)
	}
	if got := eventCount(t, db); got != 3 {
		t.Fatalf("stored %d events, want 3", got)
	}
}

// A sensor that gives up on a request must not take its accounting with it.
func TestCountersSurviveAbandonedRequest(t *testing.T) {
	srv, db := setupFileServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.recordAccounting(ctx, "sensor:gone", processing.BatchAccounting{Received: 2, Failed: 2})
	if row := readCounters(t, db, "sensor:gone"); row.received != 2 || row.failed != 2 {
		t.Fatalf("counters = %+v", row)
	}
}
