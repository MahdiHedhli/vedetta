package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

type fuzzAccounting struct {
	Received      *int           `json:"received"`
	Inserted      int            `json:"inserted"`
	Duplicates    int            `json:"duplicates"`
	Rejected      int            `json:"rejected"`
	Merged        int            `json:"merged"`
	RejectReasons map[string]int `json:"reject_reasons"`
}

// checkFuzzResponse holds every request to the accounting invariant: each record
// has one disposition, the response agrees with the counters, and no body causes a
// server error, which a sender would retry forever.
func checkFuzzResponse(t *testing.T, code int, body []byte, before, after store.CollectionCounters) {
	t.Helper()
	if code >= 500 {
		t.Fatalf("status %d for client input: %s", code, body)
	}
	delta := after.Received - before.Received
	sum := after.Inserted - before.Inserted + after.Duplicates - before.Duplicates +
		after.Rejected - before.Rejected + after.Merged - before.Merged + after.Failed - before.Failed
	if delta != sum {
		t.Fatalf("counter buckets add %d for %d received records", sum, delta)
	}
	var response fuzzAccounting
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatalf("response is not JSON: %v: %s", err, body)
	}
	if response.Received == nil {
		return // refused before its records could be enumerated
	}
	reasons := 0
	for _, count := range response.RejectReasons {
		reasons += count
	}
	if got := response.Inserted + response.Duplicates + response.Rejected + response.Merged; *response.Received != got || reasons != response.Rejected {
		t.Fatalf("response does not account for every record: %s", body)
	}
	if int64(*response.Received) != delta {
		t.Fatalf("response received %d, counters %d", *response.Received, delta)
	}
}

func fuzzCounters(t *testing.T, db *store.DB, sourceID string) store.CollectionCounters {
	t.Helper()
	counters, err := db.ListCollectionCounters(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return counters[sourceID]
}

func quietFuzzLogs(f *testing.F) {
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(os.Stderr) })
}

func FuzzHandleIngestBody(f *testing.F) {
	quietFuzzLogs(f)
	srv, db := setupFileServer(f)
	router := NewRouter(srv)
	for _, seed := range []string{
		``, `[]`, `{}`, `null`, `[null,1,"x",[],{}]`, `[[1773310272.5,{"event_type":"firewall_log","raw_log":"x"}]]`,
		`[["NaN",{"event_type":"dns_query","domain":"pair.example"}]]`, `[[[99999999999999,1],{"event_type":"anomaly"}]]`,
		`{"event_id":"a","event_type":"dns_query","domain":"one.example","tags":["t"],"metadata":"{\"k\":1}"}`,
		`[{"event_id":"b","event_type":"dns_query","metadata":{"nested":[1]}},{"event_id":"b","event_type":"dns_query","metadata":{"nested":[1]}}]`,
		`{"event_id":"c","event_type":"dns_query","timestamp":"0000-01-01T00:00:00Z"}`,
		`{"event_id":"d","event_type":"dns_query","domain":"` + strings.Repeat("a", 300) + `"}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		before := fuzzCounters(t, db, "collector")
		w := postRaw(router, "/api/v1/ingest", "", "", body)
		checkFuzzResponse(t, w.Code, w.Body.Bytes(), before, fuzzCounters(t, db, "collector"))
	})
}

func FuzzSensorDNSBody(f *testing.F) {
	quietFuzzLogs(f)
	srv, db := setupFileServer(f)
	router := NewRouter(srv)
	const sensorID = "sensor-fuzz"
	if err := db.RegisterSensor(models.Sensor{SensorID: sensorID, Hostname: "fuzz", CIDR: "192.0.2.0/24"}); err != nil {
		f.Fatal(err)
	}
	bearer, token, err := auth.GenerateToken(auth.ScopeSensor, sensorID, "fuzz")
	if err != nil {
		f.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO api_tokens (token_id, token_hash, scope, sensor_id, label, created_at, last_used, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, 0)`, token.TokenID, token.TokenHash, token.Scope, sensorID, token.Label, token.CreatedAt, token.LastUsed); err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{
		``, `{}`, `null`, `{"queries":null}`, `{"queries":[null,1,{}]}`,
		`{"queries":[{"timestamp":1773310272123,"domain":"a.example","client_ip":"192.0.2.7","query_type":"A"}]}`,
		`{"queries":[{"timestamp":1773310272123,"domain":"e.example","client_ip":"192.0.2.7","direction":"query"},{"timestamp":1773310272124,"domain":"e.example","client_ip":"192.0.2.7","direction":"response","answers":["192.0.2.8"]}]}`,
		`{"queries":[{"timestamp":-9223372036854775808,"domain":"t.example","client_ip":"x"},{"timestamp":9223372036854775807,"domain":"t.example","client_ip":"x"}]}`,
		`{"queries":[{"domain":"r.example","client_ip":"192.0.2.7","answer_records":[{"type":"HTTPS","ttl":300,"data":"1 . alpn=h2"}],"answers_truncated":true,"process":"p"}]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		before := fuzzCounters(t, db, "sensor:"+sensorID)
		w := postRaw(router, "/api/v1/sensor/dns", bearer, "", body)
		if w.Code == http.StatusUnauthorized {
			t.Fatalf("fuzz credential refused: %s", w.Body.String())
		}
		checkFuzzResponse(t, w.Code, w.Body.Bytes(), before, fuzzCounters(t, db, "sensor:"+sensorID))
	})
}

func FuzzParseCollectorTimestamp(f *testing.F) {
	for _, seed := range []string{
		``, `null`, `0`, `1773310272.123`, `"1773310272.5"`, `"2026-03-12T10:11:12.123456789Z"`, `[1773310272,5]`, `[]`,
		`{"sec":1773310272,"nsec":7}`, `"NaN"`, `"Inf"`, `1e308`, `[9223372036854775807,9223372036854775807]`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		got := parseCollectorTimestamp(raw)
		if got.Location() != time.UTC {
			t.Fatalf("%q parsed into zone %s", raw, got.Location())
		}
		if again := parseCollectorTimestamp(raw); !again.Equal(got) {
			t.Fatalf("%q parsed as %s then %s", raw, got, again)
		}
	})
}
