package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/vedetta-network/vedetta/backend/internal/auth"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

// This file uses only API that Core has had since before spec 011, so the same
// benchmarks can be copied onto an older commit and compared. A database grows with
// every request, so compare runs only at the same fixed -benchtime.

const benchSensorID = "bench-sensor"

// benchCore is a router over a file-backed database, wired as in cmd/vedetta but
// with no threat feed loaded.
type benchCore struct {
	router      http.Handler
	db          *store.DB
	path        string
	sensorToken string
	ingestToken string
}

func newBenchCore(b *testing.B) *benchCore {
	b.Helper()
	// Without this a test falls back to an inline schema that has fewer indexes.
	b.Setenv("VEDETTA_MIGRATIONS_DIR", filepath.Join("..", "..", "..", "siem", "migrations"))
	benchQuietLogs(b)
	path := filepath.Join(b.TempDir(), "bench.db")
	db, err := store.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	if err := db.SeedDefaultWhitelistRules(); err != nil {
		b.Fatal(err)
	}
	threats, err := threatintel.NewThreatIntelDB(db.DB)
	if err != nil {
		b.Fatal(err)
	}
	enricher := dnsintel.NewEnricherWithWhitelist(threats, db.IsDomainWhitelisted)
	enricher.FirewallWhitelisted = db.IsEventWhitelisted
	enricher.DeviceByIP = func(ip string) *models.Device {
		device, err := db.GetDeviceByIP(ip)
		if err != nil {
			return nil
		}
		return device
	}
	core := &benchCore{db: db, path: path, router: NewRouter(&Server{
		DB: db, Enricher: enricher, Processor: processing.NewProcessor(db, enricher), SetupCode: testSetupCode,
	})}

	register, _ := json.Marshal(map[string]any{
		"sensor_id": benchSensorID, "hostname": "placeholder", "os": "linux", "arch": "amd64",
		"cidr": "192.0.2.0/24", "version": "bench",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/sensor/register", bytes.NewReader(register))
	req.Header.Set("X-Vedetta-Setup-Code", testSetupCode)
	w := httptest.NewRecorder()
	core.router.ServeHTTP(w, req)
	var registered struct {
		AuthToken string `json:"auth_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &registered); err != nil || registered.AuthToken == "" {
		b.Fatalf("register sensor: %d %s", w.Code, w.Body.String())
	}
	core.sensorToken = registered.AuthToken
	core.ingestToken = "bench-ingest-token-placeholder"
	if _, err := db.EnsureTokenFromRaw(core.ingestToken, auth.ScopeIngest, "bench"); err != nil {
		b.Fatal(err)
	}
	return core
}

// benchQuietLogs keeps log lines out of the benchmark results. The request logger
// writes to standard output, where the results go.
func benchQuietLogs(b *testing.B) {
	b.Helper()
	output, requests := log.Writer(), middleware.DefaultLogger
	log.SetOutput(io.Discard)
	middleware.DefaultLogger = middleware.RequestLogger(&middleware.DefaultLogFormatter{
		Logger: log.New(io.Discard, "", log.LstdFlags), NoColor: true,
	})
	b.Cleanup(func() {
		log.SetOutput(output)
		middleware.DefaultLogger = requests
	})
}

// post sends one body and fails unless every expected event was newly stored.
func (c *benchCore) post(b *testing.B, path, token string, body []byte, wantInserted int) time.Duration {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	start := time.Now()
	c.router.ServeHTTP(w, req)
	elapsed := time.Since(start)
	var reply struct {
		Inserted int `json:"inserted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code >= 300 || reply.Inserted != wantInserted {
		b.Fatalf("POST %s: %d %s, want %d inserted", path, w.Code, w.Body.String(), wantInserted)
	}
	return elapsed
}

func benchDomain(rng *rand.Rand, request, row int) string {
	if rng.IntN(5) == 0 {
		return fmt.Sprintf("asset%d.batch%d.example", row, request)
	}
	return fmt.Sprintf("host%d.site%d.example", rng.IntN(5), rng.IntN(60))
}

// benchSensorBody returns lookups as a sensor sends them: a query row and its
// response row, which Core stores as one event.
func benchSensorBody(b *testing.B, rng *rand.Rand, request, lookups int, start time.Time) []byte {
	b.Helper()
	rows := make([]map[string]any, 0, lookups*2)
	for i := 0; i < lookups; i++ {
		at := start.Add(time.Duration(request)*5*time.Second + time.Duration(i*50+rng.IntN(50))*time.Millisecond)
		row := func(direction string, delay time.Duration) map[string]any {
			return map[string]any{
				"observation_id": fmt.Sprintf("bench-%d-%d-%s", request, i, direction),
				"timestamp":      at.Add(delay).UnixMilli(), "query_type": "A", "direction": direction,
				"server_ip": "192.0.2.53", "source": "passive_capture",
			}
		}
		query, response := row("query", 0), row("response", 20*time.Millisecond)
		query["domain"] = benchDomain(rng, request, i)
		query["client_ip"] = fmt.Sprintf("192.0.2.%d", 10+rng.IntN(20))
		response["domain"], response["client_ip"] = query["domain"], query["client_ip"]
		answer := fmt.Sprintf("198.51.100.%d", 1+rng.IntN(254))
		response["response_code"], response["response_ip"], response["answers"] = "No Error", answer, []string{answer}
		rows = append(rows, query, response)
	}
	body, err := json.Marshal(map[string]any{"sensor_id": benchSensorID, "queries": rows})
	if err != nil {
		b.Fatal(err)
	}
	return body
}

// benchCollectorBody returns firewall records as Fluent Bit [timestamp, record] pairs.
func benchCollectorBody(b *testing.B, rng *rand.Rand, request, records int, start time.Time) []byte {
	b.Helper()
	pairs := make([]any, records)
	for i := range pairs {
		at := start.Add(time.Duration(request)*5*time.Second + time.Duration(i)*time.Millisecond)
		src, dst := fmt.Sprintf("192.0.2.%d", 10+rng.IntN(20)), fmt.Sprintf("203.0.113.%d", 1+rng.IntN(254))
		sport, dport := 32768+rng.IntN(28000), []int{53, 80, 123, 443, 8443}[rng.IntN(5)]
		action, act, name, severity := "allow", "accept", "Firewall Allow", 1
		if rng.IntN(4) == 0 {
			action, act, name, severity = "block", "block", "Firewall Block", 3
		}
		metadata, err := json.Marshal(map[string]any{
			"action": action, "protocol": "tcp", "src_ip": src, "src_port": sport, "dst_ip": dst, "dst_port": dport,
			"interface": "br5", "interface_out": "eth8", "direction": "out", "rule": "placeholder egress rule",
			"gateway": "gateway-placeholder", "dialect": "cef",
			"raw_log": fmt.Sprintf("CEF:0|Ubiquiti|UniFi Network|9.0.108|fwrule|%s|%d|src=%s spt=%d dst=%s dpt=%d proto=TCP act=%s deviceInboundInterface=br5 deviceOutboundInterface=eth8 cs1=placeholder egress rule",
				name, severity, src, sport, dst, dport, act),
		})
		if err != nil {
			b.Fatal(err)
		}
		pairs[i] = []any{float64(at.UnixMilli()) / 1000, map[string]any{
			"event_type": "firewall_log", "source_ip": src, "source_hash": "", "blocked": action == "block",
			"anomaly_score": 0.0, "network_segment": "default", "tags": []string{"source:unifi", "fw:" + action, "dir:out"},
			"threat_desc": fmt.Sprintf("%s tcp :%d (rule: placeholder egress rule)", action, dport), "metadata": string(metadata),
		}}
	}
	body, err := json.Marshal(pairs)
	if err != nil {
		b.Fatal(err)
	}
	return body
}

// benchRequests sends every body, and reports latency percentiles and how much the
// database file grew per stored event.
func (c *benchCore) benchRequests(b *testing.B, path, token string, bodies [][]byte, eventsPerRequest int) {
	b.Helper()
	before := c.fileSize(b)
	samples := make([]time.Duration, len(bodies))
	b.ReportAllocs()
	b.ResetTimer()
	for i, body := range bodies {
		samples[i] = c.post(b, path, token, body, eventsPerRequest)
	}
	b.StopTimer()

	slices.Sort(samples)
	for _, percent := range []int{50, 95, 99} {
		if len(samples)*(100-percent) < 100 {
			continue // Too few requests: this would be the slowest one.
		}
		// Nearest rank: the smallest sample with at least this share at or below it.
		rank := (percent*len(samples) + 99) / 100
		b.ReportMetric(float64(samples[rank-1].Microseconds())/1000, fmt.Sprintf("p%d-ms", percent))
	}
	after, stored := c.fileSize(b), len(bodies)*eventsPerRequest
	b.ReportMetric(float64(stored), "stored-events")
	b.ReportMetric(float64(after-before)/float64(stored), "bytes/event")
	b.ReportMetric(float64(after)/(1<<20), "db-MiB")
}

// BenchmarkSensorDNSHandler100Rows sends 100 rows per request, the size of a full
// sensor batch: 50 queries with their responses. 200 requests store 10,000 events.
func BenchmarkSensorDNSHandler100Rows(b *testing.B) {
	core := newBenchCore(b)
	rng, start := rand.New(rand.NewPCG(1, 2)), time.Now().UTC().Add(-12*time.Hour)
	bodies := make([][]byte, b.N)
	for i := range bodies {
		bodies[i] = benchSensorBody(b, rng, i, 50, start)
	}
	core.benchRequests(b, "/api/v1/sensor/dns", core.sensorToken, bodies, 50)
}

// BenchmarkIngestHandler500Pairs sends 500 Fluent Bit pairs per request.
func BenchmarkIngestHandler500Pairs(b *testing.B) {
	core := newBenchCore(b)
	rng, start := rand.New(rand.NewPCG(1, 2)), time.Now().UTC().Add(-12*time.Hour)
	bodies := make([][]byte, b.N)
	for i := range bodies {
		bodies[i] = benchCollectorBody(b, rng, i, 500, start)
	}
	core.benchRequests(b, "/api/v1/ingest", core.ingestToken, bodies, 500)
}

// fileSize folds the write-ahead log into the database file and returns its size.
func (c *benchCore) fileSize(b *testing.B) int64 {
	b.Helper()
	var busy, logged, checkpointed int
	if err := c.db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logged, &checkpointed); err != nil || busy != 0 {
		b.Fatalf("checkpoint: busy=%d %v", busy, err)
	}
	info, err := os.Stat(c.path)
	if err != nil {
		b.Fatal(err)
	}
	return info.Size()
}

// BenchmarkPairDNSRows100 pairs the rows of one full sensor batch. Larger inputs are
// in BenchmarkDeduplicateGatewayEchoes.
func BenchmarkPairDNSRows100(b *testing.B) {
	benchQuietLogs(b)
	start := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	events := make([]models.Event, 100)
	for i := range events {
		events[i] = models.Event{
			Timestamp: start.Add(time.Duration(i) * time.Millisecond), Domain: fmt.Sprintf("name%d.example", i/2),
			QueryType: "A", SourceIP: "192.0.2.10", ServerIP: "192.0.2.53", Metadata: `{"dns_direction":"query"}`,
		}
		if i%2 == 1 {
			events[i].ResolvedIP = "198.51.100.7"
			events[i].Metadata = `{"dns_answers":["198.51.100.7"],"dns_direction":"response"}`
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if paired := deduplicateGatewayEchoes(events); len(paired) != 50 {
			b.Fatalf("%d events after pairing, want 50", len(paired))
		}
	}
}
