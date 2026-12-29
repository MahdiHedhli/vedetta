package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/sensor/internal/dnscap"
)

// payloadCore stands in for Core's DNS endpoint. It accepts a delivery whose body
// fits the limit and holds no record that refuse matches.
type payloadCore struct {
	limit     int
	oversize  int // status for a body over the limit
	refuse    func(dnscap.DNSQuery) bool
	transient func(attempt int) bool
	loss      dnsLoss

	mu       sync.Mutex
	attempts int
	largest  int
	accepted []string
}

func (c *payloadCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusInternalServerError)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempts++
	c.largest = max(c.largest, len(body))
	if c.transient != nil && c.transient(c.attempts) {
		http.Error(w, "synthetic outage", http.StatusInternalServerError)
		return
	}
	if len(body) > c.limit {
		http.Error(w, "synthetic limit", c.oversize)
		return
	}
	var request dnscap.DNSPushRequest
	if err := json.Unmarshal(body, &request); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	for _, query := range request.Queries {
		if c.refuse != nil && c.refuse(query) {
			http.Error(w, "synthetic refusal", http.StatusBadRequest)
			return
		}
	}
	for _, query := range request.Queries {
		c.accepted = append(c.accepted, query.Domain)
	}
	w.WriteHeader(http.StatusOK)
}

// deliverAll runs the production delivery loop over the records and returns once it
// has drained them. The loop is the production one; only its delays are shortened.
func deliverAll(t *testing.T, stub *payloadCore, records []dnscap.Query) {
	t.Helper()
	server := httptest.NewServer(stub)
	defer server.Close()
	core := testAuthenticatedCore(t, server.URL, "sensor-dns-payload")

	cfg := productionDNSPushConfig
	cfg.RetryBaseDelay, cfg.RetryMaxDelay = time.Millisecond, 2*time.Millisecond
	cfg.QueuedBatches = 1000
	cfg.Loss = &stub.loss
	queries := make(chan dnscap.Query, len(records))
	for _, record := range records {
		queries <- record
	}
	close(queries)
	pushDNSQueriesWithConfig(core, queries, cfg)
}

func payloadRecord(index int, answers ...string) dnscap.Query {
	return dnscap.Query{
		Timestamp: time.Unix(1_751_000_000+int64(index), 0).UTC(),
		Domain:    fmt.Sprintf("r%d.example", index), QueryType: "A",
		ClientIP: "192.0.2.21", ServerIP: "192.0.2.53", Direction: "response", Answers: answers,
	}
}

func wantDomains(t *testing.T, stub *payloadCore, total int, missing ...int) {
	t.Helper()
	skip := map[int]bool{}
	for _, index := range missing {
		skip[index] = true
	}
	want := []string{}
	for index := range total {
		if !skip[index] {
			want = append(want, fmt.Sprintf("r%d.example", index))
		}
	}
	if got := strings.Join(stub.accepted, " "); got != strings.Join(want, " ") {
		t.Fatalf("Core stored %d records, want these %d in order:\n got %s\nwant %s",
			len(stub.accepted), len(want), got, strings.Join(want, " "))
	}
}

// Large records fill a request long before the record count does.
func TestDNSDeliveryCutsBatchesBySize(t *testing.T) {
	stub := &payloadCore{limit: 5 << 20, oversize: http.StatusBadRequest}
	records := make([]dnscap.Query, 100)
	for index := range records {
		records[index] = payloadRecord(index, strings.Repeat("a", 100<<10))
	}
	deliverAll(t, stub, records)
	wantDomains(t, stub, len(records))
	if limit := productionDNSPushConfig.BatchBytes + 1<<10; stub.largest > limit {
		t.Errorf("largest request = %d bytes, want at most %d", stub.largest, limit)
	}
	if stub.attempts != 10 {
		t.Errorf("requests = %d, want 10 of about 1 MiB", stub.attempts)
	}
}

// Characters that HTML escaping would expand sixfold are sent as they are.
func TestDNSDeliveryDoesNotInflateRecords(t *testing.T) {
	stub := &payloadCore{limit: 5 << 20, oversize: http.StatusBadRequest}
	deliverAll(t, stub, []dnscap.Query{payloadRecord(0, strings.Repeat("<&>", 100))})
	wantDomains(t, stub, 1)
	if stub.largest > 1<<10 {
		t.Errorf("request = %d bytes for a 300-byte answer", stub.largest)
	}
}

// A record that Core will never take is dropped alone. Everything around it, and
// everything after it, is delivered in order and once.
func TestDNSDeliveryDropsOnlyRefusedRecords(t *testing.T) {
	const total = 250
	oversized := strings.Repeat("a", 6<<20)
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			stub := &payloadCore{
				limit: 5 << 20, oversize: status,
				refuse: func(query dnscap.DNSQuery) bool { return query.Domain == "r42.example" },
			}
			records := make([]dnscap.Query, total)
			for index := range records {
				records[index] = payloadRecord(index, "198.51.100.1")
			}
			records[7] = payloadRecord(7, oversized)
			deliverAll(t, stub, records)
			wantDomains(t, stub, total, 7, 42)
			if dropped := stub.loss.deliveryDropped.Load(); dropped != 2 {
				t.Errorf("reported delivery loss = %d records, want 2", dropped)
			}
			// Isolating one record out of 100 takes at most two requests per halving.
			if stub.attempts > 25 {
				t.Errorf("requests = %d, want a bounded number", stub.attempts)
			}
		})
	}
}

// A Core that refuses everything costs a bounded number of requests.
func TestDNSDeliveryIsBoundedWhenEverythingIsRefused(t *testing.T) {
	stub := &payloadCore{limit: 0, oversize: http.StatusBadRequest}
	records := make([]dnscap.Query, 100)
	for index := range records {
		records[index] = payloadRecord(index)
	}
	deliverAll(t, stub, records)
	if dropped := stub.loss.deliveryDropped.Load(); dropped != uint64(len(records)) {
		t.Errorf("reported delivery loss = %d records, want %d", dropped, len(records))
	}
	if want := 2*len(records) - 1; stub.attempts != want {
		t.Errorf("requests = %d, want %d", stub.attempts, want)
	}
}

// A transient failure is retried with the same records; it neither splits nor drops.
func TestDNSDeliveryRetriesTransientFailuresUnsplit(t *testing.T) {
	stub := &payloadCore{
		limit: 5 << 20, oversize: http.StatusBadRequest,
		transient: func(attempt int) bool { return attempt <= 5 },
	}
	records := make([]dnscap.Query, 100)
	for index := range records {
		records[index] = payloadRecord(index)
	}
	deliverAll(t, stub, records)
	wantDomains(t, stub, len(records))
	if stub.attempts != 6 {
		t.Errorf("requests = %d, want five failures and one success", stub.attempts)
	}
}
