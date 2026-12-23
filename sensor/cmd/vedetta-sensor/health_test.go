package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/sensor/internal/capstats"
	"github.com/vedetta-network/vedetta/sensor/internal/client"
	"github.com/vedetta-network/vedetta/sensor/internal/dnscap"
)

func syntheticQuery(name string) dnscap.Query {
	return dnscap.Query{Timestamp: time.Now(), Domain: name + ".example", QueryType: "A",
		ClientIP: "192.0.2.25", ServerIP: "192.0.2.53", Direction: "query"}
}

func waitFor(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// One batch is in flight and one is queued while Core stalls. Everything after that is
// shed, and the next heartbeat must say so while DNS delivery is still blocked.
func TestDeliveryShedIsCountedAndReported(t *testing.T) {
	previous := sensorHeartbeatInterval
	sensorHeartbeatInterval = 5 * time.Millisecond
	t.Cleanup(func() { sensorHeartbeatInterval = previous })

	stalled, release := make(chan struct{}), make(chan struct{})
	var stallOnce sync.Once
	reports := make(chan client.SensorHealth, 256)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/sensor/dns":
			stallOnce.Do(func() { close(stalled) })
			<-release
		case "/api/v1/sensor/heartbeat":
			var body struct {
				Health client.SensorHealth `json:"health"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("heartbeat body: %v", err)
			}
			select {
			case reports <- body.Health:
			default:
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	releaseCore := sync.OnceFunc(func() { close(release) })
	defer releaseCore() // before server.Close, which waits for stalled handlers
	run := &sensorRun{core: testAuthenticatedCore(t, server.URL, "sensor-health")}

	cfg := testDNSPushConfig()
	cfg.QueuedBatches = 1
	cfg.PairWindow = time.Millisecond
	cfg.AttemptTimeout = time.Minute
	cfg.Loss = &run.counters.dnsLoss
	queries, pushed := make(chan dnscap.Query), make(chan struct{})
	go func() {
		defer close(pushed)
		pushDNSQueriesWithConfig(run.core, queries, cfg)
	}()
	queries <- syntheticQuery("inflight")
	waitFor(t, "the stalled delivery", stalled)
	const extra = 6
	for i := range extra {
		queries <- syntheticQuery(fmt.Sprintf("extra%d", i))
	}

	stopHeartbeat := run.startHeartbeat(context.Background())
	deadline := time.After(5 * time.Second)
	var got client.SensorHealth
	for got.DNS.DeliveryDropped != extra-1 {
		select {
		case got = <-reports:
		case <-deadline:
			t.Fatalf("last heartbeat reported %+v, want delivery_dropped=%d", got, extra-1)
		}
	}
	stopHeartbeat()
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(got.Epoch) || got.Epoch != processEpoch {
		t.Fatalf("epoch = %q", got.Epoch)
	}
	if got.Capture.Supported {
		t.Fatal("a run without capture handles claimed to measure capture loss")
	}
	releaseCore()
	close(queries)
	waitFor(t, "delivery shutdown", pushed)
	if total := run.counters.dnsLoss.deliveryDropped.Load(); total != extra-1 {
		t.Fatalf("a clean drain changed the shed count to %d", total)
	}
}

func TestRejectedCredentialCountsEveryAbandonedRecord(t *testing.T) {
	received, release := make(chan struct{}, 1), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		received <- struct{}{}
		<-release
		http.Error(w, "synthetic revoked sensor", http.StatusUnauthorized)
	}))
	defer server.Close()
	releaseCore := sync.OnceFunc(func() { close(release) })
	defer releaseCore() // before server.Close, which waits for stalled handlers
	core := testAuthenticatedCore(t, server.URL, "sensor-revoked")

	var loss dnsLoss
	cfg := testDNSPushConfig()
	cfg.PairWindow = time.Millisecond
	cfg.AttemptTimeout = time.Minute
	cfg.Loss = &loss
	queries, pushed := make(chan dnscap.Query), make(chan struct{})
	go func() {
		defer close(pushed)
		pushDNSQueriesWithConfig(core, queries, cfg)
	}()
	queries <- syntheticQuery("inflight")
	waitFor(t, "the first attempt", received)
	for i := range 5 { // two stay queued, three are shed immediately
		queries <- syntheticQuery(fmt.Sprintf("extra%d", i))
	}
	releaseCore()
	queries <- syntheticQuery("after")
	close(queries)
	waitFor(t, "delivery shutdown", pushed)
	if got := loss.deliveryDropped.Load(); got != 7 {
		t.Fatalf("delivery_dropped = %d, want all 7 captured records", got)
	}
}

func TestShutdownCountsAbandonedDelivery(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer server.Close()
	defer close(release)
	core := testAuthenticatedCore(t, server.URL, "sensor-stop")

	var loss dnsLoss
	cfg := testDNSPushConfig()
	cfg.AttemptTimeout = time.Minute
	cfg.ShutdownFlushLimit = 20 * time.Millisecond
	cfg.Loss = &loss
	queries := make(chan dnscap.Query, 2)
	queries <- syntheticQuery("one")
	queries <- syntheticQuery("two")
	close(queries)
	pushDNSQueriesWithConfig(core, queries, cfg)
	if got := loss.deliveryDropped.Load(); got != 2 {
		t.Fatalf("delivery_dropped = %d, want 2", got)
	}
}

func TestUnpairedEvictionIsCountedButStillDelivered(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	core := testAuthenticatedCore(t, server.URL, "sensor-evict")
	var loss dnsLoss
	cfg := testDNSPushConfig()
	cfg.MaxUnpaired = 2
	cfg.PairWindow = time.Hour
	cfg.QueuedBatches = 16
	cfg.Loss = &loss
	queries := make(chan dnscap.Query, 5)
	for i := range 5 {
		queries <- syntheticQuery(fmt.Sprintf("evict%d", i))
	}
	close(queries)
	pushDNSQueriesWithConfig(core, queries, cfg)
	if got := loss.unpairedEvicted.Load(); got != 3 {
		t.Fatalf("unpaired_evicted = %d, want 3", got)
	}
	if got := loss.deliveryDropped.Load(); got != 0 {
		t.Fatalf("delivery_dropped = %d, want 0", got)
	}
}

func TestHealthReportCollectsEveryCounter(t *testing.T) {
	run := &sensorRun{}
	run.counters.dnsCaptured.Add(9)
	run.droppedDNS.Add(1)
	run.counters.dnsLoss.addDeliveryDropped(2)
	run.counters.dnsLoss.addUnpairedEvicted()
	run.droppedHosts.Add(4)
	got := run.healthReport()
	if got.DNS != (client.DNSHealth{Captured: 9, QueueDropped: 1, DeliveryDropped: 2, UnpairedEvicted: 1}) || got.Hosts.QueueDropped != 4 {
		t.Fatalf("report = %+v", got)
	}
	var none *dnsLoss // workers without a health sink
	none.addDeliveryDropped(1)
	none.addUnpairedEvicted()
}

func TestCombineCaptureLossCountsSharedInterfaceOnce(t *testing.T) {
	dns, passive := capstats.Totals{Supported: true, Kernel: 5, Interface: 3}, capstats.Totals{Supported: true, Kernel: 7, Interface: 4}
	if got := combineCaptureLoss(dns, passive, true); got != (client.CaptureHealth{Supported: true, KernelDropped: 12, InterfaceDropped: 4}) {
		t.Fatalf("shared interface: %+v", got)
	}
	if got := combineCaptureLoss(dns, passive, false); got.InterfaceDropped != 7 {
		t.Fatalf("separate interfaces: %+v", got)
	}
	if got := combineCaptureLoss(capstats.Totals{}, capstats.Totals{}, false); got != (client.CaptureHealth{}) {
		t.Fatalf("no handles: %+v", got)
	}
}
