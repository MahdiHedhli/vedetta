package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/sensor/internal/client"
	"github.com/vedetta-network/vedetta/sensor/internal/netscan"
)

// coreDeviceLimit is the number of bytes that Core reads from a device report.
const coreDeviceLimit = 1 << 20

// hostCore stands in for Core's device endpoint. Like Core, it stops reading at the
// limit and answers 400 when what it has read is not a complete report.
type hostCore struct {
	refuse      func(netscan.DiscoveredHost) bool
	refuseUntil int // refuse every report up to and including this attempt
	status      int // for a refused host; 400 if unset
	transient   func(attempt int) bool

	mu       sync.Mutex
	attempts int
	sizes    []int
	accepted []string
}

func (c *hostCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "read", http.StatusInternalServerError)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.attempts++
	c.sizes = append(c.sizes, len(body))
	if c.transient != nil && c.transient(c.attempts) {
		http.Error(w, "synthetic outage", http.StatusServiceUnavailable)
		return
	}
	var report client.DeviceReport
	if err := json.Unmarshal(body[:min(len(body), coreDeviceLimit)], &report); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	if c.attempts <= c.refuseUntil || c.refuse != nil && slices.ContainsFunc(report.Hosts, c.refuse) {
		http.Error(w, "synthetic refusal", max(c.status, http.StatusBadRequest))
		return
	}
	for _, host := range report.Hosts {
		c.accepted = append(c.accepted, host.IPAddress)
	}
	_ = json.NewEncoder(w).Encode(map[string]int{"accepted": len(report.Hosts)})
}

func (c *hostCore) wantAll(t *testing.T, hosts []netscan.DiscoveredHost, except ...string) {
	t.Helper()
	want := []string{}
	for _, host := range hosts {
		if !slices.Contains(except, host.IPAddress) {
			want = append(want, host.IPAddress)
		}
	}
	got := slices.Clone(c.accepted)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("Core stored %d hosts, want these %d once each:\n got %v\nwant %v", len(got), len(want), got, want)
	}
}

func plainHosts(total int) []netscan.DiscoveredHost {
	hosts := make([]netscan.DiscoveredHost, total)
	for index := range hosts {
		hosts[index] = netscan.DiscoveredHost{
			IPAddress: fmt.Sprintf("2001:db8::%x", index+1), Status: "up", DiscoverySource: "synthetic",
			ObservedAt: time.Unix(1_751_000_000, 0).UTC(),
		}
	}
	return hosts
}

// largeHosts returns hosts with as much evidence as a host can carry, in bytes that
// take six times their size in JSON.
func largeHosts(total int) []netscan.DiscoveredHost {
	hosts := plainHosts(total)
	for index := range hosts {
		for item := range 32 {
			hosts[index].IdentityEvidence = append(hosts[index].IdentityEvidence, netscan.IdentityEvidence{
				Type: "synthetic", Value: fmt.Sprintf("%02d", item) + strings.Repeat("\x80", 510), Source: "synthetic",
			})
		}
	}
	return hosts
}

func shortHostPushConfig() hostPushConfig {
	cfg := productionHostPushConfig // the production loop; only its delays are shortened
	cfg.FlushInterval = 5 * time.Millisecond
	cfg.RetryBaseDelay, cfg.RetryMaxDelay = time.Millisecond, 5*time.Millisecond
	return cfg
}

// deliverAllHosts runs the production outbox over the hosts until it has drained, and
// returns the number of hosts that it dropped.
func deliverAllHosts(t *testing.T, stub *hostCore, hosts []netscan.DiscoveredHost, cfg hostPushConfig) int64 {
	t.Helper()
	server := httptest.NewServer(stub)
	defer server.Close()
	core := testAuthenticatedCore(t, server.URL, "sensor-host-payload")
	observations := make(chan netscan.DiscoveredHost, len(hosts))
	for _, host := range hosts {
		observations <- host
	}
	close(observations)
	var dropped atomic.Int64
	pushPassiveHostsWithConfig(core, "192.0.2.0/24", observations, &dropped, cfg)
	return dropped.Load()
}

// Large hosts fill a report long before the host count does. They must neither be
// lost nor hold back the hosts around them.
func TestHostDeliveryCutsBatchesBySize(t *testing.T) {
	stub := &hostCore{}
	hosts := plainHosts(80)
	copy(hosts, largeHosts(70))
	if dropped := deliverAllHosts(t, stub, hosts, shortHostPushConfig()); dropped != 0 {
		t.Errorf("dropped = %d, want none", dropped)
	}
	stub.wantAll(t, hosts)
	if largest := slices.Max(stub.sizes); largest > coreDeviceLimit {
		t.Errorf("largest report = %d bytes, want at most %d", largest, coreDeviceLimit)
	}
}

// A host that Core will never take is dropped alone and counted.
func TestHostDeliveryDropsOnlyRefusedHosts(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusRequestEntityTooLarge} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			hosts := plainHosts(120)
			refused := []string{hosts[0].IPAddress, hosts[42].IPAddress, hosts[119].IPAddress}
			stub := &hostCore{status: status, refuse: func(host netscan.DiscoveredHost) bool {
				return slices.Contains(refused, host.IPAddress)
			}}
			if dropped := deliverAllHosts(t, stub, hosts, shortHostPushConfig()); dropped != 3 {
				t.Errorf("dropped = %d, want 3", dropped)
			}
			stub.wantAll(t, hosts, refused...)
			// Isolating one host out of 50 takes at most two requests per halving.
			if stub.attempts > 3+3*12 {
				t.Errorf("requests = %d, want a bounded number", stub.attempts)
			}
		})
	}
}

func TestHostDeliveryDropsRefusedHostWithoutNeighbors(t *testing.T) {
	stub := &hostCore{refuse: func(netscan.DiscoveredHost) bool { return true }}
	if dropped := deliverAllHosts(t, stub, plainHosts(1), shortHostPushConfig()); dropped != 1 {
		t.Errorf("dropped = %d, want 1", dropped)
	}
	if stub.attempts != 1 {
		t.Errorf("requests = %d, want 1", stub.attempts)
	}
}

// When every host of a batch is refused, the hosts are not what is wrong. They are
// retained, with the usual delay between tries, and delivered once Core takes them.
func TestHostDeliveryRetainsHostsWhileEverythingIsRefused(t *testing.T) {
	hosts := plainHosts(60)
	// A batch of 50 takes 99 requests until each host was refused alone.
	stub := &hostCore{refuseUntil: 2 * 99}
	cfg := shortHostPushConfig()
	cfg.RetryBaseDelay, cfg.RetryMaxDelay = 20*time.Millisecond, 20*time.Millisecond
	start := time.Now()
	if dropped := deliverAllHosts(t, stub, hosts, cfg); dropped != 0 {
		t.Errorf("dropped = %d, want none", dropped)
	}
	stub.wantAll(t, hosts)
	if stub.attempts != 2*99+2 {
		t.Errorf("requests = %d, want two refused tries and two accepted batches", stub.attempts)
	}
	if elapsed := time.Since(start); elapsed < 2*cfg.RetryBaseDelay {
		t.Errorf("drained after %s, want a delay after each refused try", elapsed)
	}
}

// A transient failure is retried with the same hosts; it neither splits nor drops.
func TestHostDeliveryRetriesTransientFailuresUnsplit(t *testing.T) {
	stub := &hostCore{transient: func(attempt int) bool { return attempt <= 5 }}
	hosts := plainHosts(50)
	if dropped := deliverAllHosts(t, stub, hosts, shortHostPushConfig()); dropped != 0 {
		t.Errorf("dropped = %d, want none", dropped)
	}
	stub.wantAll(t, hosts)
	if stub.attempts != 6 {
		t.Errorf("requests = %d, want five failures and one success", stub.attempts)
	}
}

// deliverScan runs a service delivery, which has no limit on attempts.
func deliverScan(t *testing.T, stub *hostCore, hosts []netscan.DiscoveredHost, cfg scanDeliveryConfig) error {
	t.Helper()
	server := httptest.NewServer(stub)
	defer server.Close()
	core := testAuthenticatedCore(t, server.URL, "sensor-scan-payload")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cfg.RetryBaseDelay, cfg.RetryMaxDelay = time.Millisecond, 2*time.Millisecond
	return deliverScanResultWithConfig(ctx, core, &netscan.ScanResult{
		Hosts: hosts, ScanTime: time.Unix(1_751_000_000, 0).UTC(),
	}, "192.0.2.0/24", "default", cfg)
}

// A scan of a wide range can find more hosts than one report holds.
func TestScanDeliveryCutsResultsBySize(t *testing.T) {
	stub := &hostCore{transient: func(attempt int) bool { return attempt == 2 }}
	hosts := plainHosts(10000)
	if err := deliverScan(t, stub, hosts, productionScanDeliveryConfig); err != nil {
		t.Fatal(err)
	}
	stub.wantAll(t, hosts)
	if largest := slices.Max(stub.sizes); largest > coreDeviceLimit {
		t.Errorf("largest report = %d bytes, want at most %d", largest, coreDeviceLimit)
	}
}

// A refused scan result ends with an error. The next scan reports its hosts again.
func TestScanDeliveryEndsWhenHostsAreRefused(t *testing.T) {
	hosts := plainHosts(100)
	for name, cfg := range map[string]scanDeliveryConfig{
		"service": productionScanDeliveryConfig, "one shot": oneShotScanDeliveryConfig,
	} {
		t.Run(name, func(t *testing.T) {
			stub := &hostCore{refuse: func(host netscan.DiscoveredHost) bool { return host.IPAddress == hosts[42].IPAddress }}
			err := deliverScan(t, stub, hosts, cfg)
			if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error = %v, want one that reports the refused host", err)
			}
			stub.wantAll(t, hosts, hosts[42].IPAddress)

			stub = &hostCore{refuse: func(netscan.DiscoveredHost) bool { return true }}
			err = deliverScan(t, stub, hosts, cfg)
			if _, refused := client.RefusedRequestStatus(err); !refused {
				t.Fatalf("error = %v, want the refusal", err)
			}
			if want := 2*len(hosts) - 1; stub.attempts != want {
				t.Errorf("requests = %d, want %d", stub.attempts, want)
			}
		})
	}
}
