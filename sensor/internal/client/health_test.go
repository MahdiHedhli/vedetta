package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestHeartbeatBodyMatchesContract(t *testing.T) {
	tokenPath := testTokenPath(t)
	if err := os.WriteFile(tokenPath, []byte("synthetic-heartbeat-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VEDETTA_SENSOR_TOKEN_FILE", tokenPath)
	bodies := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if len(raw) > 0 && r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusNoContent)
		bodies <- string(raw)
	}))
	defer server.Close()
	core, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	health := SensorHealth{
		Epoch: "000102030405060708090a0b0c0d0e0f", UptimeSeconds: 61,
		DNS:     DNSHealth{Captured: 1000, QueueDropped: 2, DeliveryDropped: 3, UnpairedEvicted: 4},
		Hosts:   HostHealth{QueueDropped: 5},
		Capture: CaptureHealth{Supported: true, KernelDropped: 6, InterfaceDropped: 7},
	}
	if err := core.Heartbeat(context.Background(), health); err != nil {
		t.Fatal(err)
	}
	const golden = `{"health":{"epoch":"000102030405060708090a0b0c0d0e0f","uptime_seconds":61,` +
		`"dns":{"captured":1000,"queue_dropped":2,"delivery_dropped":3,"unpaired_evicted":4},` +
		`"hosts":{"queue_dropped":5},` +
		`"capture":{"supported":true,"kernel_dropped":6,"interface_dropped":7}}}`
	if got := <-bodies; got != golden {
		t.Fatalf("heartbeat body\n got %s\nwant %s", got, golden)
	}

	if err := core.Heartbeat(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-bodies; got != "" {
		t.Fatalf("heartbeat without health sent %q", got)
	}
}
