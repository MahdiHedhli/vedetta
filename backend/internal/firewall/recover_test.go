package firewall

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// faultyConnector panics in Poll and ListClients while the matching flag is set.
type faultyConnector struct {
	pollBroken, listBroken atomic.Bool
}

func (*faultyConnector) Name() string                                    { return "faulty" }
func (*faultyConnector) Discover(context.Context) (*FirewallInfo, error) { return nil, nil }
func (*faultyConnector) Connect(context.Context) error                   { return nil }
func (*faultyConnector) Disconnect() error                               { return nil }
func (*faultyConnector) Health() ConnectorHealth                         { return ConnectorHealth{Connected: true} }
func (c *faultyConnector) Poll(context.Context) ([]FirewallEvent, error) {
	if c.pollBroken.Load() {
		panic("synthetic poll fault")
	}
	return nil, nil
}
func (c *faultyConnector) ListClients(context.Context) ([]ClientInfo, error) {
	if c.listBroken.Load() {
		panic("synthetic inventory fault")
	}
	return nil, nil
}

// One faulty cycle shows in the connector's health, does not end the process or
// the loop, and clears once a cycle completes, even a quiet one.
func TestManagerSurvivesPanicInOneCycle(t *testing.T) {
	for _, loop := range []string{"poll", "inventory"} {
		t.Run(loop, func(t *testing.T) {
			conn := &faultyConnector{}
			broken := &conn.pollBroken
			if loop == "inventory" {
				broken = &conn.listBroken
			}
			broken.Store(true)

			mgr := NewManager(func([]models.Event) error { return nil })
			mgr.SetDeviceSink(func([]ClientInfo) error { return nil }, 5*time.Millisecond)
			mgr.Register(ConnectorConfig{Name: "faulty", Type: "test", PollInterval: 5 * time.Millisecond, Enabled: true}, conn)
			if err := mgr.Start(); err != nil {
				t.Fatal(err)
			}
			defer mgr.Stop()

			waitForError := func(want string) {
				t.Helper()
				deadline := time.Now().Add(10 * time.Second)
				var got string
				for time.Now().Before(deadline) {
					health, err := mgr.Health("faulty")
					if err != nil {
						t.Fatal(err)
					}
					if got = health.LastError; got == want {
						return
					}
					time.Sleep(2 * time.Millisecond)
				}
				t.Fatalf("connector error = %q, want %q", got, want)
			}
			waitForError("collection cycle failed unexpectedly")
			broken.Store(false)
			waitForError("")
		})
	}
}
