//go:build !windows

package dnscap

import (
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket/pcap"
	"github.com/vedetta-network/vedetta/sensor/internal/capstats"
)

// statsCaptureHandle reports counters like a libpcap handle and fails the test when
// they are read after Close, which would be a use after free on the real handle.
type statsCaptureHandle struct {
	*fakePacketCaptureHandle
	t     *testing.T
	stats pcap.Stats
}

func (h *statsCaptureHandle) Stats() (*pcap.Stats, error) {
	select {
	case <-h.closed:
		h.t.Error("Stats called on a closed handle")
	default:
	}
	stats := h.stats
	return &stats, nil
}

func TestCaptureLossStaysMonotonicAcrossRestart(t *testing.T) {
	handles := []*statsCaptureHandle{
		{newFakePacketCaptureHandle(), t, pcap.Stats{PacketsReceived: 90, PacketsDropped: 7, PacketsIfDropped: 2}},
		{newFakePacketCaptureHandle(), t, pcap.Stats{PacketsReceived: 1, PacketsDropped: 1}},
	}
	opened := 0
	c := &Capturer{
		iface: "synthetic0", batchSize: 1, batchTimeout: time.Hour,
		openLive: func(string, int32, bool, time.Duration) (packetCaptureHandle, error) {
			opened++
			return handles[opened-1], nil
		},
	}
	expect := func(step string, want capstats.Totals) {
		t.Helper()
		if got := c.CaptureLoss(); got != want {
			t.Fatalf("%s: %+v, want %+v", step, got, want)
		}
	}
	expect("before start", capstats.Totals{})

	stop := make(chan struct{})
	var readers sync.WaitGroup
	readers.Add(1)
	go func() { // a heartbeat may read at any point of the lifecycle
		defer readers.Done()
		var last uint64
		for {
			select {
			case <-stop:
				return
			default:
			}
			if total := c.CaptureLoss().Kernel; total < last {
				t.Errorf("total went from %d to %d", last, total)
				return
			} else {
				last = total
			}
		}
	}()

	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	expect("first handle", capstats.Totals{Supported: true, Kernel: 7, Interface: 2})
	c.Stop()
	expect("stopped", capstats.Totals{Supported: true, Kernel: 7, Interface: 2})
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	expect("restarted", capstats.Totals{Supported: true, Kernel: 8, Interface: 2})
	c.Stop()
	close(stop)
	readers.Wait()
}
