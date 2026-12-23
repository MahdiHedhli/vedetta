//go:build !windows

// Passive discovery is pcap-backed (libpcap) and therefore Unix-only. On Windows the
// same pcap path would require Npcap AND would run untested parsing as LocalSystem, so
// the Windows build gets a driver-free no-op stub (capture_windows.go) until Npcap is
// an explicit, opt-in tier (spec 006 Phase 3).
package passive

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcap"
	"github.com/vedetta-network/vedetta/sensor/internal/capstats"
	"github.com/vedetta-network/vedetta/sensor/internal/netinfo"
)

// Capturer listens for passive discovery signals on the local network.
type Capturer struct {
	iface   string
	filter  string
	config  Config
	handler *pcap.Handle
	loss    capstats.Loss

	mu     sync.Mutex
	stopCh chan struct{}
	doneCh chan struct{}
	run    bool
}

// NewCapturer creates a passive discovery capturer.
func NewCapturer(cfg Config) (*Capturer, error) {
	if !cfg.EnableARP && !cfg.EnableDHCP && !cfg.EnableMDNS && !cfg.EnableSSDP {
		return nil, fmt.Errorf("no passive discovery sources enabled")
	}

	iface := strings.TrimSpace(cfg.Interface)
	if iface == "" || iface == "auto" {
		selection, err := netinfo.SelectCaptureInterface(netinfo.CaptureSelectionOptions{
			Preferred: cfg.Interface,
			CoreURL:   cfg.CoreURL,
			ScanCIDR:  cfg.CIDR,
			Purpose:   "passive discovery",
		})
		if err != nil {
			return nil, fmt.Errorf("auto-detect interface: %w", err)
		}
		iface = selection.Name
		log.Printf("passive: %s", netinfo.FormatCaptureSelection(selection, "passive discovery"))
	}

	return &Capturer{
		iface:   iface,
		filter:  captureFilter(cfg),
		config:  cfg,
		stopCh:  make(chan struct{}),
		doneCh:  make(chan struct{}),
		handler: nil,
	}, nil
}

// Start begins passive capture in the background.
func (c *Capturer) Start() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.run {
		return fmt.Errorf("capturer already running")
	}

	handle, err := pcap.OpenLive(c.iface, 65535, false, 30*time.Second)
	if err != nil {
		return fmt.Errorf("open pcap on %s: %w", c.iface, err)
	}
	if err := handle.SetBPFFilter(c.filter); err != nil {
		handle.Close()
		return fmt.Errorf("set BPF filter: %w", err)
	}

	c.loss.Attach(capstats.FromPCAP(handle))
	c.handler = handle
	c.run = true
	go c.loop()
	log.Printf("passive: discovery capture started on interface %s with filter %q", c.iface, c.filter)
	return nil
}

// CaptureLoss returns the packets lost before this capturer could read them.
func (c *Capturer) CaptureLoss() capstats.Totals { return c.loss.Totals() }

// Interface returns the active capture interface.
func (c *Capturer) Interface() string {
	return c.iface
}

// Stop gracefully stops passive capture.
func (c *Capturer) Stop() {
	c.mu.Lock()
	if !c.run {
		c.mu.Unlock()
		return
	}
	close(c.stopCh)
	c.mu.Unlock()

	<-c.doneCh

	c.mu.Lock()
	if c.handler != nil {
		c.loss.Detach() // the counters must not be read once the handle is closed
		c.handler.Close()
		c.handler = nil
	}
	c.run = false
	c.mu.Unlock()

	log.Printf("passive: discovery capture stopped")
}

func (c *Capturer) loop() {
	defer close(c.doneCh)

	packetSource := gopacket.NewPacketSource(c.handler, c.handler.LinkType())
	packets := packetSource.Packets()

	for {
		select {
		case packet := <-packets:
			if packet == nil {
				return
			}
			for _, host := range parsePacket(packet, c.config) {
				if c.config.OnHost != nil {
					c.config.OnHost(host)
				}
			}
		case <-c.stopCh:
			return
		}
	}
}

func captureFilter(cfg Config) string {
	var parts []string
	if cfg.EnableARP {
		parts = append(parts, "arp")
	}
	if cfg.EnableDHCP {
		parts = append(parts, "(udp and (port 67 or port 68))")
	}
	if cfg.EnableMDNS {
		parts = append(parts, "(udp and port 5353)")
	}
	if cfg.EnableSSDP {
		parts = append(parts, "(udp and port 1900)")
	}
	return strings.Join(parts, " or ")
}
