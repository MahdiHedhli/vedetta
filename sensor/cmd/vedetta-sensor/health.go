package main

import (
	"crypto/rand"
	"encoding/hex"
	"sync/atomic"
	"time"

	"github.com/vedetta-network/vedetta/sensor/internal/capstats"
	"github.com/vedetta-network/vedetta/sensor/internal/client"
)

// The epoch tells Core that counters restarted from zero with a new process.
var (
	processEpoch   = newProcessEpoch()
	processStarted = time.Now()
)

func newProcessEpoch() string {
	var value [16]byte
	_, _ = rand.Read(value[:]) // never fails: crypto/rand aborts the process instead
	return hex.EncodeToString(value[:])
}

// dnsLoss counts DNS records affected between the capture queue and Core. The delivery
// workers share it with the heartbeat, and a nil receiver counts nothing.
type dnsLoss struct {
	deliveryDropped atomic.Uint64
	unpairedEvicted atomic.Uint64
}

func (l *dnsLoss) addDeliveryDropped(records int) {
	if l != nil && records > 0 {
		l.deliveryDropped.Add(uint64(records))
	}
}

func (l *dnsLoss) addUnpairedEvicted() {
	if l != nil {
		l.unpairedEvicted.Add(1)
	}
}

// sensorCounters holds the counters that only the health report reads. Queue drops
// live in sensorRun.droppedDNS and droppedHosts, which the scan loop also logs.
type sensorCounters struct {
	dnsCaptured atomic.Uint64
	dnsLoss     dnsLoss
}

func (r *sensorRun) healthReport() client.SensorHealth {
	return client.SensorHealth{
		Epoch:         processEpoch,
		UptimeSeconds: int64(time.Since(processStarted) / time.Second),
		DNS: client.DNSHealth{
			Captured:        r.counters.dnsCaptured.Load(),
			QueueDropped:    uint64(r.droppedDNS.Load()),
			DeliveryDropped: r.counters.dnsLoss.deliveryDropped.Load(),
			UnpairedEvicted: r.counters.dnsLoss.unpairedEvicted.Load(),
		},
		Hosts:   client.HostHealth{QueueDropped: uint64(r.droppedHosts.Load())},
		Capture: r.captureHealth(),
	}
}

func (r *sensorRun) captureHealth() client.CaptureHealth {
	var dns, passive capstats.Totals
	sameInterface := false
	if r.capturer != nil {
		dns = r.capturer.CaptureLoss()
	}
	if r.passiveCapturer != nil {
		passive = r.passiveCapturer.CaptureLoss()
		sameInterface = r.capturer != nil && r.capturer.Interface() == r.passiveCapturer.Interface()
	}
	return combineCaptureLoss(dns, passive, sameInterface)
}

// combineCaptureLoss adds the losses of the two capture handles. Each handle has its own
// kernel buffer, but handles on one interface both see that interface's drops, so those
// are counted once.
func combineCaptureLoss(dns, passive capstats.Totals, sameInterface bool) client.CaptureHealth {
	iface := dns.Interface + passive.Interface
	if sameInterface {
		iface = max(dns.Interface, passive.Interface)
	}
	return client.CaptureHealth{
		Supported:        dns.Supported || passive.Supported,
		KernelDropped:    dns.Kernel + passive.Kernel,
		InterfaceDropped: iface,
	}
}
