// Package capstats turns per-handle packet-capture loss counters into totals that
// never decrease while the process runs.
package capstats

import "sync"

// Source reads the cumulative drop counters of one open capture handle. The counters
// start at zero when the handle opens and wrap at 32 bits.
type Source interface {
	Dropped() (kernel, iface uint32, err error)
}

// Totals is the loss accumulated over every handle attached so far.
type Totals struct {
	Supported bool // at least one handle has reported its counters
	Kernel    uint64
	Interface uint64
}

// Loss accumulates counters across capture restarts. The zero value is ready to use.
//
// Dropped reads libpcap state, so it must not run concurrently with itself or with the
// handle being closed: the mutex serializes readers, and the owner must call Detach
// before Close. Reading while another goroutine waits for a packet is supported; it
// touches only counters that the read path does not write.
type Loss struct {
	mu            sync.Mutex
	source        Source
	kernel, iface uint32 // last raw values from source
	totals        Totals
}

// Attach starts tracking a newly opened handle.
func (l *Loss) Attach(source Source) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sample()
	l.source, l.kernel, l.iface = source, 0, 0
}

// Detach takes a final reading and forgets the handle. After it returns, the handle
// is never used again and may be closed.
func (l *Loss) Detach() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sample()
	l.source = nil
}

// Totals returns the current totals, refreshed from the attached handle.
func (l *Loss) Totals() Totals {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sample()
	return l.totals
}

func (l *Loss) sample() {
	if l.source == nil {
		return
	}
	kernel, iface, err := l.source.Dropped()
	if err != nil {
		return // keep the last good totals
	}
	l.totals.Supported = true
	l.totals.Kernel += advance(&l.kernel, kernel)
	l.totals.Interface += advance(&l.iface, iface)
}

// advance returns how far a wrapping counter moved. A step of more than half its range
// is a counter that went backwards, for example an interface that was re-created, and
// counts as no movement rather than as billions of lost packets.
func advance(last *uint32, current uint32) uint64 {
	delta := current - *last
	*last = current
	if delta >= 1<<31 {
		return 0
	}
	return uint64(delta)
}
