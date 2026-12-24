package dnsintel

import (
	"math"
	"slices"
	"sync"
	"time"
)

// BeaconDetector tracks per-(source, domain) query timestamps and detects
// beaconing behavior — regular, periodic DNS queries that suggest C2 callbacks.
//
// Detection method: coefficient of variation (CV) of inter-query intervals.
// CV = stddev / mean. A CV < 0.15 indicates highly regular timing.
// Normal user browsing has CV > 0.5. Beaconing malware typically CV < 0.1.
//
// State is bounded two ways: each pair keeps at most WindowSize timestamps, and
// the number of pairs is capped with least-recently-seen eviction. Pairs seen
// only once are evicted before pairs seen repeatedly, because only repeated
// pairs can become beacons. Stale entries also expire after the configured TTL.
type BeaconDetector struct {
	mu      sync.Mutex
	entries map[beaconKey]*beaconEntry
	bound   *stateBound[beaconKey, *beaconEntry]

	// MinSamples is the minimum number of queries before scoring (default: 6).
	MinSamples int

	// WindowSize is the rolling window of timestamps to keep (default: 32).
	WindowSize int

	// CVThreshold is the coefficient of variation below which beaconing
	// is flagged (default: 0.15).
	CVThreshold float64

	// EntryTTL is how long to keep an entry without new queries (default: 2h).
	EntryTTL time.Duration
}

type beaconKey struct {
	SourceHash string
	Domain     string // as stateKey returns it
}

type beaconEntry struct {
	timestamps []time.Time
	lastSeen   time.Time
}

// record adds ts in event order, keeping the most recent window timestamps, and
// reports whether it did. A source can deliver old events between live ones, for
// example after a restart. One that is older than the whole window is left out: it
// would only put a gap next to the live samples and hide their regularity.
//
// The backing array starts small, since most pairs are seen once, and never grows
// past the window.
func (entry *beaconEntry) record(ts time.Time, window int) bool {
	window = max(window, 1)
	n := len(entry.timestamps)
	at := n
	for at > 0 && ts.Before(entry.timestamps[at-1]) {
		at--
	}
	if at == 0 && n > 0 {
		return false
	}
	if at == n {
		entry.lastSeen = ts
	}
	if n >= window {
		// Drop the oldest and close the gap up to where ts belongs.
		copy(entry.timestamps, entry.timestamps[1:at])
		entry.timestamps[at-1] = ts
		return true
	}
	if n == cap(entry.timestamps) {
		grown := make([]time.Time, n, min(max(2*n, 1), window))
		copy(grown, entry.timestamps)
		entry.timestamps = grown
	}
	entry.timestamps = slices.Insert(entry.timestamps, at, ts)
	return true
}

// BeaconResult holds the output of the beaconing analysis.
type BeaconResult struct {
	Score        float64       // 0.0 (not beaconing) to 1.0 (definite beacon)
	IsBeaconing  bool          // True if CV < threshold and enough samples
	CV           float64       // Coefficient of variation of intervals
	MeanInterval time.Duration // Average time between queries
	SampleCount  int           // Number of timestamps in the window
}

// NewBeaconDetector creates a BeaconDetector with sensible defaults.
func NewBeaconDetector() *BeaconDetector {
	entries := make(map[beaconKey]*beaconEntry)
	return &BeaconDetector{
		entries:     entries,
		bound:       newStateBound(entries, defaultMaxBeaconPairs, defaultMaxBeaconPairs/2),
		MinSamples:  8, // Increased from 6 → fewer false beacons from short regular bursts
		WindowSize:  32,
		CVThreshold: 0.13, // Slightly stricter than 0.15
		EntryTTL:    2 * time.Hour,
	}
}

// RecordAndScore records a DNS query timestamp and returns the current
// beaconing assessment for the (source, domain) pair. A query older than the
// pair's window is not recorded and gets no score.
func (bd *BeaconDetector) RecordAndScore(sourceHash, domain string, ts time.Time) BeaconResult {
	bd.mu.Lock()
	defer bd.mu.Unlock()

	key := beaconKey{SourceHash: sourceHash, Domain: stateKey(domain)}
	bd.bound.use(key)
	entry, exists := bd.entries[key]
	if !exists {
		entry = &beaconEntry{}
		bd.entries[key] = entry
	}
	if !entry.record(ts, bd.WindowSize) {
		return BeaconResult{SampleCount: len(entry.timestamps)}
	}

	// Need minimum samples for meaningful statistics
	if len(entry.timestamps) < bd.MinSamples {
		return BeaconResult{SampleCount: len(entry.timestamps)}
	}

	// Calculate inter-query intervals
	intervals := make([]float64, len(entry.timestamps)-1)
	for i := 1; i < len(entry.timestamps); i++ {
		intervals[i-1] = entry.timestamps[i].Sub(entry.timestamps[i-1]).Seconds()
	}

	// Calculate mean and stddev
	mean := meanFloat(intervals)
	if mean < 1.0 {
		// Sub-second intervals are noise, not beaconing
		return BeaconResult{SampleCount: len(entry.timestamps)}
	}

	stddev := stddevFloat(intervals, mean)
	cv := stddev / mean

	// Score: map CV to 0–1 suspicion scale
	// CV < 0.05 = near-perfect regularity = score 1.0
	// CV 0.05–0.15 = suspicious = score 0.5–1.0
	// CV 0.15–0.30 = mild = score 0.1–0.5
	// CV > 0.30 = normal = score 0
	var score float64
	switch {
	case cv < 0.05:
		score = 1.0
	case cv < bd.CVThreshold:
		score = 0.5 + 0.5*(bd.CVThreshold-cv)/(bd.CVThreshold-0.05)
	case cv < 0.30:
		score = 0.1 + 0.4*(0.30-cv)/(0.30-bd.CVThreshold)
	default:
		score = 0
	}

	return BeaconResult{
		Score:        clamp(score),
		IsBeaconing:  cv < bd.CVThreshold,
		CV:           cv,
		MeanInterval: time.Duration(mean * float64(time.Second)),
		SampleCount:  len(entry.timestamps),
	}
}

// EvictStale removes entries that haven't been seen within the TTL.
// Should be called periodically (e.g. every 15 minutes).
func (bd *BeaconDetector) EvictStale(now time.Time) int {
	bd.mu.Lock()
	defer bd.mu.Unlock()

	bd.bound.settle()
	evicted := 0
	for key, entry := range bd.entries {
		if now.Sub(entry.lastSeen) > bd.EntryTTL {
			bd.bound.forget(key)
			evicted++
		}
	}
	return evicted
}

// EntryCount returns the number of active (source, domain) pairs tracked.
func (bd *BeaconDetector) EntryCount() int {
	bd.mu.Lock()
	defer bd.mu.Unlock()
	return len(bd.entries)
}

// Evictions returns how many pairs the entry cap has displaced since start.
// Expiry by age is not counted.
func (bd *BeaconDetector) Evictions() uint64 {
	bd.mu.Lock()
	defer bd.mu.Unlock()
	return bd.bound.evictions
}

func meanFloat(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	return sum / float64(len(vals))
}

func stddevFloat(vals []float64, mean float64) float64 {
	if len(vals) < 2 {
		return 0
	}
	sumSq := 0.0
	for _, v := range vals {
		diff := v - mean
		sumSq += diff * diff
	}
	return math.Sqrt(sumSq / float64(len(vals)))
}
