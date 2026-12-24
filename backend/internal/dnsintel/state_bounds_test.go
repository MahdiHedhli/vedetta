package dnsintel

import (
	"fmt"
	"math/rand"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// The three caps are written out here rather than read from the constants, so
// that changing a default is a visible decision.
const (
	wantBeaconCap    = 50_000
	wantRebindingCap = 25_000
	wantFirewallCap  = 25_000
	capOverrun       = 1_000
)

var boundsBase = time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC)

func TestBeaconStateIsCapped(t *testing.T) {
	bd := NewBeaconDetector()
	for i := 0; i < wantBeaconCap+capOverrun; i++ {
		bd.RecordAndScore("source", fmt.Sprintf("d%d.example", i), boundsBase.Add(time.Duration(i)*time.Millisecond))
	}
	if got := bd.EntryCount(); got > wantBeaconCap {
		t.Fatalf("beacon pairs = %d, want at most %d", got, wantBeaconCap)
	}
	if got := bd.Evictions(); got != capOverrun {
		t.Fatalf("evictions = %d, want %d", got, capOverrun)
	}
}

func TestRebindingStateIsCapped(t *testing.T) {
	r := NewRebindingDetector(24 * time.Hour)
	for i := 0; i < wantRebindingCap+capOverrun; i++ {
		r.Check(fmt.Sprintf("d%d.example", i), "203.0.113.10")
	}
	if got := r.Stats()["tracked_domains"].(int); got > wantRebindingCap {
		t.Fatalf("rebinding domains = %d, want at most %d", got, wantRebindingCap)
	}
	if got := r.Evictions(); got != capOverrun {
		t.Fatalf("evictions = %d, want %d", got, capOverrun)
	}
}

func TestFirewallStateIsCapped(t *testing.T) {
	f := NewFirewallFirstSeen(24 * time.Hour)
	for i := 0; i < wantFirewallCap+capOverrun; i++ {
		f.Observe("192.0.2.10", fmt.Sprintf("dst-%d", i), "rule", boundsBase.Add(time.Duration(i)*time.Millisecond))
	}
	if got := f.EntryCount(); got > wantFirewallCap {
		t.Fatalf("firewall keys = %d, want at most %d", got, wantFirewallCap)
	}
	if got := f.Evictions(); got != capOverrun {
		t.Fatalf("evictions = %d, want %d", got, capOverrun)
	}
}

func TestBeaconSurvivesOneOffDomains(t *testing.T) {
	bd := NewBeaconDetector()
	bd.bound.limit, bd.bound.repeatLimit = 100, 50

	var result BeaconResult
	oneOff := 0
	for contact := 0; contact < 12; contact++ {
		at := boundsBase.Add(time.Duration(contact) * time.Minute)
		result = bd.RecordAndScore("source", "beacon.example", at)
		// Far more new names than the table holds, between every two contacts.
		// The first gap is short: until the second contact nothing sets the
		// pair apart from any other name.
		burst := 500
		if contact == 0 {
			burst = 50
		}
		for i := 0; i < burst; i++ {
			bd.RecordAndScore("source", fmt.Sprintf("one-off-%d.example", oneOff), at)
			oneOff++
		}
	}
	if !result.IsBeaconing || result.SampleCount != 12 {
		t.Fatalf("beacon lost among one-off domains: %+v", result)
	}
	if got := bd.EntryCount(); got > 100 {
		t.Fatalf("entries = %d, want at most 100", got)
	}
}

func TestBeaconRepeatedPairsLeaveRoomForNewOnes(t *testing.T) {
	bd := NewBeaconDetector()
	bd.bound.limit, bd.bound.repeatLimit = 100, 50
	for round := 0; round < 3; round++ {
		for i := 0; i < 100; i++ {
			bd.RecordAndScore("source", fmt.Sprintf("busy-%d.example", i), boundsBase)
		}
	}
	bd.RecordAndScore("source", "new.example", boundsBase)
	for i := 0; i < 49; i++ {
		bd.RecordAndScore("source", fmt.Sprintf("other-%d.example", i), boundsBase)
	}
	if got := bd.RecordAndScore("source", "new.example", boundsBase).SampleCount; got != 2 {
		t.Fatalf("new pair kept %d samples, want 2: repeated pairs crowded it out", got)
	}
}

func TestBeaconWindowDoesNotGrow(t *testing.T) {
	bd := NewBeaconDetector()
	key := beaconKey{SourceHash: "source", Domain: "busy.example"}
	bd.RecordAndScore(key.SourceHash, key.Domain, boundsBase)
	if got := cap(bd.entries[key].timestamps); got > 2 {
		t.Fatalf("one query reserved room for %d timestamps", got)
	}
	for i := 1; i < 1_000; i++ {
		bd.RecordAndScore(key.SourceHash, key.Domain, boundsBase.Add(time.Duration(i)*time.Second))
	}
	stamps := bd.entries[key].timestamps
	if len(stamps) != bd.WindowSize || cap(stamps) != bd.WindowSize {
		t.Fatalf("len=%d cap=%d, want both %d", len(stamps), cap(stamps), bd.WindowSize)
	}
	for i, got := range stamps {
		if want := boundsBase.Add(time.Duration(1_000-bd.WindowSize+i) * time.Second); !got.Equal(want) {
			t.Fatalf("timestamp %d = %s, want %s", i, got, want)
		}
	}
}

func TestEvictedFirewallKeyIsFirstSeenAgain(t *testing.T) {
	f := NewFirewallFirstSeen(24 * time.Hour)
	f.bound.limit = 3
	observe := func(dst string) bool { return f.Observe("192.0.2.10", dst, "rule", boundsBase) }

	for _, dst := range []string{"a", "b", "c", "d"} {
		if !observe(dst) {
			t.Fatalf("new destination %q not reported as first seen", dst)
		}
	}
	if observe("d") {
		t.Fatal("recent destination reported as first seen again")
	}
	if !observe("a") {
		t.Fatal("evicted destination should be first seen again")
	}
	if f.EntryCount() != 3 || f.Evictions() != 2 {
		t.Fatalf("entries=%d evictions=%d, want 3 and 2", f.EntryCount(), f.Evictions())
	}
}

func TestFirewallKeyLengthIsBounded(t *testing.T) {
	long := strings.Repeat("r", 64<<10)
	a := firewallSeenKey("192.0.2.10", "203.0.113.10", long+"a")
	b := firewallSeenKey("192.0.2.10", "203.0.113.10", long+"b")
	if len(a) > maxStateKeyBytes || a == b {
		t.Fatalf("len=%d distinct=%t, want a short key that keeps rules apart", len(a), a != b)
	}
}

// failEvent runs one event through enrichment and then rolls it back, as the
// processor does when the event cannot be stored.
func failEvent(e *Enricher, event models.Event) {
	enrich, _, rollback := e.BeginEventState(event)
	enrich(&event)
	rollback()
}

func storeEvent(e *Enricher, event models.Event) models.Event {
	enrich, commit, _ := e.BeginEventState(event)
	enrich(&event)
	commit()
	return event
}

func boundsDNSEvent(domain, answer string, at time.Time) models.Event {
	return models.Event{EventType: "dns_query", SourceHash: "source", Domain: domain, ResolvedIP: answer, Timestamp: at}
}

func boundsFirewallEvent(dst string, at time.Time) models.Event {
	return models.Event{EventType: "firewall_log", SourceIP: "192.0.2.10", Blocked: true, Timestamp: at,
		Metadata: fmt.Sprintf(`{"action":"block","dst_ip":%q,"rule":"synthetic"}`, dst)}
}

// With every table full, an event that fails to store must not cost an existing
// entry its place, however often it is retried.
func TestRolledBackEventDoesNotEvict(t *testing.T) {
	e := NewEnricher(nil)
	e.Beacon.bound.limit, e.Beacon.bound.repeatLimit = 4, 2
	e.Rebinding.bound.limit = 4
	e.FirewallSeen.bound.limit = 4
	for i := 0; i < 4; i++ {
		storeEvent(e, boundsDNSEvent(fmt.Sprintf("kept%d.example", i), "203.0.113.10", boundsBase))
		storeEvent(e, boundsFirewallEvent(fmt.Sprintf("203.0.113.%d", i+1), boundsBase))
	}

	for retry := 0; retry < 10; retry++ {
		at := boundsBase.Add(time.Duration(retry+1) * time.Minute)
		failEvent(e, boundsDNSEvent("failing.example", "203.0.113.20", at))
		failEvent(e, boundsFirewallEvent("203.0.113.200", at))
	}

	// kept0 and 203.0.113.1 are the oldest entries, the ones a new key displaces.
	rebound := storeEvent(e, boundsDNSEvent("kept0.example", "192.168.1.20", boundsBase.Add(time.Hour)))
	if !containsTag(rebound.Tags, "dns_rebinding") {
		t.Error("rebinding history was lost to an event that was never stored")
	}
	if got := len(e.Beacon.entries[beaconKey{SourceHash: "source", Domain: "kept0.example"}].timestamps); got != 2 {
		t.Errorf("beacon history has %d timestamps, want 2", got)
	}
	repeated := storeEvent(e, boundsFirewallEvent("203.0.113.1", boundsBase.Add(time.Hour)))
	if containsTag(repeated.Tags, "new_fw_block") {
		t.Error("firewall key was lost to an event that was never stored")
	}
	if b, r, f := e.Beacon.Evictions(), e.Rebinding.Evictions(), e.FirewallSeen.Evictions(); b != 0 || r != 0 || f != 0 {
		t.Errorf("evictions beacon=%d rebinding=%d firewall=%d, want none", b, r, f)
	}
	if _, kept := e.Beacon.entries[beaconKey{SourceHash: "source", Domain: "failing.example"}]; kept {
		t.Error("rolled-back pair is still tracked")
	}
}

// Rollback of a key that was already tracked restores its old contents, and the
// restored entry still takes part in eviction.
func TestRolledBackExistingEntryIsRestoredAndEvictable(t *testing.T) {
	e := NewEnricher(nil)
	e.Beacon.bound.limit, e.Beacon.bound.repeatLimit = 4, 2
	key := beaconKey{SourceHash: "source", Domain: "restored.example"}
	storeEvent(e, boundsDNSEvent(key.Domain, "", boundsBase))
	failEvent(e, boundsDNSEvent(key.Domain, "", boundsBase.Add(time.Minute)))
	if stamps := e.Beacon.entries[key].timestamps; len(stamps) != 1 || !stamps[0].Equal(boundsBase) {
		t.Fatalf("restored timestamps = %v, want only the stored one", stamps)
	}
	for i := 0; i < 50; i++ {
		for pass := 0; pass < 2; pass++ {
			storeEvent(e, boundsDNSEvent(fmt.Sprintf("later%d.example", i), "", boundsBase))
		}
	}
	if _, kept := e.Beacon.entries[key]; kept {
		t.Error("restored entry was never evicted")
	}
	if entries, nodes := len(e.Beacon.entries), len(e.Beacon.bound.nodes); entries > 4 || nodes != entries {
		t.Errorf("entries=%d ordered=%d, want equal and at most 4", entries, nodes)
	}
}

// The entry put back after a rollback was the oldest, so it is the next to go. At the
// back of the order it would outlive entries that were seen after it.
func TestReinstatedEntryIsStillTheOldest(t *testing.T) {
	state := map[string]int{}
	bound := newStateBound(state, 3, 0)
	for _, key := range []string{"a", "b", "c"} {
		bound.use(key)
		state[key] = 1
	}
	bound.use("rolled-back") // displaces a and is never written to the map
	bound.settle()
	if key, _ := bound.oldest(); key != "a" || state["a"] != 1 {
		t.Fatalf("oldest = %q state = %v, want a back in its place", key, state)
	}
	bound.use("d")
	state["d"] = 1
	if _, kept := state["a"]; kept || len(state) != 3 {
		t.Fatalf("state = %v, want a displaced and b kept", state)
	}
}

// Mixed traffic with random rollbacks and expiry must keep the map, the order
// and the limit consistent.
func TestStateBoundStaysConsistent(t *testing.T) {
	const limit = 32
	random := rand.New(rand.NewSource(11))
	state := map[int]int{}
	bound := newStateBound(state, limit, limit/2)
	for step := 0; step < 50_000; step++ {
		key := random.Intn(limit * 3)
		before, existed := state[key]
		bound.use(key)
		state[key] = step
		switch random.Intn(5) {
		case 0: // the event was rolled back
			if existed {
				state[key] = before
			} else {
				delete(state, key)
			}
		case 1: // periodic expiry
			bound.settle()
			bound.forget(random.Intn(limit * 3))
		}
		if len(state) > limit {
			t.Fatalf("step %d: %d entries, limit %d", step, len(state), limit)
		}
		if step%97 == 0 {
			bound.settle()
			if len(bound.nodes) != len(state) || bound.once.size+bound.repeat.size != len(state) || bound.repeat.size > limit/2 {
				t.Fatalf("step %d: entries=%d nodes=%d once=%d repeat=%d", step, len(state), len(bound.nodes), bound.once.size, bound.repeat.size)
			}
			for tracked := range state {
				if bound.nodes[tracked] == nil {
					t.Fatalf("step %d: key %d is in the map but not in the order", step, tracked)
				}
			}
		}
	}
}

// Each benchmark holds the table at a fixed size and feeds keys it has not seen
// before, which is the most expensive path. Cost per call should not follow size.
var boundsSizes = []int{1_000, 10_000, 50_000}

func BenchmarkRebindingCheckNewDomain(b *testing.B) {
	for _, size := range boundsSizes {
		b.Run(fmt.Sprintf("entries=%d", size), func(b *testing.B) {
			r := NewRebindingDetector(24 * time.Hour)
			for i := 0; i < size; i++ {
				r.Check(fmt.Sprintf("seed%d.example", i), "203.0.113.10")
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r.Check(fmt.Sprintf("n%d.example", i), "203.0.113.10")
			}
		})
	}
}

func BenchmarkBeaconRecordNewPair(b *testing.B) {
	for _, size := range boundsSizes {
		b.Run(fmt.Sprintf("entries=%d", size), func(b *testing.B) {
			bd := NewBeaconDetector()
			for i := 0; i < size; i++ {
				bd.RecordAndScore("source", fmt.Sprintf("seed%d.example", i), boundsBase)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				bd.RecordAndScore("source", fmt.Sprintf("n%d.example", i), boundsBase)
			}
		})
	}
}

func BenchmarkFirewallObserveNewKey(b *testing.B) {
	for _, size := range boundsSizes {
		b.Run(fmt.Sprintf("entries=%d", size), func(b *testing.B) {
			f := NewFirewallFirstSeen(24 * time.Hour)
			for i := 0; i < size; i++ {
				f.Observe("192.0.2.10", fmt.Sprintf("seed-%d", i), "rule", boundsBase)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				f.Observe("192.0.2.10", fmt.Sprintf("n-%d", i), "rule", boundsBase)
			}
		})
	}
}

// BenchmarkDetectorStateMemory reports the heap held by each table at its cap,
// with 40-byte domain names: pairs seen once, pairs with a full window, and the
// other two tables. The longest_key cases use the longest names that are kept as they
// are. Run it with -benchtime 1x.
func BenchmarkDetectorStateMemory(b *testing.B) {
	name := func(i int) string { return fmt.Sprintf("%032d.example", i) }
	longest := func(i int) string { return fmt.Sprintf("%0248d.example", i) }
	if len(longest(0)) != maxStateKeyBytes {
		b.Fatal("the longest_key cases do not use the longest key")
	}
	fillBeacon := func(name func(int) string) any {
		bd := NewBeaconDetector()
		for pass := 0; pass < bd.WindowSize; pass++ {
			for i := 0; i < bd.bound.limit; i++ {
				bd.RecordAndScore(strings.Clone("0123456789abcdef"), name(i), boundsBase)
			}
		}
		return bd
	}
	fillRebinding := func(name func(int) string) any {
		r := NewRebindingDetector(24 * time.Hour)
		for i := 0; i < r.bound.limit; i++ {
			r.Check(name(i), strings.Clone("203.0.113.10"))
		}
		return r
	}
	cases := []struct {
		name string
		fill func() any
	}{
		{"beacon_seen_once", func() any {
			bd := NewBeaconDetector()
			for i := 0; i < bd.bound.limit; i++ {
				bd.RecordAndScore(strings.Clone("0123456789abcdef"), name(i), boundsBase)
			}
			return bd
		}},
		{"beacon_full_window", func() any { return fillBeacon(name) }},
		{"beacon_full_window_longest_key", func() any { return fillBeacon(longest) }},
		{"rebinding", func() any { return fillRebinding(name) }},
		{"rebinding_longest_key", func() any { return fillRebinding(longest) }},
		{"firewall", func() any {
			f := NewFirewallFirstSeen(24 * time.Hour)
			for i := 0; i < f.bound.limit; i++ {
				f.Observe("192.0.2.10", fmt.Sprintf("dst-%d", i), "synthetic-rule-name", boundsBase)
			}
			return f
		}},
	}
	heap := func() uint64 {
		var stats runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				before := heap()
				table := tc.fill()
				b.ReportMetric(float64(heap()-before)/(1<<20), "MiB")
				runtime.KeepAlive(table)
			}
		})
	}
}

// A name can arrive as up to 1,024 bytes of text. Its entry must not hold that much,
// and the detectors must still tell such names apart and report them as before.
func TestLongNamesAreKeptAsDigests(t *testing.T) {
	long := strings.Repeat("\uFFFD", 330)
	first, second := long+"a.example", long+"b.example"

	bd := NewBeaconDetector()
	var result BeaconResult
	for i := 0; i < 12; i++ {
		result = bd.RecordAndScore("source", first, boundsBase.Add(time.Duration(i)*time.Minute))
	}
	if !result.IsBeaconing || result.SampleCount != 12 {
		t.Errorf("long name not scored as a beacon: %+v", result)
	}
	if got := bd.RecordAndScore("source", second, boundsBase).SampleCount; got != 1 {
		t.Errorf("another long name has %d samples, want its own entry", got)
	}
	for key := range bd.entries {
		if len(key.Domain) > maxStateKeyBytes {
			t.Errorf("beacon key holds %d bytes", len(key.Domain))
		}
	}

	r := NewRebindingDetector(24 * time.Hour)
	r.Check(first, "203.0.113.10")
	if got := r.Check(second, "192.168.1.20"); got != nil {
		t.Errorf("another long name shares the history: %+v", got)
	}
	got := r.Check(first, "192.168.1.20")
	if got == nil || !got.IsRebinding || got.Domain != first || got.PublicIP != "203.0.113.10" {
		t.Errorf("long name not reported under its own text: %+v", got)
	}
	for key := range r.history {
		if len(key) > maxStateKeyBytes {
			t.Errorf("rebinding key holds %d bytes", len(key))
		}
	}
}

func TestStateKeyKeepsNamesUpToTheLimit(t *testing.T) {
	for _, size := range []int{0, 1, 253, maxStateKeyBytes} {
		if name := strings.Repeat("a", size); stateKey(name) != name {
			t.Errorf("a name of %d bytes was replaced", size)
		}
	}
	long := stateKey(strings.Repeat("a", maxStateKeyBytes+1))
	if !strings.HasPrefix(long, "sha256:") || stateKey(long) != long {
		t.Errorf("key = %q, want a digest that stays as it is", long)
	}
}
