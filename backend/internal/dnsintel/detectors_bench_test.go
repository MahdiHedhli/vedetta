package dnsintel

import (
	"fmt"
	"testing"
	"time"
)

// These benchmarks use only API that existed before the state caps, so they can be
// copied onto an older commit and compared. state_bounds_test.go holds the ones for
// keys that a full table has not seen.

func BenchmarkScoreDGA(b *testing.B) {
	names := []string{
		"www.example", "mail.office.example", "cdn-assets.images.example", "a1b2c3d4e5f6g7.example",
		"xkqjzvwpthrnbm.example", "update.vendor.example", "q9z7x5c3v1b2n4m6.example", "printer.example",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ScoreDGA(names[i%len(names)])
	}
}

// BenchmarkBeaconScoreKnownPairFullTable scores pairs that already have a full
// window of samples while the table holds 50,000 pairs, which is its cap.
func BenchmarkBeaconScoreKnownPairFullTable(b *testing.B) {
	const pairs, warm = 50_000, 1_000
	start := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	detector := NewBeaconDetector()
	names := make([]string, warm)
	for i := range names {
		names[i] = fmt.Sprintf("known%d.example", i)
		for sample := 0; sample < detector.WindowSize; sample++ {
			detector.RecordAndScore("source", names[i], start.Add(time.Duration(sample)*time.Minute))
		}
	}
	for i := warm; i < pairs; i++ {
		detector.RecordAndScore("source", fmt.Sprintf("other%d.example", i), start)
	}
	if got := detector.EntryCount(); got != pairs {
		b.Fatalf("table holds %d pairs, want %d", got, pairs)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		at := start.Add(time.Duration(detector.WindowSize+i/warm) * time.Minute)
		if result := detector.RecordAndScore("source", names[i%warm], at); !result.IsBeaconing {
			b.Fatalf("a pair with even spacing was not scored as a beacon: %+v", result)
		}
	}
}

// BenchmarkRebindingCheckKnownDomainFullTable checks a domain with history while the
// table holds 25,000 domains, which is its cap.
func BenchmarkRebindingCheckKnownDomainFullTable(b *testing.B) {
	const domains = 25_000
	detector := NewRebindingDetector(24 * time.Hour)
	names := make([]string, domains)
	for i := range names {
		names[i] = fmt.Sprintf("known%d.example", i)
	}
	// Filled in place: on older code a call costs time for every tracked domain.
	now := time.Now()
	for _, name := range names {
		detector.Check(name, "203.0.113.10")
	}
	if got := detector.Stats()["tracked_domains"]; got != domains {
		b.Fatalf("table holds %v domains, want %d (filled in %s)", got, domains, time.Since(now))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		detector.Check(names[i%domains], "203.0.113.10")
	}
}
