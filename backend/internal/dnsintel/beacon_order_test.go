package dnsintel

import (
	"slices"
	"testing"
	"time"
)

// After a restart a source may deliver old events between live ones. They must not
// hide a beacon that is running now.
func TestBeaconSurvivesLateSamples(t *testing.T) {
	for name, late := range map[string]time.Duration{
		"an hour old": -time.Hour, "just before the window": -90 * time.Second,
	} {
		t.Run(name, func(t *testing.T) {
			bd := NewBeaconDetector()
			for i := range 100 {
				live := boundsBase.Add(time.Duration(i) * time.Minute)
				result := bd.RecordAndScore("source", "beacon.example", live)
				if want := i+1 >= bd.MinSamples; result.IsBeaconing != want {
					t.Fatalf("live sample %d: beaconing = %v, want %v (%+v)", i, result.IsBeaconing, want, result)
				}
				if result := bd.RecordAndScore("source", "beacon.example", boundsBase.Add(late+time.Duration(i)*time.Second/10)); result.IsBeaconing {
					t.Fatalf("late sample %d was reported as part of the live beacon", i)
				}
			}
		})
	}
}

func TestBeaconWindowIsInEventOrder(t *testing.T) {
	bd := NewBeaconDetector()
	bd.WindowSize = 4
	record := func(minutes ...int) []int {
		for _, minute := range minutes {
			bd.RecordAndScore("source", "beacon.example", boundsBase.Add(time.Duration(minute)*time.Minute))
		}
		var window []int
		for _, ts := range bd.entries[beaconKey{"source", "beacon.example"}].timestamps {
			window = append(window, int(ts.Sub(boundsBase)/time.Minute))
		}
		return window
	}
	for _, step := range []struct {
		add  int
		want []int
	}{
		{10, []int{10}}, {30, []int{10, 30}}, {20, []int{10, 20, 30}}, // delivered late, but within the window
		{5, []int{10, 20, 30}}, // older than the window
		{40, []int{10, 20, 30, 40}}, {35, []int{20, 30, 35, 40}}, {35, []int{30, 35, 35, 40}}, {29, []int{30, 35, 35, 40}},
		{50, []int{35, 35, 40, 50}},
	} {
		if got := record(step.add); !slices.Equal(got, step.want) {
			t.Fatalf("after %d: window = %v, want %v", step.add, got, step.want)
		}
	}
	// A late sample does not make the pair look idle.
	if bd.EntryTTL = 5 * time.Minute; bd.EvictStale(boundsBase.Add(54*time.Minute)) != 0 {
		t.Fatal("the pair expired although it was seen 4 minutes ago")
	}
}

func TestBeaconDeliveredInReverseWithinTheWindow(t *testing.T) {
	bd := NewBeaconDetector()
	bd.RecordAndScore("source", "beacon.example", boundsBase)
	var result BeaconResult
	for i := 10; i >= 1; i-- {
		result = bd.RecordAndScore("source", "beacon.example", boundsBase.Add(time.Duration(i)*time.Minute))
	}
	if !result.IsBeaconing || result.MeanInterval != time.Minute {
		t.Fatalf("result = %+v", result)
	}
}
