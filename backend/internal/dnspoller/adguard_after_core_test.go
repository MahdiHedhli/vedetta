package dnspoller

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

func (h *adGuardHarness) wantCounters(want store.CollectionCounters) {
	h.t.Helper()
	counters, err := h.db.ListCollectionCounters(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	if counters["adguard"] != want {
		h.t.Fatalf("counters = %+v, want %+v", counters["adguard"], want)
	}
}

func TestAdGuardSkippedRowsAreCountedAsRejected(t *testing.T) {
	h := newAdGuardHarness(t)
	rows := adGuardRows(adGuardBase(), "mixed", 30)
	for _, row := range rows[5:8] {
		row["question"] = 7
	}
	h.fake.add(rows...)
	h.poll(1)
	h.wantCounters(store.CollectionCounters{Received: 30, Inserted: 27, Rejected: 3, LastRejectReason: processing.RejectMalformedRecord})
	h.wantHealth("healthy")
}

func TestAdGuardMostlyRefusedBatchIsNotHealthy(t *testing.T) {
	h := newAdGuardHarness(t)
	base := adGuardBase()
	rows := adGuardRows(base, "mixed", 30)
	for _, row := range rows[:20] {
		row["question"] = 7
	}
	h.fake.add(rows...)
	h.poll(1)
	h.wantStored(10)
	h.wantHealth("error")
	if want := base.Add(29 * time.Millisecond); !h.poller.lastPollTime.Equal(want) {
		t.Fatalf("watermark = %s, want %s: usable rows were collected", h.poller.lastPollTime, want)
	}
	h.fake.add(adGuardRows(base.Add(time.Minute), "good", 5)...)
	h.poll(1)
	h.wantHealth("healthy")

	// Root queries have no name. A few of them on a quiet network are normal.
	h.fake.add(adGuardRow(base.Add(2*time.Minute), ""), adGuardRow(base.Add(3*time.Minute), ""))
	h.poll(1)
	h.wantHealth("healthy")
}

// Catch-up hands older rows to the detectors after newer ones. That must not hide a
// beacon that goes on while they are read.
func TestAdGuardCatchUpKeepsLiveBeaconDetection(t *testing.T) {
	h := newAdGuardHarness(t)
	base := time.Now().UTC().Add(-100 * time.Minute).Truncate(time.Second)
	h.fake.add(adGuardRow(base.Add(-time.Hour), "oldest.example"))
	h.poll(1)
	h.restartCore()
	minute := func(from, to int) {
		for i := from; i < to; i++ {
			h.fake.add(adGuardRow(base.Add(time.Duration(i)*time.Minute), "periodic.example"))
			h.fake.add(adGuardRows(base.Add(time.Duration(i)*time.Minute+time.Second), "noise", 49)...)
		}
	}
	minute(0, 80)
	h.poll(1)
	for i := 80; i < 84; i++ { // Older batches arrive between these.
		minute(i, i+1)
		h.poll(1)
	}
	result, err := h.db.QueryEvents(store.EventQueryParams{Domain: "periodic.example", Sort: "timestamp", Order: "desc", Limit: 4})
	if err != nil || len(result.Events) != 4 || result.Total != 84 {
		t.Fatalf("periodic events = %d of %d, err %v", len(result.Events), result.Total, err)
	}
	for _, event := range result.Events {
		if !slices.Contains(event.Tags, "beaconing") {
			t.Errorf("live query at %s was not tagged as beaconing: %v", event.Timestamp.Format(time.TimeOnly), event.Tags)
		}
	}
}
