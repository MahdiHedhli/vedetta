package dnspoller

import (
	"context"
	"errors"
	"log"
	"sort"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
)

const pollerCounterTimeout = 2 * time.Second

// processPollerEvents runs one fetched page through the processor. origin is also
// the source's collection health id. An error means that some event can still be
// stored later, so the caller must not advance its watermark.
func processPollerEvents(ctx context.Context, processor *processing.Processor, events []models.Event, origin string) (inserted, duplicates, findingEvents int, err error) {
	if processor == nil {
		return 0, 0, 0, errors.New("event processor is not available")
	}
	sortPollerEventsOldestFirst(events)
	now := time.Now().UTC()
	envelopes := make([]processing.IngressEnvelope, 0, len(events))
	for _, event := range events {
		envelopes = append(envelopes, processing.IngressEnvelope{Event: event, Origin: origin, ReceivedAt: now})
	}
	results := processor.ProcessBatch(ctx, envelopes)
	accounting := processing.AccountResults(results)
	recordPollerAccounting(ctx, processor, origin, accounting)
	for _, result := range results {
		if result.Err == nil && len(result.FindingIDs) > 0 {
			findingEvents++
		}
	}
	// A rejected event is not an error: it will be refused every time, so failing
	// the poll for it would hold the watermark and fetch the same page forever.
	return accounting.Inserted, accounting.Duplicates, findingEvents, accounting.FirstError
}

// recordPollerAccounting adds one processed page to the source's counters. The
// events are already committed, so a counter failure must not repeat the poll.
func recordPollerAccounting(ctx context.Context, processor *processing.Processor, sourceID string, accounting processing.BatchAccounting) {
	if accounting.Rejected > 0 {
		log.Printf("dnspoller/%s: refused %d of %d records (last reason: %s)",
			sourceID, accounting.Rejected, accounting.Received, accounting.LastRejectReason)
	}
	ctx, cancel := context.WithTimeout(ctx, pollerCounterTimeout)
	defer cancel()
	if err := processor.RecordAccounting(ctx, sourceID, accounting, time.Now().UTC()); err != nil {
		log.Printf("dnspoller/%s: record collection counters: %v", sourceID, err)
	}
}

// Poller APIs return newest-first snapshots. Stateful detectors (especially
// beacon intervals and public->private rebinding) require observation order, so
// normalize every adapter batch before it enters the unified processor. Stable
// sorting preserves upstream occurrence ordinals among equal timestamps.
func sortPollerEventsOldestFirst(events []models.Event) {
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
}
