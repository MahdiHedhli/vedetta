package dnspoller

import (
	"context"
	"fmt"
	"log"
	"runtime/debug"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// runPollCycle runs one poll and contains a panic to that cycle. Pollers run in
// their own goroutine, where an unrecovered panic would end the whole process.
// The source is marked as failing and the next tick tries again; the poller has
// not moved its watermark, so nothing is skipped.
func runPollCycle(db *store.DB, activity *api.ActivityLog, sourceID, displayName string, poll func()) {
	defer func() {
		rec := recover()
		if rec == nil {
			return
		}
		log.Printf("dnspoller/%s: poll cycle panicked: %v\n%s", sourceID, rec, debug.Stack())
		_ = db.MarkCollectionError(context.Background(), sourceID, "dns_poller", displayName, "poll cycle failed unexpectedly", time.Now().UTC())
		activity.Error("ingest", fmt.Sprintf("%s poll failed unexpectedly; it will be retried", displayName))
	}()
	poll()
}
