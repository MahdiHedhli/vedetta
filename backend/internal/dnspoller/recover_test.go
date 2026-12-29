package dnspoller

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// faultyEnricher panics for as long as broken is set.
type faultyEnricher struct{ broken atomic.Bool }

func (e *faultyEnricher) Enrich(*models.Event) {
	if e.broken.Load() {
		panic("synthetic processing fault")
	}
}

func waitForSourceStatus(t *testing.T, db *store.DB, sourceID, status string) store.CollectionSourceHealth {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last []store.CollectionSourceHealth
	for time.Now().Before(deadline) {
		sources, err := db.ListCollectionSourceHealth(context.Background(), 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, source := range sources {
			if source.SourceID == sourceID && source.Status == status {
				return source
			}
		}
		last = sources
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("source %s did not become %s: %+v", sourceID, status, last)
	return store.CollectionSourceHealth{}
}

// One faulty cycle marks the source as failing, does not end the process or the
// loop, and leaves the records to be collected by the next cycle.
func TestPollerSurvivesPanicInOneCycle(t *testing.T) {
	type poller interface {
		Start()
		Stop()
	}
	cases := []struct {
		source  string
		respond func(w http.ResponseWriter)
		start   func(string, *store.DB, *processing.Processor, *api.ActivityLog) poller
	}{
		{
			source: "adguard",
			respond: func(w http.ResponseWriter) {
				fmt.Fprintf(w, `{"data":[{"answer":[],"client":"192.0.2.10","elapsedMs":"0.1","reason":"NotFilteredNotFound",`+
					`"question":{"class":"IN","name":"recover.example","type":"A"},"time":%q}],"oldest":""}`,
					time.Unix(1_700_000_000, 0).UTC().Format(time.RFC3339Nano))
			},
			start: func(url string, db *store.DB, processor *processing.Processor, activity *api.ActivityLog) poller {
				return NewAdGuardPoller(NewAdGuardHTTPClient(url, "", ""), db, processor, activity, 10*time.Millisecond)
			},
		},
		{
			source: "pihole",
			respond: func(w http.ResponseWriter) {
				fmt.Fprint(w, `{"queries":[{"id":1,"time":1700000000,"type":"A","domain":"recover.example","cname":null,`+
					`"status":"FORWARDED","client":{"ip":"192.0.2.10"},"dnssec":"UNKNOWN","reply":{"type":"IP","time":0.1}}],"cursor":1}`)
			},
			start: func(url string, db *store.DB, processor *processing.Processor, activity *api.ActivityLog) poller {
				return NewPoller(NewPiHoleClient(url, ""), db, processor, activity, 10*time.Millisecond)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.source, func(t *testing.T) {
			db, err := store.Open(filepath.Join(t.TempDir(), "recover.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tc.respond(w) }))
			defer server.Close()

			enricher := &faultyEnricher{}
			enricher.broken.Store(true)
			activity := api.NewActivityLog(100)
			p := tc.start(server.URL, db, processing.NewProcessor(db, enricher), activity)
			p.Start()
			defer p.Stop()

			failed := waitForSourceStatus(t, db, tc.source, "error")
			if failed.Error != "poll cycle failed unexpectedly" {
				t.Errorf("source error = %q", failed.Error)
			}
			enricher.broken.Store(false)
			waitForSourceStatus(t, db, tc.source, "healthy")
			result, err := db.QueryEvents(store.EventQueryParams{Domain: "recover.example"})
			if err != nil || result.Total != 1 {
				t.Fatalf("stored events = %d (err %v), want the record of the failed cycle", result.Total, err)
			}
			reported := false
			for _, entry := range activity.Recent(100) {
				reported = reported || (entry.Level == "error" && strings.Contains(entry.Message, "poll failed unexpectedly"))
			}
			if !reported {
				t.Error("activity log does not mention the failed cycle")
			}
		})
	}
}

// A catch-up attempt that is cut short still uses up one of its allowed batches.
func TestAdGuardCatchUpEndsWhenAttemptsAreCutShort(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "catch-up.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"data":[{"answer":[],"client":"192.0.2.10","elapsedMs":"0.1","reason":"NotFilteredNotFound",`+
			`"question":{"class":"IN","name":"old.example","type":"A"},"time":"2023-11-14T22:13:20Z"}],"oldest":""}`)
	}))
	defer server.Close()

	enricher := &faultyEnricher{}
	enricher.broken.Store(true)
	p := NewAdGuardPoller(NewAdGuardHTTPClient(server.URL, "", ""), db, processing.NewProcessor(db, enricher), api.NewActivityLog(10), time.Minute)
	p.catchUpCursor, p.catchUpLeft = "2023-11-14T22:13:21Z", 2
	for want := 1; want >= 0; want-- {
		runPollCycle(db, p.activityLog, "adguard", "AdGuard Home", p.catchUp)
		if p.catchUpLeft != want {
			t.Fatalf("batches left = %d, want %d", p.catchUpLeft, want)
		}
	}
}
