package dnspoller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/api"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

// pollerFixture is one poller whose source always answers with the same three
// records, the second of which has a domain over the limit.
type pollerFixture struct {
	db        *store.DB
	poll      func()
	watermark func() time.Time
}

func pollerFixtures(t *testing.T) map[string]func(*testing.T) pollerFixture {
	t.Helper()
	overLong := strings.Repeat(strings.Repeat("a", 60)+".", 17) + "example"
	domains := []string{"first.example", overLong, "last.example"}
	// In the recent past, so that Pi-hole's replay window covers the records.
	base := time.Now().UTC().Add(-30 * time.Second).Truncate(time.Second)

	open := func(t *testing.T, records any) (*store.DB, *processing.Processor, string) {
		t.Helper()
		db, err := store.Open(filepath.Join(t.TempDir(), "poller.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(records)
		}))
		t.Cleanup(server.Close)
		return db, processing.NewProcessor(db, dnsintel.NewEnricher(nil)), server.URL
	}

	return map[string]func(*testing.T) pollerFixture{
		"adguard": func(t *testing.T) pollerFixture {
			rows := []map[string]any{}
			for i, domain := range domains {
				rows = append(rows, map[string]any{
					"time": base.Add(time.Duration(i) * time.Second), "client": "192.0.2.10",
					"question": map[string]string{"name": domain, "type": "A", "class": "IN"},
				})
			}
			db, processor, url := open(t, map[string]any{"data": rows, "oldest": ""})
			poller := NewAdGuardPoller(NewAdGuardHTTPClient(url, "", ""), db, processor, api.NewActivityLog(10), time.Minute)
			return pollerFixture{db: db, poll: poller.poll, watermark: func() time.Time { return poller.lastPollTime }}
		},
		"pihole": func(t *testing.T) pollerFixture {
			rows := []map[string]any{}
			for i, domain := range domains {
				rows = append(rows, map[string]any{
					"id": i + 1, "time": base.Add(time.Duration(i) * time.Second).Unix(), "type": "A",
					"domain": domain, "status": "FORWARDED", "client": map[string]string{"ip": "192.0.2.10"},
				})
			}
			db, processor, url := open(t, map[string]any{"queries": rows})
			poller := NewPoller(NewPiHoleClient(url, ""), db, processor, api.NewActivityLog(10), time.Minute)
			return pollerFixture{db: db, poll: poller.poll, watermark: func() time.Time { return poller.lastPollTime }}
		},
	}
}

func sourceStatus(t *testing.T, db *store.DB, sourceID string) string {
	t.Helper()
	sources, err := db.ListCollectionSourceHealth(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if source.SourceID == sourceID {
			return source.Status
		}
	}
	return ""
}

func TestPollersCountRejectedEventsWithoutStalling(t *testing.T) {
	for sourceID, newFixture := range pollerFixtures(t) {
		t.Run(sourceID, func(t *testing.T) {
			fixture := newFixture(t)
			fixture.poll()

			if fixture.watermark().IsZero() {
				t.Error("one over-limit record kept the watermark from advancing")
			}
			if status := sourceStatus(t, fixture.db, sourceID); status != "healthy" {
				t.Errorf("collection status = %q, want healthy", status)
			}
			events, err := fixture.db.QueryEvents(store.EventQueryParams{})
			if err != nil || events.Total != 2 {
				t.Fatalf("stored events = %d (err=%v), want 2", events.Total, err)
			}
			counters, err := fixture.db.ListCollectionCounters(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			want := store.CollectionCounters{Received: 3, Inserted: 2, Rejected: 1, LastRejectReason: processing.RejectDomainTooLong}
			if len(counters) != 1 || counters[sourceID] != want {
				t.Fatalf("counters = %+v, want only %s: %+v", counters, sourceID, want)
			}
		})
	}
}

func TestPollersKeepPollingWhenCountersCannotBeWritten(t *testing.T) {
	for sourceID, newFixture := range pollerFixtures(t) {
		t.Run(sourceID, func(t *testing.T) {
			fixture := newFixture(t)
			if _, err := fixture.db.Exec(`DROP TABLE collection_source_counters`); err != nil {
				t.Fatal(err)
			}
			fixture.poll()
			if fixture.watermark().IsZero() || sourceStatus(t, fixture.db, sourceID) != "healthy" {
				t.Fatalf("a counter failure blocked the poll: watermark=%s status=%q", fixture.watermark(), sourceStatus(t, fixture.db, sourceID))
			}
		})
	}
}

// A failed event can still be stored later, so it must hold the watermark, and it
// is counted like any other outcome.
func TestPollersStallOnFailedEvents(t *testing.T) {
	for sourceID, newFixture := range pollerFixtures(t) {
		t.Run(sourceID, func(t *testing.T) {
			fixture := newFixture(t)
			if _, err := fixture.db.Exec(`CREATE TRIGGER refuse_event BEFORE INSERT ON events
				WHEN NEW.domain = 'last.example' BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END`); err != nil {
				t.Fatal(err)
			}
			fixture.poll()
			if !fixture.watermark().IsZero() || sourceStatus(t, fixture.db, sourceID) != "error" {
				t.Fatalf("a failed event was acknowledged: watermark=%s status=%q", fixture.watermark(), sourceStatus(t, fixture.db, sourceID))
			}
			counters, err := fixture.db.ListCollectionCounters(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			want := store.CollectionCounters{Received: 3, Inserted: 1, Rejected: 1, Failed: 1, LastRejectReason: processing.RejectDomainTooLong}
			if counters[sourceID] != want {
				t.Fatalf("counters = %+v, want %+v", counters[sourceID], want)
			}
		})
	}
}
