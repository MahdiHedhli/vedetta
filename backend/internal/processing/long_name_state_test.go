package processing

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// The detectors keep a very long name under a digest. Rolling back an event that was
// not stored must find that entry, or its retry would count twice or go unreported.
func TestFailedPersistenceRestoresStateOfLongNames(t *testing.T) {
	now := time.Now().UTC()
	db := newStatefulTestStore()
	processor := newProcessorWithStore(db, dnsintel.NewEnricher(nil), WithClock(func() time.Time { return now }))
	domain := strings.Repeat("\uFFFD", 300) + ".example"
	send := func(id, answer string, at time.Time) ProcessRecordResult {
		return processor.ProcessBatch(context.Background(), []IngressEnvelope{{Origin: "sensor_dns", Event: models.Event{
			EventID: id, Timestamp: at, EventType: "dns_query", SourceHash: "stable", Domain: domain, ResolvedIP: answer,
		}}})[0]
	}
	const samples = 9
	for i := range samples {
		id, answer := fmt.Sprintf("event-%d", i), "198.51.100.20"
		if i == samples-1 {
			answer = "192.168.1.20"
		}
		at := now.Add(time.Duration(i-samples) * time.Minute)
		db.failures[id] = 1
		if result := send(id, answer, at); result.Err == nil {
			t.Fatal("synthetic failed persistence unexpectedly succeeded")
		}
		if result := send(id, answer, at); result.Err != nil || !result.Inserted {
			t.Fatalf("retry result = %+v", result)
		}
	}
	record, _ := db.record(fmt.Sprintf("event-%d", samples-1))
	if !hasAnyTag(record.Event.Tags, "dns_rebinding") {
		t.Error("failed attempt consumed the rebinding transition")
	}
	var metadata struct {
		Core struct {
			Detection struct {
				Beacon struct {
					Samples int `json:"samples"`
				} `json:"beacon"`
			} `json:"detection"`
		} `json:"_vedetta"`
	}
	if err := json.Unmarshal([]byte(record.Event.Metadata), &metadata); err != nil {
		t.Fatal(err)
	}
	if got := metadata.Core.Detection.Beacon.Samples; got != samples {
		t.Errorf("beacon samples = %d, want %d: failed attempts were counted", got, samples)
	}
}
