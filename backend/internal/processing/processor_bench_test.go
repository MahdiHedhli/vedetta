package processing

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/discovery"
	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

// This file uses only API that Core has had since before spec 011, so the same
// benchmark can be copied onto an older commit and compared.

const benchClients = 20

// openBenchDB opens a file-backed database with the real migrations. Without the
// override a test falls back to an inline schema that has fewer indexes.
func openBenchDB(b *testing.B) *store.DB {
	b.Helper()
	b.Setenv("VEDETTA_MIGRATIONS_DIR", filepath.Join("..", "..", "..", "siem", "migrations"))
	previous := log.Writer()
	log.SetOutput(io.Discard)
	b.Cleanup(func() { log.SetOutput(previous) })
	db, err := store.Open(filepath.Join(b.TempDir(), "bench.db"))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	if err := db.SeedDefaultWhitelistRules(); err != nil {
		b.Fatal(err)
	}
	return db
}

// benchDNSBatch returns resolved lookups from 20 clients. Four in five are for a
// name from a pool of 300, the rest are for names not seen before.
func benchDNSBatch(rng *rand.Rand, batch, size int, start time.Time) []IngressEnvelope {
	envelopes := make([]IngressEnvelope, size)
	for i := range envelopes {
		domain := fmt.Sprintf("host%d.site%d.example", rng.IntN(5), rng.IntN(60))
		if rng.IntN(5) == 0 {
			domain = fmt.Sprintf("asset%d.batch%d.example", i, batch)
		}
		answer := fmt.Sprintf("198.51.100.%d", 1+rng.IntN(254))
		metadata, _ := json.Marshal(map[string]any{
			"dns_direction": "response", "dns_response_code": "No Error", "dns_answers": []string{answer},
		})
		at := start.Add(time.Duration(batch)*5*time.Second + time.Duration(rng.IntN(5000))*time.Millisecond)
		envelopes[i] = IngressEnvelope{
			Origin: "sensor_dns", ReceivedAt: at.Add(time.Second),
			Event: models.Event{
				EventID: fmt.Sprintf("bench-%d-%d", batch, i), Timestamp: at, EventType: "dns_query",
				Domain: domain, QueryType: "A", ResolvedIP: answer,
				SourceIP: fmt.Sprintf("192.0.2.%d", 10+rng.IntN(benchClients)), ServerIP: "192.0.2.53",
				NetworkSegment: "default", DNSSource: "passive_capture", Metadata: string(metadata),
			},
		}
	}
	return envelopes
}

// BenchmarkProcessDNSBatch100 stores 100 new DNS events per operation, wired as in
// cmd/vedetta but with no threat feed loaded. The database grows with every
// operation, so compare runs only at the same fixed -benchtime, such as 100x.
func BenchmarkProcessDNSBatch100(b *testing.B) {
	const size = 100
	db := openBenchDB(b)
	threats, err := threatintel.NewThreatIntelDB(db.DB)
	if err != nil {
		b.Fatal(err)
	}
	enricher := dnsintel.NewEnricherWithWhitelist(threats, db.IsDomainWhitelisted)
	start := time.Now().UTC().Add(-6 * time.Hour)
	for i := 0; i < benchClients; i++ {
		if _, err := db.ObserveDevice(store.DeviceObservation{
			Host: discovery.DiscoveredHost{
				IPAddress: fmt.Sprintf("192.0.2.%d", 10+i), MACAddress: fmt.Sprintf("00:00:5E:00:53:%02X", 10+i),
				Hostname: fmt.Sprintf("device-%d.example", i), DiscoverySource: "nmap",
			},
			Segment: "default", ObservedAt: start,
		}); err != nil {
			b.Fatal(err)
		}
	}
	processor := NewProcessor(db, enricher)
	rng := rand.New(rand.NewPCG(1, 2))
	batches := make([][]IngressEnvelope, b.N)
	for i := range batches {
		batches[i] = benchDNSBatch(rng, i, size, start)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, result := range processor.ProcessBatch(context.Background(), batches[i]) {
			if result.Err != nil || !result.Inserted {
				b.Fatalf("event %s was not stored: %+v", result.EventID, result)
			}
		}
	}
	b.StopTimer()

	var stored, identified int
	if err := db.QueryRow(`SELECT COUNT(*), COUNT(NULLIF(device_id, '')) FROM events`).Scan(&stored, &identified); err != nil {
		b.Fatal(err)
	}
	if stored != b.N*size || identified != stored {
		b.Fatalf("stored %d events and %d with a device, want %d for both", stored, identified, b.N*size)
	}
}
