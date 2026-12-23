package api

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// referenceDeduplicate is the original pairwise implementation, kept only to
// define the expected result.
func referenceDeduplicate(events []models.Event) []models.Event {
	if len(events) <= 1 {
		return events
	}

	hasAnswerData := func(event models.Event) bool {
		if event.ResolvedIP != "" {
			return true
		}
		metadata := map[string]any{}
		if json.Unmarshal([]byte(event.Metadata), &metadata) != nil {
			return false
		}
		answers, ok := metadata["dns_answers"].([]any)
		return ok && len(answers) > 0
	}
	direction := func(event models.Event) string {
		metadata := map[string]any{}
		if json.Unmarshal([]byte(event.Metadata), &metadata) != nil {
			return ""
		}
		value, _ := metadata["dns_direction"].(string)
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "query":
			return "query"
		case "response":
			return "response"
		default:
			return ""
		}
	}
	sameLookup := func(a, b models.Event) bool {
		if normalizeDNSName(a.Domain) != normalizeDNSName(b.Domain) ||
			strings.ToUpper(strings.TrimSpace(a.QueryType)) != strings.ToUpper(strings.TrimSpace(b.QueryType)) ||
			normalizeAddress(a.SourceIP) != normalizeAddress(b.SourceIP) ||
			normalizeAddress(a.ServerIP) != normalizeAddress(b.ServerIP) {
			return false
		}
		delta := a.Timestamp.Sub(b.Timestamp)
		if delta < 0 {
			delta = -delta
		}
		if delta > 2*time.Second {
			return false
		}
		aDirection, bDirection := direction(a), direction(b)
		if aDirection != "" || bDirection != "" {
			return aDirection != "" && bDirection != "" && aDirection != bDirection
		}
		return hasAnswerData(a) != hasAnswerData(b)
	}
	mergeInto := func(kept *models.Event, other models.Event) {
		if kept.ResolvedIP == "" {
			kept.ResolvedIP = other.ResolvedIP
		}
		if kept.ServerIP == "" {
			kept.ServerIP = other.ServerIP
		}
		merged := map[string]any{}
		if other.Metadata != "" {
			_ = json.Unmarshal([]byte(other.Metadata), &merged)
		}
		if kept.Metadata != "" {
			keptMeta := map[string]any{}
			if err := json.Unmarshal([]byte(kept.Metadata), &keptMeta); err == nil {
				for key, value := range keptMeta {
					merged[key] = value
				}
			}
		}
		if len(merged) > 0 {
			if raw, err := json.Marshal(merged); err == nil {
				kept.Metadata = string(raw)
			}
		}
		for _, tag := range kept.Tags {
			if tag == "deduplicated" {
				return
			}
		}
		kept.Tags = append(kept.Tags, "deduplicated")
	}

	used := make([]bool, len(events))
	result := make([]models.Event, 0, len(events))
	for index := range events {
		if used[index] {
			continue
		}
		kept := events[index]
		partner := -1
		for candidate := index + 1; candidate < len(events); candidate++ {
			if !used[candidate] && sameLookup(kept, events[candidate]) {
				partner = candidate
				break
			}
		}
		if partner >= 0 {
			used[partner] = true
			other := events[partner]
			if direction(other) == "response" || (direction(kept) == "" && hasAnswerData(other)) {
				kept, other = other, kept
			}
			mergeInto(&kept, other)
		}
		result = append(result, kept)
	}

	return result
}

// randomDNSEvents draws from few values, so that lookups repeat, spellings of one
// name or address vary, and time gaps fall on, inside, and outside the window.
func randomDNSEvents(rng *rand.Rand, count int) []models.Event {
	pick := func(values ...string) string { return values[rng.IntN(len(values))] }
	base := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	spread := 1 + rng.IntN(40)
	events := make([]models.Event, count)
	for i := range events {
		at := base.Add(time.Duration(rng.IntN(spread)) * 500 * time.Millisecond)
		if rng.IntN(8) == 0 {
			at = at.Add(time.Nanosecond)
		}
		events[i] = models.Event{
			EventID:    fmt.Sprintf("event-%d", i),
			Timestamp:  at,
			Domain:     pick("a.example", "A.example.", " a.example ", "b.example", "a.example\x00A", ""),
			QueryType:  pick("A", "A", "a ", "AAAA", ""),
			SourceIP:   pick("192.0.2.1", "192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2", "Client", "client"),
			ServerIP:   pick("192.0.2.53", "192.0.2.53", " 192.0.2.53", ""),
			ResolvedIP: pick("", "", "", "198.51.100.7", "target.example"),
			Metadata: pick("", "{}", "not json",
				`{"dns_direction":"query"}`, `{"dns_direction":"query","dns_answers":["198.51.100.8"],"k":"q"}`,
				`{"dns_direction":" Response "}`, `{"dns_direction":"response","dns_answers":["198.51.100.9"],"k":"r"}`,
				`{"dns_direction":"other"}`, `{"dns_direction":7,"n":12345678901234567890}`, `{"DNS_Direction":"query"}`,
				`{"dns_answers":[]}`, `{"dns_answers":["198.51.100.10"],"k":"a"}`, `{"dns_answers":"text"}`),
		}
		switch rng.IntN(3) {
		case 0:
			events[i].Tags = []string{}
		case 1:
			events[i].Tags = []string{pick("deduplicated", "other")}
		}
	}
	return events
}

func cloneEvents(events []models.Event) []models.Event {
	out := slices.Clone(events)
	for i := range out {
		out[i].Tags = slices.Clone(out[i].Tags)
	}
	return out
}

func TestDeduplicateGatewayEchoesMatchesPairwiseResult(t *testing.T) {
	merged := 0
	for seed := range uint64(4000) {
		rng := rand.New(rand.NewPCG(seed, 11))
		count := rng.IntN(60)
		if seed%200 == 0 {
			count = 600
		}
		events := randomDNSEvents(rng, count)
		want := referenceDeduplicate(cloneEvents(events))
		got := deduplicateGatewayEchoes(cloneEvents(events))
		merged += len(events) - len(want)
		if reflect.DeepEqual(got, want) {
			continue
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(want)
		t.Fatalf("seed %d, %d events:\n got %s\nwant %s", seed, count, gotJSON, wantJSON)
	}
	if merged < 1000 {
		t.Fatalf("only %d pairs were formed; the inputs do not exercise pairing", merged)
	}
}

// repeatedLookups returns events that are all for one lookup and cannot be paired.
func repeatedLookups(count int) []models.Event {
	base := time.Date(2026, 7, 12, 12, 0, 0, 0, time.UTC)
	metadata := `{"dns_direction":"response","dns_answers":["` + strings.Repeat("a", 200) + `"]}`
	events := make([]models.Event, count)
	for i := range events {
		events[i] = models.Event{
			Timestamp: base.Add(time.Duration(i) * time.Microsecond), Domain: "same.example", QueryType: "A",
			SourceIP: "192.0.2.1", ServerIP: "192.0.2.53", Metadata: metadata,
		}
	}
	return events
}

func BenchmarkDeduplicateGatewayEchoes(b *testing.B) {
	pairs := repeatedLookups(maxSensorDNSQueries)
	for i := range pairs {
		pairs[i].Domain = fmt.Sprintf("name-%d.example", i/2)
		if i%2 == 0 {
			pairs[i].Metadata = `{"dns_direction":"query"}`
		}
	}
	for _, input := range []struct {
		name   string
		events []models.Event
	}{
		{"one_lookup_250", repeatedLookups(250)},
		{"one_lookup_500", repeatedLookups(500)},
		{"one_lookup_5000", repeatedLookups(maxSensorDNSQueries)},
		{"distinct_pairs_5000", pairs},
	} {
		b.Run(input.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				deduplicateGatewayEchoes(input.events)
			}
		})
	}
}
