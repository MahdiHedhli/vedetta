package api

import (
	"cmp"
	"encoding/json"
	"errors"
	"log"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/processing"
)

// echoWindow is the largest time difference between a query and its response.
const echoWindow = 2 * time.Second

// echoSide is what an event can be paired with: its complement is side ^ 1.
type echoSide uint8

const (
	echoQuery echoSide = iota
	echoResponse
	echoUnmarkedEmpty // legacy sensor, no direction marker
	echoUnmarkedAnswer
)

func dnsEchoSide(event models.Event) echoSide {
	metadata := map[string]any{}
	parsed := json.Unmarshal([]byte(event.Metadata), &metadata) == nil
	if parsed {
		direction, _ := metadata["dns_direction"].(string)
		switch strings.ToLower(strings.TrimSpace(direction)) {
		case "query":
			return echoQuery
		case "response":
			return echoResponse
		}
	}
	answers, _ := metadata["dns_answers"].([]any)
	if event.ResolvedIP != "" || (parsed && len(answers) > 0) {
		return echoUnmarkedAnswer
	}
	return echoUnmarkedEmpty
}

type dnsLookup struct{ domain, queryType, source, server string }

type dnsEcho struct {
	lookup int // events with the same number are for the same lookup
	side   echoSide
	at     time.Time
	index  int // position in the batch
}

func (e dnsEcho) compare(other dnsEcho) int {
	return cmp.Or(cmp.Compare(e.lookup, other.lookup), cmp.Compare(e.side, other.side), e.at.Compare(other.at))
}

// deduplicateGatewayEchoes pairs the query and response packets emitted for one
// lookup. The capture path preserves the original client and resolver on both,
// so distinct clients (or resolvers) must never be collapsed. Current sensors
// provide an explicit direction marker, which also lets an answerless NXDOMAIN or
// NODATA response pair with its query. The answer-bearing heuristic is retained
// only when both events are from a legacy sensor with no markers.
//
// An event pairs with the first later one that matches. Events are sorted by lookup,
// side, and time, so the candidates of each are one contiguous range, and firstUnpaired
// finds the earliest of them without visiting the rest.
func deduplicateGatewayEchoes(events []models.Event) []models.Event {
	if len(events) <= 1 {
		return events
	}

	lookups := make(map[dnsLookup]int, len(events))
	echoes := make([]dnsEcho, len(events))
	for index, event := range events {
		key := dnsLookup{
			normalizeDNSName(event.Domain), strings.ToUpper(strings.TrimSpace(event.QueryType)),
			normalizeAddress(event.SourceIP), normalizeAddress(event.ServerIP),
		}
		lookup, ok := lookups[key]
		if !ok {
			lookup = len(lookups)
			lookups[key] = lookup
		}
		// Round drops the monotonic reading, which only clamped timestamps carry.
		echoes[index] = dnsEcho{lookup, dnsEchoSide(event), event.Timestamp.Round(0), index}
	}
	sorted := slices.Clone(echoes)
	slices.SortFunc(sorted, dnsEcho.compare)
	positions := make([]int, len(events))
	for position, echo := range sorted {
		positions[echo.index] = position
	}
	unpaired := newFirstUnpaired(sorted)

	used := make([]bool, len(events))
	result := make([]models.Event, 0, len(events))
	dedupCount := 0
	for index := range events {
		if used[index] {
			continue
		}
		unpaired.remove(positions[index])
		kept, echo := events[index], echoes[index]
		first, last := echo, echo
		first.side, first.at = echo.side^1, echo.at.Add(-echoWindow)
		last.side, last.at = echo.side^1, echo.at.Add(echoWindow)
		from := sort.Search(len(sorted), func(i int) bool { return sorted[i].compare(first) >= 0 })
		to := sort.Search(len(sorted), func(i int) bool { return sorted[i].compare(last) > 0 })
		if partner, ok := unpaired.first(from, to); ok {
			used[partner] = true
			unpaired.remove(positions[partner])
			other := events[partner]
			if side := echoes[partner].side; side == echoResponse || side == echoUnmarkedAnswer {
				kept, other = other, kept
			}
			mergeGatewayEcho(&kept, other)
			dedupCount++
		}
		result = append(result, kept)
	}

	if dedupCount > 0 {
		log.Printf("Deduplication: paired %d DNS query/response echoes", dedupCount)
	}
	return result
}

// firstUnpaired is a segment tree over sorted echoes that answers which unpaired
// event in a range came first in the batch.
type firstUnpaired []int

const noEvent = math.MaxInt

func newFirstUnpaired(sorted []dnsEcho) firstUnpaired {
	tree := make(firstUnpaired, 2*len(sorted))
	for i, echo := range sorted {
		tree[len(sorted)+i] = echo.index
	}
	for i := len(sorted) - 1; i > 0; i-- {
		tree[i] = min(tree[2*i], tree[2*i+1])
	}
	return tree
}

func (tree firstUnpaired) remove(position int) {
	i := position + len(tree)/2
	tree[i] = noEvent
	for i /= 2; i > 0; i /= 2 {
		tree[i] = min(tree[2*i], tree[2*i+1])
	}
}

// first returns the lowest batch index in sorted[from:to].
func (tree firstUnpaired) first(from, to int) (int, bool) {
	lowest := noEvent
	for from, to = from+len(tree)/2, to+len(tree)/2; from < to; from, to = from/2, to/2 {
		if from%2 == 1 {
			lowest = min(lowest, tree[from])
			from++
		}
		if to%2 == 1 {
			to--
			lowest = min(lowest, tree[to])
		}
	}
	return lowest, lowest != noEvent
}

// echoTag marks an event that carries both halves of a lookup.
const echoTag = "deduplicated"

// mergeGatewayEcho completes kept with what only the other half carries.
func mergeGatewayEcho(kept *models.Event, other models.Event) {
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
	if !slices.Contains(kept.Tags, echoTag) {
		kept.Tags = append(kept.Tags, echoTag)
	}
}

// accountMerged gives each record that was folded into another its disposition. It
// is merged if the event that carries it is stored, now or by an earlier delivery.
// Otherwise it failed or was rejected with that event, and a retry may still merge it.
// results has one entry per event, or none if no event was processed.
func accountMerged(accounting *processing.BatchAccounting, events []models.Event, results []processing.ProcessRecordResult) {
	var unstored []processing.ProcessRecordResult
	for i, event := range events {
		if !slices.Contains(event.Tags, echoTag) {
			continue
		}
		result := processing.ProcessRecordResult{Err: errors.New("event was not processed")}
		if i < len(results) {
			result = results[i]
		}
		if result.Err == nil && (result.Inserted || result.Duplicate) {
			accounting.Merged++
		} else {
			unstored = append(unstored, result)
		}
	}
	accounting.AddDispositions(processing.AccountResults(unstored))
}
