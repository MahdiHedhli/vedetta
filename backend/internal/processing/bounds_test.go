package processing

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
)

func metadataJSON(t testing.TB, value map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func repeatStrings(value string, count int) []string {
	return slices.Repeat([]string{value}, count)
}

func TestBoundEventLimits(t *testing.T) {
	domain253 := strings.Repeat("a.", 126) + "b"
	// The longest name whose every byte arrives as a "\\DDD" escape.
	escaped := strings.Repeat(strings.Repeat(`\255`, 62)+".", 4)
	domainLimit := strings.Repeat("a.", MaxDomainBytes/2-1) + "bc"
	meta := func(value map[string]any) string { return metadataJSON(t, value) }
	pad := MaxEventMetadataBytes - len(`{"blob":""}`)
	for _, tc := range []struct {
		name      string
		event     models.Event
		reason    string
		truncated []string
	}{
		{name: "empty"},
		{name: "longest plain domain", event: models.Event{Domain: domain253}},
		{name: "long escaped domain", event: models.Event{Domain: escaped}},
		{name: "domain at limit", event: models.Event{Domain: domainLimit}},
		{name: "root dot is not counted", event: models.Event{Domain: domainLimit + "."}},
		{name: "domain over limit", event: models.Event{Domain: domainLimit + "b"}, reason: RejectDomainTooLong},
		{name: "scalar at limit", event: models.Event{QueryType: strings.Repeat("A", 64)}},
		{name: "scalar over limit", event: models.Event{QueryType: strings.Repeat("A", 65)}, reason: RejectFieldTooLong},
		{name: "source address over limit", event: models.Event{SourceIP: strings.Repeat("1", 65)}, reason: RejectFieldTooLong},
		{name: "unrepresentable time", event: models.Event{Timestamp: time.Unix(-1<<40, 0)}, reason: RejectMalformedRecord},
		{name: "process at limit", event: models.Event{Metadata: meta(map[string]any{"process": strings.Repeat("p", 256)})}},
		{name: "process over limit", event: models.Event{Metadata: meta(map[string]any{"process": strings.Repeat("p", 257)})}, reason: RejectFieldTooLong},
		{name: "tags at limit", event: models.Event{Tags: repeatStrings(strings.Repeat("t", 64), 32)}},
		{name: "too many tags", event: models.Event{Tags: repeatStrings("t", 33)}, truncated: []string{"tags"}},
		{name: "long tag", event: models.Event{Tags: []string{strings.Repeat("t", 65)}}, truncated: []string{"tags"}},
		{name: "long resolved value", event: models.Event{ResolvedIP: strings.Repeat("r", 256)}, truncated: []string{"resolved_ip"}},
		{name: "answers at limit", event: models.Event{Metadata: meta(map[string]any{"dns_answers": repeatStrings(strings.Repeat("a", 255), 32)})}},
		{name: "too many answers", event: models.Event{Metadata: meta(map[string]any{"dns_answers": repeatStrings("a", 33)})}, truncated: []string{"dns_answers"}},
		{name: "long answer", event: models.Event{Metadata: meta(map[string]any{"dns_original_answers": []string{strings.Repeat("a", 256)}})}, truncated: []string{"dns_original_answers"}},
		{name: "single string answer", event: models.Event{Metadata: meta(map[string]any{"dns_answers": strings.Repeat("a", 256)})}, truncated: []string{"dns_answers"}},
		{name: "too many records", event: models.Event{Metadata: meta(map[string]any{"dns_answer_records": slices.Repeat([]map[string]any{{"type": "A"}}, 17)})}, truncated: []string{"dns_answer_records"}},
		{name: "long record data", event: models.Event{Metadata: meta(map[string]any{"dns_answer_records": []map[string]any{{"type": "TXT", "data": strings.Repeat("d", 256)}}})}, truncated: []string{"dns_answer_records"}},
		{name: "raw log at limit", event: models.Event{Metadata: meta(map[string]any{"raw_log": strings.Repeat("l", 8192)})}},
		{name: "raw log cut before the metadata limit applies", event: models.Event{Metadata: meta(map[string]any{"raw_log": strings.Repeat("l", 100_000)})}, truncated: []string{"raw_log"}},
		{name: "metadata at limit", event: models.Event{Metadata: meta(map[string]any{"blob": strings.Repeat("b", pad)})}},
		{name: "metadata over limit", event: models.Event{Metadata: meta(map[string]any{"blob": strings.Repeat("b", pad+1)})}, reason: RejectMetadataTooLarge},
		{name: "unparsable metadata over limit", event: models.Event{Metadata: strings.Repeat("x", MaxEventMetadataBytes+1)}, reason: RejectMetadataTooLarge},
		{name: "retained verdict text over limit", event: models.Event{ThreatDesc: strings.Repeat("x", MaxEventMetadataBytes+1)}, reason: RejectMetadataTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := tc.event
			got := BoundEvent(&event)
			if got.RejectReason != tc.reason || !slices.Equal(got.Truncated, tc.truncated) {
				t.Fatalf("BoundEvent = %+v, want reason %q truncated %v", got, tc.reason, tc.truncated)
			}
			if again := BoundEvent(&event); got.RejectReason == "" && (again.RejectReason != "" || again.Truncated != nil) {
				t.Fatalf("a bounded event was not stable: %+v", again)
			}
			if tc.reason == "" && tc.truncated == nil && event.Metadata != tc.event.Metadata {
				t.Fatal("metadata within limits was rewritten")
			}
		})
	}
}

// A name of 253 bytes on the wire can be much longer as text, because a byte that
// is not UTF-8 arrives as U+FFFD or as an escape. It must still reach the detectors.
func TestLongWireNamesReachDetectors(t *testing.T) {
	for name, label := range map[string]string{
		"replacement characters": strings.Repeat("\uFFFD", 50),
		"escapes":                strings.Repeat(`\200`, 50),
	} {
		t.Run(name, func(t *testing.T) {
			db := newStatefulTestStore()
			domain := strings.Repeat(label+".", 3) + "tunnel.example" // 167 bytes on the wire
			result := newProcessorWithStore(db, dnsintel.NewEnricher(nil)).ProcessBatch(context.Background(), []IngressEnvelope{{
				Origin: "sensor_dns", Event: models.Event{EventID: "tunnel", Timestamp: time.Now().UTC(), EventType: "dns_query", SourceHash: "s", Domain: domain},
			}})[0]
			record, _ := db.record("tunnel")
			if !result.Inserted || record.Event.Domain != domain || !slices.Contains(record.Event.Tags, "dns_tunnel") {
				t.Fatalf("result = %+v tags = %v", result, record.Event.Tags)
			}
		})
	}
}

func TestTruncateUTF8KeepsRunesWhole(t *testing.T) {
	for _, tc := range []struct {
		in    string
		limit int
		want  string
		cut   bool
	}{
		{"abc", 3, "abc", false},
		{"abcd", 3, "abc", true},
		{"aéé", 4, "aé", true},
		{"a😀b", 4, "a", true},
		{"a😀b", 5, "a😀", true},
		{"😀", 3, "", true},
		{"\x80\x80\x80\x80\x80\x80", 5, "\x80\x80\x80\x80\x80", true},
	} {
		if got, cut := truncateUTF8(tc.in, tc.limit); got != tc.want || cut != tc.cut {
			t.Errorf("truncateUTF8(%q, %d) = %q, %v; want %q, %v", tc.in, tc.limit, got, cut, tc.want, tc.cut)
		}
	}
}

func TestProcessBatchRejectionIsTerminalAndIsolated(t *testing.T) {
	db := newStatefulTestStore()
	db.failures["fails"] = 1
	enricher := &countingEnricher{}
	processor := newProcessorWithStore(db, enricher)
	now := time.Now().UTC()
	event := func(id, domain string) IngressEnvelope {
		return IngressEnvelope{Origin: "sensor_dns", Event: models.Event{EventID: id, Timestamp: now, EventType: "dns_query", Domain: domain}}
	}
	sourceMeta := map[string]any{"adapter": "kept"}
	cut := event("cut", "cut.example")
	cut.Event.Tags = repeatStrings("tag", 40)
	cut.SourceMeta = sourceMeta
	results := processor.ProcessBatch(context.Background(), []IngressEnvelope{
		event("ok", "ok.example"), event("long", strings.Repeat("a", 1025)), event("fails", "fails.example"), cut, event("ok", "ok.example"),
	})
	if r := results[1]; !r.Rejected || r.RejectReason != RejectDomainTooLong || r.Err != nil || r.Inserted || r.Duplicate {
		t.Fatalf("over-limit result = %+v", r)
	}
	if got := enricher.calls.Load(); got != 3 {
		t.Errorf("detectors ran %d times, want 3: a rejected event must not reach them", got)
	}
	accounting := AccountResults(results)
	if accounting.Received != 5 || accounting.Inserted != 2 || accounting.Duplicates != 1 || accounting.Rejected != 1 ||
		accounting.Failed != 1 || accounting.Truncated != 1 || accounting.FirstError == nil || accounting.RejectReasons[RejectDomainTooLong] != 1 {
		t.Fatalf("accounting = %+v", accounting)
	}
	if len(sourceMeta) != 1 {
		t.Errorf("the caller's source metadata was modified: %v", sourceMeta)
	}
	record, ok := db.record("cut")
	if !ok || len(record.Event.Tags) != MaxTags {
		t.Fatalf("truncated event = %+v", record.Event)
	}
	source, _ := mapValue(decodeObject(record.Event.Metadata)["_vedetta"])["source"].(map[string]any)
	if fields := stringValues(source["truncated_fields"]); !slices.Equal(fields, []string{"tags"}) || source["adapter"] != "kept" {
		t.Fatalf("source audit = %v", source)
	}
}

func TestBatchAccountingCombinesDispositions(t *testing.T) {
	first := errors.New("first")
	accounting := BatchAccounting{Received: 7, Merged: 1}
	accounting.Reject(RejectMissingClient, 2)
	accounting.Reject(RejectMissingDomain, 0)
	accounting.AddDispositions(BatchAccounting{
		Received: 4, Inserted: 1, Duplicates: 1, Rejected: 1, Failed: 1, Truncated: 1, FirstError: first,
		RejectReasons: map[string]int{RejectFieldTooLong: 1}, LastRejectReason: RejectFieldTooLong,
	})
	want := store.CollectionCounterDelta{Received: 7, Inserted: 1, Duplicates: 1, Rejected: 3, Merged: 1, Failed: 1, Truncated: 1, LastRejectReason: RejectFieldTooLong}
	if got := accounting.CounterDelta(); got != want || accounting.FirstError != first || len(accounting.RejectReasons) != 2 {
		t.Fatalf("accounting = %+v, delta %+v", accounting, got)
	}
}

func FuzzBoundEvent(f *testing.F) {
	f.Add("seed.example", "tag", `{"dns_answers":["192.0.2.1"]}`, "192.0.2.1", int64(1773310272), uint8(1))
	f.Add(strings.Repeat("é", 200)+".", strings.Repeat("😀", 40), `{"raw_log":"`+strings.Repeat("é", 5000)+`"}`, strings.Repeat("r", 300), int64(-1)<<62, uint8(40))
	f.Add("", "", `{"dns_answers":"x","dns_answer_records":[1,{"data":"d","type":"t"}],"process":"p"}`, "", int64(0), uint8(0))
	f.Add("x", "\x80\x80", "[1]", "\xff", int64(1)<<62, uint8(33))
	f.Fuzz(func(t *testing.T, domain, tag, metadata, resolved string, seconds int64, tags uint8) {
		event := models.Event{
			Domain: domain, Tags: repeatStrings(tag, int(tags)), Metadata: metadata, ResolvedIP: resolved, Timestamp: time.Unix(seconds, 0),
		}
		normalizeEvent(&event, time.Unix(1773310272, 0))
		result := BoundEvent(&event)
		if result.RejectReason != "" {
			return
		}
		if len(event.Domain) > MaxDomainBytes || len(event.Tags) > MaxTags || len(event.ResolvedIP) > MaxAnswerBytes || len(event.Metadata) > MaxEventMetadataBytes {
			t.Fatalf("over-limit event accepted: %+v", event)
		}
		for _, bounded := range event.Tags {
			if len(bounded) > MaxTagBytes || (utf8.ValidString(tag) && !utf8.ValidString(bounded)) {
				t.Fatalf("tag = %q", bounded)
			}
		}
		if utf8.ValidString(resolved) && !utf8.ValidString(event.ResolvedIP) {
			t.Fatalf("resolved value split a rune: %q", event.ResolvedIP)
		}
		if _, err := event.Timestamp.MarshalJSON(); err != nil {
			t.Fatalf("accepted a time that cannot be served: %v", err)
		}
		decoded := decodeObject(event.Metadata)
		// The processor uses the returned object instead of decoding the text again.
		if result.metadata != nil && marshalStableObject(result.metadata) != marshalStableObject(decoded) {
			t.Fatalf("returned metadata %v, stored %s", result.metadata, event.Metadata)
		}
		if len(stringValues(decoded["dns_answers"])) > MaxAnswers {
			t.Fatalf("too many answers accepted: %s", event.Metadata)
		}
		if again := BoundEvent(&event); again.RejectReason != "" || len(again.Truncated) != 0 {
			t.Fatalf("bounding is not stable: %+v then %+v", result, again)
		}
	})
}
