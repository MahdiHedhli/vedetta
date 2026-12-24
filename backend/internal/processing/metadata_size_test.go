package processing

import (
	"slices"
	"strings"
	"testing"

	"github.com/vedetta-network/vedetta/backend/internal/models"
)

// Lists within their own limits can still encode to more than the metadata limit,
// because a control character takes six bytes. That is not the sender's mistake, so
// the event is shortened further instead of being refused.
func TestMetadataOverLimitIsShortened(t *testing.T) {
	control, markup := strings.Repeat("\x01", MaxAnswerBytes), strings.Repeat("<", MaxAnswerBytes)
	response := func(text string) map[string]any {
		return map[string]any{
			"dns_direction": "response",
			"dns_answers":   repeatStrings(text, MaxAnswers),
			"dns_answer_records": slices.Repeat([]map[string]any{
				{"type": "TXT", "ttl": 300, "data": text},
			}, MaxAnswerRecords),
		}
	}
	with := func(object map[string]any, key string, value any) map[string]any {
		object[key] = value
		return object
	}
	room := func(used int) string { return strings.Repeat("b", MaxEventMetadataBytes-used) }
	for _, tc := range []struct {
		name          string
		metadata      map[string]any
		reason        string
		truncated     []string
		minAnswers    int
		minRecords    int
		wantAnswerCut bool
	}{
		{name: "markup is counted without HTML escapes", metadata: response(markup), minAnswers: 32, minRecords: 16},
		{name: "records go first, and only as many as needed", metadata: response(control),
			truncated: []string{"dns_answer_records"}, minAnswers: 32, minRecords: 8, wantAnswerCut: true},
		{name: "then answers", metadata: with(response(control), "blob", room(30_000)),
			truncated: []string{"dns_answer_records", "dns_answers"}, minAnswers: 16, wantAnswerCut: true},
		{name: "original answers go before the final ones", metadata: with(map[string]any{
			"dns_original_answers": repeatStrings(control, 32)}, "dns_answers", repeatStrings(control, 32)),
			truncated: []string{"dns_original_answers"}, minAnswers: 32},
		{name: "then raw_log", metadata: map[string]any{"raw_log": strings.Repeat("\x01", 8000), "blob": room(10_000)},
			truncated: []string{"raw_log"}},
		{name: "nothing left to shorten", metadata: with(response(control), "blob", room(0)), reason: RejectMetadataTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := models.Event{Metadata: metadataJSON(t, tc.metadata)}
			got := BoundEvent(&event)
			if got.RejectReason != tc.reason || !slices.Equal(got.Truncated, tc.truncated) {
				t.Fatalf("BoundEvent = %q %v, want %q %v", got.RejectReason, got.Truncated, tc.reason, tc.truncated)
			}
			if tc.reason != "" {
				return
			}
			if len(event.Metadata) > MaxEventMetadataBytes {
				t.Fatalf("metadata is %d bytes", len(event.Metadata))
			}
			stored := decodeObject(event.Metadata)
			records, _ := stored["dns_answer_records"].([]any)
			if answers := stringValues(stored["dns_answers"]); len(answers) < tc.minAnswers || len(records) < tc.minRecords {
				t.Errorf("kept %d answers and %d records, want at least %d and %d", len(answers), len(records), tc.minAnswers, tc.minRecords)
			}
			if stored["dns_answers_truncated"] != any(true) == tc.wantAnswerCut {
				t.Errorf("dns_answers_truncated = %v, want %v", stored["dns_answers_truncated"], tc.wantAnswerCut)
			}
			if raw, ok := tc.metadata["raw_log"].(string); ok {
				kept, _ := stored["raw_log"].(string)
				if kept == "" || !strings.HasPrefix(raw, kept) {
					t.Errorf("raw_log kept %d bytes, want the start of it", len(kept))
				}
			}
			if again := BoundEvent(&event); again.RejectReason != "" || again.Truncated != nil {
				t.Errorf("a shortened event was not stable: %+v", again)
			}
		})
	}
}

func TestCutAnswersAreMarkedTruncated(t *testing.T) {
	event := models.Event{Metadata: metadataJSON(t, map[string]any{"dns_answers": repeatStrings("a", MaxAnswers+1)})}
	BoundEvent(&event)
	if stored := decodeObject(event.Metadata); stored["dns_answers_truncated"] != true {
		t.Fatalf("metadata = %v", stored)
	}
}
