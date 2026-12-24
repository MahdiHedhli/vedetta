package processing

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/store"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

func listedIn(values ...string) lookupMap {
	listed := lookupMap{}
	for _, value := range values {
		listed[value] = threatintel.LookupResult{Found: true, Confidence: 0.9, Indicator: &threatintel.Indicator{Value: value, Source: "synthetic", LastSeen: time.Now()}}
	}
	return listed
}

func answerList(prefix string, count int) []string {
	answers := make([]string, count)
	for i := range answers {
		answers[i] = fmt.Sprintf("%s%d", prefix, i+1)
	}
	return answers
}

func matchedValues(t *testing.T, lookup ThreatLookup, event models.Event) ([]string, store.ProcessedEventRecord) {
	t.Helper()
	db := newStatefulTestStore()
	result := newProcessorWithStore(db, nil, WithThreatLookup(lookup)).ProcessBatch(context.Background(), []IngressEnvelope{{Event: event, Origin: "sensor_dns"}})[0]
	if result.Err != nil || !result.Inserted {
		t.Fatalf("result = %+v", result)
	}
	stored, _ := db.record(event.EventID)
	var matched []string
	for _, evidence := range stored.Evidence {
		matched = append(matched, evidence.ObservableValue)
	}
	return matched, stored
}

// What is stored is limited to save space. That must not decide what is looked up.
func TestAnswersBeyondTheStoredOnesAreMatched(t *testing.T) {
	control := strings.Repeat("\x01", MaxAnswerBytes)
	hints := strings.Join(answerList("192.0.2.", 40), ",")
	for _, tc := range []struct {
		name  string
		event models.Event
		want  []string
	}{
		{"answer 33", recordEvent("e", answerList("192.0.2.", 33)), []string{"192.0.2.33"}},
		{"after repeated answers", recordEvent("e", append(repeatStrings("192.0.2.1", 5000), "192.0.2.33")), []string{"192.0.2.33"}},
		{"an answer that is stored is matched once", recordEvent("e", append([]string{"192.0.2.33"}, append(answerList("198.51.100.", 40), "192.0.2.33")...)), []string{"192.0.2.33"}},
		{"listed name", recordEvent("e", append(answerList("192.0.2.", 32), "Listed.Example.")), []string{"listed.example"}},
		{"record 17", recordEvent("e", nil, append(slices.Repeat([]map[string]any{serviceRecord("1 .")}, 16), serviceRecord("1 listed.example"))...), []string{"listed.example"}},
		{"record data over its limit", recordEvent("e", nil, serviceRecord("1 . ipv4hint="+hints)), []string{"192.0.2.33"}},
		{"removed to fit the metadata limit", recordEvent("e", repeatStrings(control, 32), append(slices.Repeat([]map[string]any{serviceRecord(control)}, 15), serviceRecord("1 listed.example"))...), []string{"listed.example"}},
		{"record cut by the sender", recordEvent("e", answerList("192.0.2.", 32), serviceRecord(("1 . a=" + strings.Repeat("x", 230) + " ipv4hint=192.0.2.33")[:MaxAnswerBytes])), nil},
		{"nothing listed", recordEvent("e", answerList("198.51.100.", 40)), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			matched, stored := matchedValues(t, listedIn("192.0.2.33", "listed.example"), tc.event)
			if !slices.Equal(matched, tc.want) {
				t.Errorf("matched %q, want %q", matched, tc.want)
			}
			if answers := stringValues(decodeObject(stored.Event.Metadata)["dns_answers"]); len(answers) > MaxAnswers {
				t.Errorf("stored %d answers", len(answers))
			}
		})
	}
}

// Every match costs database work, so one response must not be able to ask for an
// unlimited amount of it.
func TestMatchesBeyondStoredAnswersAreLimited(t *testing.T) {
	answers := answerList("host-", 3000)
	matched, _ := matchedValues(t, listedIn(answers...), recordEvent("e", answers))
	if len(matched) != 2*MaxAnswers {
		t.Fatalf("%d matches, want %d stored and as many more", len(matched), MaxAnswers)
	}
	last := answers[maxMatchedAnswers]
	if matched, _ := matchedValues(t, listedIn(last), recordEvent("e", answers)); len(matched) != 0 {
		t.Fatalf("answer %d was looked up: %q", maxMatchedAnswers+1, matched)
	}
	last = answers[maxMatchedAnswers-1]
	if matched, _ := matchedValues(t, listedIn(last), recordEvent("e", answers)); len(matched) != 1 {
		t.Fatalf("answer %d was not looked up", maxMatchedAnswers)
	}
}
