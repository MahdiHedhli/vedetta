package processing

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/backend/internal/dnsintel"
	"github.com/vedetta-network/vedetta/backend/internal/models"
	"github.com/vedetta-network/vedetta/backend/internal/threatintel"
)

func recordEvent(id string, answers []string, records ...map[string]any) models.Event {
	metadata := map[string]any{"dns_answer_records": records}
	if answers != nil {
		metadata["dns_answers"] = answers
	}
	encoded, _ := json.Marshal(metadata)
	return models.Event{
		EventID: id, Timestamp: time.Now().UTC(), EventType: "dns_query", SourceHash: "stable",
		Domain: "www.example", QueryType: "HTTPS", Metadata: string(encoded),
	}
}

func serviceRecord(data any) map[string]any {
	return map[string]any{"type": "HTTPS", "ttl": 300, "data": data}
}

func TestExtractObservablesReadsServiceBindings(t *testing.T) {
	hints := func(count int) string {
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf("192.0.2.%d", 100+i)
		}
		return strings.Join(values, ",")
	}
	var wholeHints []string
	for _, hint := range strings.Split(hints(19), ",") {
		wholeHints = append(wholeHints, "destination_ip "+hint)
	}
	firewall := recordEvent("firewall", nil, serviceRecord("1 svc.example ipv4hint=192.0.2.1"))
	firewall.EventType = "firewall_log"

	// The domain is always the first observable and is left out of want.
	for _, tc := range []struct {
		name  string
		event models.Event
		want  []string
	}{
		{"target and hints", recordEvent("e", nil, serviceRecord("1 svc.example. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech ipv6hint=2001:db8::1")),
			[]string{"cname svc.example", "destination_ip 192.0.2.1", "destination_ip 192.0.2.2", "destination_ip 2001:db8::1"}},
		{"quoted values", recordEvent("e", nil, serviceRecord(`1 . alpn="h2,h3" ipv4hint="192.0.2.1,192.0.2.2"`)),
			[]string{"destination_ip 192.0.2.1", "destination_ip 192.0.2.2"}},
		{"SVCB alias", recordEvent("e", nil, map[string]any{"type": "svcb", "data": "0 Alias.Example."}), []string{"cname alias.example"}},
		{"target is the queried name", recordEvent("e", nil, serviceRecord("1 WWW.example. ipv4hint=192.0.2.1")), []string{"destination_ip 192.0.2.1"}},
		{"already in the answers", recordEvent("e", []string{"192.0.2.1", "SVC.example.", "2001:DB8::1"},
			serviceRecord("1 svc.example ipv4hint=192.0.2.1 ipv6hint=2001:db8:0::1"), serviceRecord("2 svc.example ipv4hint=192.0.2.1")),
			[]string{"destination_ip 192.0.2.1", "cname svc.example", "destination_ip 2001:db8::1"}},
		{"other record types", recordEvent("e", nil, map[string]any{"type": "TXT", "data": "1 svc.example ipv4hint=192.0.2.1"}), nil},
		{"address records", recordEvent("e", nil, map[string]any{"type": "A", "ttl": 60, "data": "192.0.2.1"}, map[string]any{"type": "aaaa", "data": "2001:DB8::1"}),
			[]string{"destination_ip 192.0.2.1", "destination_ip 2001:db8::1"}},
		{"address record also in the answers", recordEvent("e", []string{"192.0.2.1"}, map[string]any{"type": "A", "data": "192.0.2.1"}), []string{"destination_ip 192.0.2.1"}},
		{"address records without an address", recordEvent("e", nil, map[string]any{"type": "A", "data": "svc.example"}, map[string]any{"type": "A", "data": ""}, map[string]any{"type": "A"}), nil},
		{"malformed", recordEvent("e", nil, serviceRecord(""), serviceRecord("1"), serviceRecord("x svc.example ipv4hint=192.0.2.1"),
			serviceRecord("70000 svc.example"), serviceRecord(7), map[string]any{"type": 5}, map[string]any{},
			serviceRecord("1 . ipv4hint ipv4hint= ipv4hint=2001:db8::1,192.0.2.999,,x ipv6hint=192.0.2.1 other=192.0.2.1")), nil},
		{"too many records", recordEvent("e", nil, append(slices.Repeat([]map[string]any{serviceRecord("1 .")}, MaxAnswerRecords), serviceRecord("1 late.example"))...), nil},
		// Byte 255 falls inside the 20th address and would leave 192.0.2.1 of it.
		{"over the limit", recordEvent("e", nil, serviceRecord("1 . a=12 ipv4hint="+hints(40))), wholeHints},
		{"cut by the sender", recordEvent("e", nil, serviceRecord(("1 . a=12 ipv4hint=" + hints(40))[:MaxAnswerBytes])), wholeHints},
		{"not a DNS event", firewall, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, observable := range ExtractObservables(tc.event)[1:] {
				got = append(got, observable.Type+" "+observable.Value)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("observables = %q, want %q", got, tc.want)
			}
		})
	}

	notAList := recordEvent("e", nil)
	notAList.Metadata = `{"dns_answer_records":{"type":"HTTPS","data":"1 svc.example"}}`
	if got := ExtractObservables(notAList); len(got) != 1 {
		t.Fatalf("observables from a non-list = %+v", got)
	}
}

func TestServiceBindingMatchesThreatIntelligenceOnce(t *testing.T) {
	indicator := func(value string) threatintel.LookupResult {
		return threatintel.LookupResult{Found: true, Confidence: 0.9, Indicator: &threatintel.Indicator{Value: value, Source: "synthetic", LastSeen: time.Now()}}
	}
	lookup := lookupMap{"192.0.2.1": indicator("192.0.2.1"), "svc.example": indicator("svc.example")}
	record := serviceRecord("1 svc.example ipv4hint=192.0.2.1")
	for name, answers := range map[string][]string{
		"HTTPS-only response":        nil,
		"same values in the answers": {"192.0.2.1", "svc.example"},
	} {
		t.Run(name, func(t *testing.T) {
			db := newStatefulTestStore()
			processor := newProcessorWithStore(db, nil, WithThreatLookup(lookup))
			result := processor.ProcessBatch(context.Background(), []IngressEnvelope{{Event: recordEvent("https", answers, record), Origin: "sensor_dns"}})[0]
			if result.Err != nil || !result.Inserted {
				t.Fatalf("result = %+v", result)
			}
			stored, _ := db.record("https")
			var got []string
			for _, finding := range stored.Findings {
				got = append(got, finding.PrimaryObservableType+" "+finding.PrimaryObservable)
			}
			slices.Sort(got)
			if want := []string{"cname svc.example", "destination_ip 192.0.2.1"}; !slices.Equal(got, want) || len(stored.Evidence) != 2 {
				t.Fatalf("findings = %q with %d evidence rows, want %q with 2", got, len(stored.Evidence), want)
			}
		})
	}
}

// Service bindings are context: without a threat-intelligence match they must not
// reach the detectors that look at resolved addresses or at timing.
func TestServiceBindingsDoNotReachDetectors(t *testing.T) {
	db := newStatefulTestStore()
	enricher := dnsintel.NewEnricher(nil)
	processor := newProcessorWithStore(db, enricher)
	process := func(event models.Event) models.Event {
		t.Helper()
		if result := processor.ProcessBatch(context.Background(), []IngressEnvelope{{Event: event, Origin: "sensor_dns"}})[0]; result.Err != nil || !result.Inserted {
			t.Fatalf("result = %+v", result)
		}
		stored, _ := db.record(event.EventID)
		if len(stored.Evidence) != 0 || stored.Event.AnomalyScore != 0 || stored.Event.ResolvedIP != event.ResolvedIP {
			t.Fatalf("%s: event = %+v evidence = %+v", event.EventID, stored.Event, stored.Evidence)
		}
		return stored.Event
	}
	public := recordEvent("public", []string{"198.51.100.20"})
	public.ResolvedIP = "198.51.100.20"
	process(public)
	process(recordEvent("private-hint", nil, serviceRecord("1 . ipv4hint=192.168.1.20 ipv6hint=fd00::20")))
	process(recordEvent("resolver-hint", nil, serviceRecord("1 dns.google ipv4hint=8.8.8.8 ipv6hint=2001:4860:4860::8888")))
	process(recordEvent("private-address", nil, map[string]any{"type": "A", "data": "192.168.1.20"}, map[string]any{"type": "A", "data": "8.8.8.8"}))
	if got := enricher.Rebinding.Stats()["tracked_domains"]; got != 1 {
		t.Fatalf("rebinding history holds %v names, want only the queried one", got)
	}
}
