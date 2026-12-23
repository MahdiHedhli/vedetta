package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vedetta-network/vedetta/sensor/internal/dnscap"
)

func TestAnswerRecordsSurvivePairingAndDelivery(t *testing.T) {
	now := time.Now()
	base := dnscap.Query{Timestamp: now, Domain: "portal.example", QueryType: "HTTPS", ClientIP: "192.0.2.25", ServerIP: "192.0.2.53"}
	query, response := base, base
	query.Direction, response.Direction = "query", "response"
	response.AnswerRecords = []dnscap.AnswerRecord{{Type: "HTTPS", TTL: 300, Data: "1 . alpn=h2,h3 ipv4hint=192.0.2.1"}}
	response.AnswersTruncated = true

	for name, order := range map[string][2]dnscap.Query{"query first": {query, response}, "response first": {response, query}} {
		coalescer := newDNSQueryCoalescer(time.Second, 4)
		coalescer.add(order[0], now)
		merged := coalescer.add(order[1], now)
		if len(merged) != 1 {
			t.Fatalf("%s: merged %d records, want 1", name, len(merged))
		}
		pushed := capturedDNSQuery(merged[0])
		if !reflect.DeepEqual(pushed.AnswerRecords, response.AnswerRecords) || !pushed.AnswersTruncated {
			t.Fatalf("%s: pushed records=%+v truncated=%v", name, pushed.AnswerRecords, pushed.AnswersTruncated)
		}
		raw, err := json.Marshal(pushed)
		if err != nil {
			t.Fatal(err)
		}
		if want := `"answer_records":[{"type":"HTTPS","ttl":300,"data":"1 . alpn=h2,h3 ipv4hint=192.0.2.1"}],"answers_truncated":true`; !strings.Contains(string(raw), want) {
			t.Fatalf("%s: wire body %s does not contain %s", name, raw, want)
		}
	}

	// A record without the new evidence keeps the wire shape that older Cores know.
	raw, err := json.Marshal(capturedDNSQuery(query))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "answer_records") || strings.Contains(string(raw), "answers_truncated") {
		t.Fatalf("empty optional fields were sent: %s", raw)
	}
}
