//go:build !windows

package dnscap

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func parseWire(t *testing.T, response bool, qname string, qtype uint16, answers, additionals []wireRecord) *Query {
	t.Helper()
	frame := wireFrame(t, response, wireMessage(response, qname, qtype, answers, additionals))
	query := (&Capturer{}).parsePacket(gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default))
	if query == nil {
		t.Fatal("packet was not parsed as DNS")
	}
	return query
}

func ipv4(t testing.TB, value string) []byte {
	t.Helper()
	ip := net.ParseIP(value).To4()
	if ip == nil {
		t.Fatalf("invalid IPv4 fixture %q", value)
	}
	return ip
}

func ipv6(t testing.TB, value string) []byte {
	t.Helper()
	ip := net.ParseIP(value).To16()
	if ip == nil {
		t.Fatalf("invalid IPv6 fixture %q", value)
	}
	return ip
}

func TestParsePacketNamesHTTPSQueryType(t *testing.T) {
	for qtype, want := range map[uint16]string{
		1: "A", 13: "HINFO", 64: "SVCB", 65: "HTTPS", 257: "CAA", 255: "ANY", 43: "TYPE43",
	} {
		if got := parseWire(t, false, "portal.example", qtype, nil, nil).QueryType; got != want {
			t.Errorf("query type %d = %q, want %q", qtype, got, want)
		}
	}
}

func TestParsePacketDecodesHTTPSHintsAndBoundsAnswers(t *testing.T) {
	https := wireSVCB(1, ".",
		wireParam(1, wireALPN("h2", "h3")),
		wireParam(3, []byte{0x20, 0xfb}),
		wireParam(4, append(ipv4(t, "192.0.2.1"), ipv4(t, "192.0.2.2")...)),
		wireParam(5, []byte{0, 4, 1, 2, 3, 4}),
		wireParam(6, ipv6(t, "2001:db8::1")),
	)
	query := parseWire(t, true, "portal.example", 65, []wireRecord{{"portal.example", 65, 300, https}}, nil)
	want := []AnswerRecord{{Type: "HTTPS", TTL: 300,
		Data: "1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech ipv6hint=2001:db8::1"}}
	if !reflect.DeepEqual(query.AnswerRecords, want) || query.AnswersTruncated {
		t.Fatalf("records = %+v truncated=%v, want %+v", query.AnswerRecords, query.AnswersTruncated, want)
	}

	many := make([]wireRecord, 300)
	for i := range many {
		many[i] = wireRecord{"portal.example", 1, 60, []byte{198, 51, 100, byte(i)}}
	}
	query = parseWire(t, true, "portal.example", 1, many, nil)
	if len(query.Answers) != 32 || query.Answers[0] != "198.51.100.0" {
		t.Fatalf("answers = %d entries, first %q; want 32 in wire order", len(query.Answers), query.Answers[0])
	}
	if len(query.AnswerRecords) != 16 || !query.AnswersTruncated {
		t.Fatalf("records = %d truncated=%v, want 16 and flagged", len(query.AnswerRecords), query.AnswersTruncated)
	}
}

// Core projects the first legacy answer into the event's resolved address, which is
// the input to its resolution-history and resolver checks. A service binding is a
// connection hint, not an address answer, so it must never be that first entry.
func TestServiceBindingValuesNeverLeadLegacyAnswers(t *testing.T) {
	https := wireSVCB(1, "edge.example", wireParam(4, ipv4(t, "192.0.2.7")))
	record := wireRecord{"portal.example", 65, 300, https}

	query := parseWire(t, true, "portal.example", 65, []wireRecord{record}, nil)
	if len(query.Answers) != 0 || len(query.AnswerRecords) != 1 {
		t.Fatalf("service-only response: answers=%v records=%+v", query.Answers, query.AnswerRecords)
	}

	alias := wireRecord{"www.example", 5, 300, wireName("portal.example")}
	for _, order := range [][]wireRecord{{alias, record}, {record, alias}} {
		query = parseWire(t, true, "www.example", 65, order, nil)
		if want := []string{"portal.example", "edge.example", "192.0.2.7"}; !reflect.DeepEqual(query.Answers, want) {
			t.Fatalf("answers = %v, want %v", query.Answers, want)
		}
	}
}

func TestParsePacketKeepsOnlyServiceRelatedAdditionals(t *testing.T) {
	address := wireRecord{"portal.example", 1, 60, ipv4(t, "192.0.2.10")}
	unrelated := wireRecord{"ns1.example", 1, 60, ipv4(t, "192.0.2.53")}
	query := parseWire(t, true, "portal.example", 1, []wireRecord{address}, []wireRecord{unrelated})
	if !reflect.DeepEqual(query.Answers, []string{"192.0.2.10"}) || len(query.AnswerRecords) != 1 {
		t.Fatalf("unrelated additional leaked: answers=%v records=%+v", query.Answers, query.AnswerRecords)
	}

	https := wireRecord{"portal.example", 65, 300, wireSVCB(1, "Edge.example")}
	related := wireRecord{"edge.example", 28, 60, ipv6(t, "2001:db8::10")}
	query = parseWire(t, true, "portal.example", 65, []wireRecord{https}, []wireRecord{unrelated, related})
	want := []AnswerRecord{
		{Type: "HTTPS", TTL: 300, Data: "1 Edge.example"},
		{Type: "AAAA", TTL: 60, Data: "2001:db8::10"},
	}
	if !reflect.DeepEqual(query.AnswerRecords, want) {
		t.Fatalf("records = %+v, want %+v", query.AnswerRecords, want)
	}
}

// The legacy list keeps the addresses that a response supplies for the names it answers
// with, after those names. Everything else in the additional section stays out.
func TestLegacyAnswersKeepAddressesOfAnsweredNames(t *testing.T) {
	mx := append([]byte{0, 10}, wireName("Mail.example")...)
	srv := append([]byte{0, 1, 0, 2, 0x01, 0xbb}, wireName("svc.example")...)
	unrelated := wireRecord{"other.example", 1, 60, ipv4(t, "192.0.2.99")}
	cases := []struct {
		name                 string
		answers, additionals []wireRecord
		want                 []string
		wantRecords          []AnswerRecord
	}{
		{"MX", []wireRecord{{"portal.example", 15, 60, mx}},
			[]wireRecord{unrelated, {"mail.example", 1, 60, ipv4(t, "192.0.2.25")}, {"mail.example", 28, 60, ipv6(t, "2001:db8::25")}},
			[]string{"Mail.example", "192.0.2.25", "2001:db8::25"},
			[]AnswerRecord{{"MX", 60, "10 Mail.example"}, {"A", 60, "192.0.2.25"}, {"AAAA", 60, "2001:db8::25"}}},
		{"SRV", []wireRecord{{"_https._tcp.portal.example", 33, 60, srv}},
			[]wireRecord{{"svc.example", 1, 60, ipv4(t, "192.0.2.44")}, unrelated},
			[]string{"svc.example", "192.0.2.44"},
			[]AnswerRecord{{"SRV", 60, "1 2 443 svc.example"}, {"A", 60, "192.0.2.44"}}},
		{"NS", []wireRecord{{"portal.example", 2, 60, wireName("ns1.example")}},
			[]wireRecord{unrelated, {"ns1.example", 1, 60, ipv4(t, "192.0.2.53")}},
			[]string{"ns1.example", "192.0.2.53"},
			[]AnswerRecord{{"NS", 60, "ns1.example"}, {"A", 60, "192.0.2.53"}}},
		{"two targets keep the names first",
			[]wireRecord{{"portal.example", 15, 60, mx}, {"portal.example", 33, 60, srv}},
			[]wireRecord{{"mail.example", 1, 60, ipv4(t, "192.0.2.25")}, {"svc.example", 1, 60, ipv4(t, "192.0.2.44")}},
			[]string{"Mail.example", "svc.example", "192.0.2.25", "192.0.2.44"},
			[]AnswerRecord{{"MX", 60, "10 Mail.example"}, {"SRV", 60, "1 2 443 svc.example"}, {"A", 60, "192.0.2.25"}, {"A", 60, "192.0.2.44"}}},
		{"alias of a target", []wireRecord{{"portal.example", 33, 60, srv}},
			[]wireRecord{{"svc.example", 5, 60, wireName("edge.example")}, {"edge.example", 1, 60, ipv4(t, "192.0.2.44")}},
			[]string{"svc.example", "edge.example", "192.0.2.44"},
			[]AnswerRecord{{"SRV", 60, "1 2 443 svc.example"}, {"CNAME", 60, "edge.example"}, {"A", 60, "192.0.2.44"}}},
		{"service instance", []wireRecord{{"_https._tcp.example", 12, 60, wireName("Placeholder._https._tcp.example")}},
			[]wireRecord{{"Placeholder._https._tcp.example", 33, 60, srv}, {"svc.example", 1, 60, ipv4(t, "192.0.2.44")}},
			[]string{"Placeholder._https._tcp.example", "svc.example", "192.0.2.44"},
			[]AnswerRecord{{"PTR", 60, "Placeholder._https._tcp.example"}, {"SRV", 60, "1 2 443 svc.example"}, {"A", 60, "192.0.2.44"}}},
		{"alias of a service target never leads", []wireRecord{{"portal.example", 65, 60, wireSVCB(1, "svc.example")}},
			[]wireRecord{{"svc.example", 5, 60, wireName("edge.example")}, {"edge.example", 1, 60, ipv4(t, "192.0.2.44")}},
			nil,
			[]AnswerRecord{{"HTTPS", 60, "1 svc.example"}, {"CNAME", 60, "edge.example"}, {"A", 60, "192.0.2.44"}}},
		{"null MX has no target", []wireRecord{{"portal.example", 15, 60, []byte{0, 0, 0}}},
			[]wireRecord{{"", 1, 60, ipv4(t, "192.0.2.99")}}, nil,
			[]AnswerRecord{{"MX", 60, "0 ."}}},
		{"unrelated service binding", []wireRecord{{"portal.example", 15, 60, mx}},
			[]wireRecord{{"other.example", 65, 60, wireSVCB(1, ".", wireParam(4, ipv4(t, "192.0.2.99")))}},
			[]string{"Mail.example"},
			[]AnswerRecord{{"MX", 60, "10 Mail.example"}}},
	}
	for _, tc := range cases {
		query := parseWire(t, true, "portal.example", 255, tc.answers, tc.additionals)
		if !reflect.DeepEqual(query.Answers, tc.want) {
			t.Errorf("%s: answers = %v, want %v", tc.name, query.Answers, tc.want)
		}
		if !reflect.DeepEqual(query.AnswerRecords, tc.wantRecords) || query.AnswersTruncated {
			t.Errorf("%s: records = %+v truncated=%v, want %+v", tc.name, query.AnswerRecords, query.AnswersTruncated, tc.wantRecords)
		}
	}
}

func TestParsePacketDecodesCommonRecordTypes(t *testing.T) {
	srv := append([]byte{0, 1, 0, 2, 0x01, 0xbb}, wireName("svc.example")...)
	answers := []wireRecord{
		{"portal.example", 5, 1, wireName("edge.example")},
		{"portal.example", 2, 2, wireName("ns1.example")},
		{"portal.example", 15, 3, append([]byte{0, 10}, wireName("mail.example")...)},
		{"portal.example", 33, 4, srv},
		{"portal.example", 16, 5, []byte("\x05hello")},
		{"portal.example", 13, 6, []byte("\x07RFC8482\x00")},
		{"portal.example", 257, 7, wireCAA(128, "issue", "ca.example; policy=ev")},
		{"portal.example", 1, 8, ipv4(t, "0.0.0.0")},
	}
	query := parseWire(t, true, "portal.example", 255, answers, nil)
	want := []AnswerRecord{
		{"CNAME", 1, "edge.example"},
		{"NS", 2, "ns1.example"},
		{"MX", 3, "10 mail.example"},
		{"SRV", 4, "1 2 443 svc.example"},
		{"TXT", 5, "length=6"},
		{"HINFO", 6, `"RFC8482" ""`},
		{"CAA", 7, `128 issue "ca.example; policy=ev"`},
		{"A", 8, "0.0.0.0"},
	}
	if !reflect.DeepEqual(query.AnswerRecords, want) {
		t.Fatalf("records = %+v\nwant      %+v", query.AnswerRecords, want)
	}
	// Legacy projection: names and usable addresses only, exactly as before.
	if legacy := []string{"edge.example", "ns1.example", "mail.example", "svc.example"}; !reflect.DeepEqual(query.Answers, legacy) {
		t.Fatalf("answers = %v, want %v", query.Answers, legacy)
	}
}

// Typed records are printable ASCII. The legacy list keeps the bytes that Core and its
// indicator matching have always received.
func TestOnlyTypedRecordsEscapeAnswerNames(t *testing.T) {
	const name = "caf\u00e9\x1b[31m\\.example"
	const escaped = `caf\195\169\027[31m\092.example`
	for _, qtype := range []uint16{2, 5, 12} {
		query := parseWire(t, true, "portal.example", qtype, []wireRecord{{"portal.example", qtype, 1, wireName(name)}}, nil)
		if !reflect.DeepEqual(query.Answers, []string{name}) || query.AnswerRecords[0].Data != escaped {
			t.Errorf("type %d: answers=%q records=%+v, want %q and %q", qtype, query.Answers, query.AnswerRecords, name, escaped)
		}
	}

	alias := wireRecord{"www.example", 5, 1, wireName("portal.example")}
	query := parseWire(t, true, "www.example", 65, []wireRecord{alias, {"portal.example", 65, 1, wireSVCB(1, name)}},
		[]wireRecord{{name, 1, 1, ipv4(t, "192.0.2.10")}})
	if want := []string{"portal.example", name, "192.0.2.10"}; !reflect.DeepEqual(query.Answers, want) || query.AnswerRecords[1].Data != "1 "+escaped {
		t.Errorf("service target: answers=%q records=%+v, want %q", query.Answers, query.AnswerRecords, want)
	}
}

func TestParsePacketSkipsMalformedRecordsAndKeepsOthers(t *testing.T) {
	answers := []wireRecord{
		{"portal.example", 65, 1, []byte{0}},                      // short priority
		{"portal.example", 257, 1, []byte{0, 9, 'i'}},             // tag overruns rdata
		{"portal.example", 1, 1, []byte{192, 0, 2}},               // short address
		{"portal.example", 28, 1, []byte{0x20, 0x01, 0x0d, 0xb8}}, // short address
		{"portal.example", 1, 9, ipv4(t, "192.0.2.10")},
	}
	query := parseWire(t, true, "portal.example", 1, answers, nil)
	if !reflect.DeepEqual(query.Answers, []string{"192.0.2.10"}) ||
		!reflect.DeepEqual(query.AnswerRecords, []AnswerRecord{{"A", 9, "192.0.2.10"}}) {
		t.Fatalf("answers=%v records=%+v", query.Answers, query.AnswerRecords)
	}
}

func TestParsePacketRejectsOversizedQuestionName(t *testing.T) {
	// Compression lets one encoded name expand past the protocol limit.
	label := strings.Repeat("a", 63)
	long := strings.Join([]string{label, label, label, label[:50]}, ".")
	payload := wireMessage(false, "x.example", 1, nil, nil)
	// Question: one more label, then a pointer to the long name stored after it.
	question := append([]byte{63}, label...)
	question = append(question, 0xc0, byte(12+len(question)+2+4))
	question = append(question, 0, 1, 0, 1)
	payload = append(append(payload[:12:12], question...), wireName(long)...)
	packet := gopacket.NewPacket(wireFrame(t, false, payload), layers.LayerTypeEthernet, gopacket.Default)
	if packet.Layer(layers.LayerTypeDNS) == nil {
		t.Fatal("fixture did not decode as DNS")
	}
	if query := (&Capturer{}).parsePacket(packet); query != nil {
		t.Fatalf("question name of %d bytes was accepted", len(query.Domain))
	}
}
