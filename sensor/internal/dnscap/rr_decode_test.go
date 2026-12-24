package dnscap

import (
	"encoding/binary"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
)

func addrBytes(value string) []byte { return netip.MustParseAddr(value).AsSlice() }

func svcbText(t *testing.T, rdata []byte) (string, bool) {
	t.Helper()
	svcb, err := decodeSVCB(rdata)
	if err != nil {
		t.Fatalf("decodeSVCB: %v", err)
	}
	var text recordText
	svcb.writeTo(&text)
	return text.b.String(), text.truncated
}

func TestDecodeSVCB(t *testing.T) {
	cases := []struct {
		name  string
		rdata []byte
		want  string
	}{
		{"service mode, no parameters", wireSVCB(1, "."), "1 ."},
		{"alias mode ignores parameters", wireSVCB(0, "alias.example", []byte{0xff}), "0 alias.example"},
		{"unknown and mandatory keys are not reported", wireSVCB(1, "svc.example",
			wireParam(0, []byte{0, 1}), wireParam(1, wireALPN("h3")), wireParam(700, []byte("x"))), "1 svc.example alpn=h3"},
		{"every mandatory key is present", wireSVCB(1, ".", wireParam(0, []byte{0, 1, 0, 3, 2, 0xbc}), wireParam(1, wireALPN("h2")),
			wireParam(2, nil), wireParam(3, []byte{0, 80}), wireParam(700, nil)), "1 . alpn=h2 port=80"},
		{"ech contents are never exposed", wireSVCB(2, ".", wireParam(5, []byte("opaque"))), "2 . ech"},
		{"separators inside a value are escaped", wireSVCB(1, ".", wireParam(1, wireALPN("a,b c\x00"))), `1 . alpn=a\044b\032c\000`},
		{"separators inside a label are escaped", append([]byte{0, 1, 3, 'a', '.', 'b', 0}, wireParam(1, wireALPN("h2"))...), `1 a\046b alpn=h2`},
		{"mapped hint keeps its family", wireSVCB(1, ".", wireParam(6, addrBytes("::ffff:192.0.2.1"))), "1 . ipv6hint=::ffff:192.0.2.1"},
	}
	for _, tc := range cases {
		if got, truncated := svcbText(t, tc.rdata); got != tc.want || truncated {
			t.Errorf("%s: %q truncated=%v, want %q", tc.name, got, truncated, tc.want)
		}
	}
}

func TestDecodeSVCBRejectsMalformedRData(t *testing.T) {
	longName := []byte{0, 1}
	for range 4 {
		longName = append(append(longName, 63), strings.Repeat("a", 63)...)
	}
	cases := map[string][]byte{
		"empty":                   {},
		"priority only":           {0, 1},
		"unterminated target":     {0, 1, 3, 'a', 'b', 'c'},
		"target label overruns":   {0, 1, 9, 'a', 0},
		"compressed target":       {0, 1, 0xc0, 0x0c},
		"target beyond 255 bytes": append(longName, 0),
		"short parameter header":  wireSVCB(1, ".", []byte{0, 1, 0}),
		"parameter overruns":      wireSVCB(1, ".", []byte{0, 1, 0, 9, 2, 'h', '2'}),
		"repeated key":            wireSVCB(1, ".", wireParam(1, wireALPN("h2")), wireParam(1, wireALPN("h3"))),
		"descending keys":         wireSVCB(1, ".", wireParam(3, []byte{0, 80}), wireParam(1, wireALPN("h2"))),
		"empty alpn":              wireSVCB(1, ".", wireParam(1, nil)),
		"zero-length alpn id":     wireSVCB(1, ".", wireParam(1, []byte{0})),
		"alpn id overruns":        wireSVCB(1, ".", wireParam(1, []byte{3, 'h', '2'})),
		"short port":              wireSVCB(1, ".", wireParam(3, []byte{80})),
		"long port":               wireSVCB(1, ".", wireParam(3, []byte{0, 80, 0})),
		"empty ipv4hint":          wireSVCB(1, ".", wireParam(4, nil)),
		"partial ipv4hint":        wireSVCB(1, ".", wireParam(4, []byte{192, 0, 2, 1, 192})),
		"partial ipv6hint":        wireSVCB(1, ".", wireParam(6, []byte{0x20, 0x01})),
		"empty mandatory":         wireSVCB(1, ".", wireParam(0, nil), wireParam(1, wireALPN("h2"))),
		"partial mandatory key":   wireSVCB(1, ".", wireParam(0, []byte{0, 1, 0}), wireParam(1, wireALPN("h2"))),
		"mandatory lists itself":  wireSVCB(1, ".", wireParam(0, []byte{0, 0, 0, 1}), wireParam(1, wireALPN("h2"))),
		"mandatory repeats a key": wireSVCB(1, ".", wireParam(0, []byte{0, 1, 0, 1}), wireParam(1, wireALPN("h2"))),
		"mandatory descends":      wireSVCB(1, ".", wireParam(0, []byte{0, 3, 0, 1}), wireParam(1, wireALPN("h2")), wireParam(3, []byte{0, 80})),
		"mandatory key is absent": wireSVCB(1, ".", wireParam(0, []byte{0, 1, 0, 3}), wireParam(1, wireALPN("h2"))),
		"mandatory key after all": wireSVCB(1, ".", wireParam(0, []byte{0, 1, 0xff, 0}), wireParam(1, wireALPN("h2"))),
		"no-default-alpn value":   wireSVCB(1, ".", wireParam(1, wireALPN("h2")), wireParam(2, []byte{0})),
		"no-default-alpn alone":   wireSVCB(1, ".", wireParam(2, nil), wireParam(3, []byte{0, 80})),
	}
	for name, rdata := range cases {
		if got, err := decodeSVCB(rdata); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestSVCBTextIsBoundedAtValueBoundaries(t *testing.T) {
	var hints []byte
	for i := range 200 {
		hints = append(hints, 198, 51, 100, byte(i))
	}
	got, truncated := svcbText(t, wireSVCB(1, ".", wireParam(4, hints), wireParam(6, addrBytes("2001:db8::1"))))
	if !truncated || len(got) > maxDNSAnswerBytes {
		t.Fatalf("len=%d truncated=%v", len(got), truncated)
	}
	list, ok := strings.CutPrefix(got, "1 . ipv4hint=")
	if !ok || strings.Contains(got, "ipv6hint") {
		t.Fatalf("text = %q", got)
	}
	for i, value := range strings.Split(list, ",") {
		if want := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String(); value != want {
			t.Fatalf("hint %d = %q, want %q", i, value, want)
		}
	}
}

func TestDecodeCAA(t *testing.T) {
	got, err := decodeCAA(wireCAA(128, "iodef", "mailto:pki@portal.example"))
	if err != nil || got.Flags != 128 || got.Tag != "iodef" || string(got.Value) != "mailto:pki@portal.example" {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if got, err = decodeCAA(wireCAA(0, "issue", "")); err != nil || len(got.Value) != 0 {
		t.Fatalf("empty value: %+v err=%v", got, err)
	}
	for name, rdata := range map[string][]byte{
		"empty": {}, "flags only": {0}, "empty tag": {0, 0, 'x'},
		"tag overruns": {0, 6, 'i', 's', 's', 'u', 'e'}, "tag punctuation": wireCAA(0, "is sue", "ca.example"),
	} {
		if got, err := decodeCAA(rdata); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestDecodeHINFO(t *testing.T) {
	cpu, os, err := decodeHINFO([]byte("\x03CPU\x02OS"))
	if err != nil || string(cpu) != "CPU" || string(os) != "OS" {
		t.Fatalf("cpu=%q os=%q err=%v", cpu, os, err)
	}
	for name, rdata := range map[string]string{
		"empty": "", "one string": "\x03CPU", "first overruns": "\x09CPU",
		"second overruns": "\x03CPU\x09OS", "trailing bytes": "\x03CPU\x02OSx",
	} {
		if _, _, err := decodeHINFO([]byte(rdata)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLongOpaqueValueIsTruncatedWithoutSplittingAnEscape(t *testing.T) {
	c := collectDNSAnswers(&layers.DNS{Answers: []layers.DNSResourceRecord{{
		Name: []byte("portal.example"), Type: dnsTypeCAA,
		Data: wireCAA(0, "issue", strings.Repeat("\x01", 4096)),
	}}})
	if len(c.records) != 1 || !c.truncated {
		t.Fatalf("records=%+v truncated=%v", c.records, c.truncated)
	}
	data, ok := strings.CutPrefix(c.records[0].Data, `0 issue "`)
	if !ok || len(c.records[0].Data) > maxDNSAnswerBytes || strings.Trim(data, `\01`) != "" || len(data)%4 != 0 {
		t.Fatalf("data = %q", c.records[0].Data)
	}
}

// The service list may not grow past the answer cap, and dropping any of it is flagged.
func TestServiceValuesRespectTheAnswerCap(t *testing.T) {
	answers := []layers.DNSResourceRecord{{Name: []byte("www.example"), Type: layers.DNSTypeCNAME, CNAME: []byte("portal.example")}}
	for i := range 10 {
		hints := binary.BigEndian.AppendUint32(nil, 0xc6336400+uint32(i*8))
		for j := 1; j < 8; j++ {
			hints = binary.BigEndian.AppendUint32(hints, 0xc6336400+uint32(i*8+j))
		}
		answers = append(answers, layers.DNSResourceRecord{Name: []byte("portal.example"), Type: dnsTypeHTTPS,
			Data: wireSVCB(1, ".", wireParam(4, hints))})
	}
	c := collectDNSAnswers(&layers.DNS{Answers: answers})
	if len(c.answers) != maxDNSAnswers || c.answers[0] != "portal.example" || !c.truncated {
		t.Fatalf("answers=%d first=%q truncated=%v", len(c.answers), c.answers[0], c.truncated)
	}
	if !reflect.DeepEqual(c.answers[1:3], []string{"198.51.100.0", "198.51.100.1"}) {
		t.Fatalf("hints out of order: %v", c.answers[:4])
	}
}
