package dnscap

import (
	"testing"
)

func checkRecordText(t *testing.T, value string) {
	t.Helper()
	if len(value) > maxDNSAnswerBytes {
		t.Fatalf("value of %d bytes exceeds the contract", len(value))
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			t.Fatalf("unprintable byte %#x in %q", value[i], value)
		}
	}
}

func FuzzDecodeSVCB(f *testing.F) {
	f.Add([]byte{})
	f.Add(wireSVCB(0, "alias.example"))
	f.Add(wireSVCB(1, ".", wireParam(1, wireALPN("h2", "h3")), wireParam(3, []byte{1, 187}),
		wireParam(4, addrBytes("192.0.2.1")), wireParam(5, []byte{0, 0}), wireParam(6, addrBytes("2001:db8::1"))))
	f.Add(wireSVCB(1, "svc.example", wireParam(0, []byte{0, 1}), wireParam(1, wireALPN("a,b"))))
	f.Add([]byte{0, 1, 0xc0, 0x0c, 0, 1, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, rdata []byte) {
		svcb, err := decodeSVCB(rdata)
		if err != nil {
			return
		}
		if len(svcb.ALPN) > maxSVCBListItems || len(svcb.IPv4Hint) > maxSVCBListItems || len(svcb.IPv6Hint) > maxSVCBListItems {
			t.Fatalf("unbounded value list: %+v", svcb)
		}
		if svcb.Target == "" || svcb.Priority == 0 && (svcb.HasPort || svcb.ECH || svcb.ALPN != nil) {
			t.Fatalf("inconsistent record: %+v", svcb)
		}
		var text recordText
		svcb.writeTo(&text)
		checkRecordText(t, text.b.String())
	})
}

func FuzzDecodeCAA(f *testing.F) {
	f.Add([]byte{})
	f.Add(wireCAA(0, "issue", "ca.example"))
	f.Add(wireCAA(128, "iodef", "mailto:pki@portal.example"))
	f.Add([]byte{0, 0xff, 'i'})
	f.Fuzz(func(t *testing.T, rdata []byte) {
		caa, err := decodeCAA(rdata)
		if err != nil {
			return
		}
		if 2+len(caa.Tag)+len(caa.Value) != len(rdata) || caa.Tag == "" {
			t.Fatalf("fields do not account for the rdata: %+v", caa)
		}
		var text recordText
		text.quoted(caa.Value)
		checkRecordText(t, text.b.String())
	})
}

func FuzzDecodeHINFO(f *testing.F) {
	f.Add([]byte("\x07RFC8482\x00"))
	f.Add([]byte("\x03CPU\x09OS"))
	f.Fuzz(func(t *testing.T, rdata []byte) {
		cpu, os, err := decodeHINFO(rdata)
		if err == nil && 2+len(cpu)+len(os) != len(rdata) {
			t.Fatalf("fields do not account for the rdata: %q %q", cpu, os)
		}
	})
}

// FuzzParseQueryResults covers the ETW backend's text parser, which runs on Windows
// but is platform-neutral.
func FuzzParseQueryResults(f *testing.F) {
	f.Add("type: 5 cname.portal.example;type: 1 ::ffff:192.0.2.34;")
	f.Add(" ; ;type:")
	f.Fuzz(func(t *testing.T, results string) {
		for _, value := range parseQueryResults(results) {
			if value == "" || len(value) > len(results) {
				t.Fatalf("value %q from %q", value, results)
			}
		}
	})
}
