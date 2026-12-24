//go:build !windows

package dnscap

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// FuzzDNSCapParsePacket feeds each input both as a whole captured frame and as the DNS
// payload of a valid frame, decoded with the same options as the live capture path.
func FuzzDNSCapParsePacket(f *testing.F) {
	https := wireSVCB(1, "edge.example", wireParam(1, wireALPN("h2")), wireParam(4, addrBytes("192.0.2.1")))
	payloads := [][]byte{
		wireMessage(false, "portal.example", 65, nil, nil),
		wireMessage(true, "portal.example", 65,
			[]wireRecord{{"portal.example", 5, 60, wireName("svc.example")}, {"svc.example", 65, 300, https}},
			[]wireRecord{{"edge.example", 28, 60, addrBytes("2001:db8::10")}}),
		wireMessage(true, "portal.example", 255, []wireRecord{
			{"portal.example", 1, 60, addrBytes("192.0.2.10")},
			{"portal.example", 15, 60, append([]byte{0, 10}, wireName("mail.example")...)},
			{"portal.example", 16, 60, []byte("\x05hello")},
			{"portal.example", 13, 60, []byte("\x07RFC8482\x00")},
			{"portal.example", 257, 60, wireCAA(0, "issue", "ca.example")},
		}, nil),
	}
	for _, payload := range payloads {
		f.Add(payload)
		f.Add(payload[:len(payload)-3])
		f.Add(wireFrame(f, true, payload))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		frames := [][]byte{data}
		if len(data) <= 16*1024 {
			frames = append(frames, wireFrame(t, true, data))
		}
		for _, frame := range frames {
			query := (&Capturer{}).parsePacket(gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default))
			if query == nil {
				continue
			}
			if len(query.Domain) > maxDNSNameBytes || len(query.Answers) > maxDNSAnswers || len(query.AnswerRecords) > maxDNSAnswerRecords {
				t.Fatalf("bounds exceeded: domain=%d answers=%d records=%d", len(query.Domain), len(query.Answers), len(query.AnswerRecords))
			}
			for _, answer := range query.Answers {
				if answer == "" || len(answer) > maxDNSAnswerBytes {
					t.Fatalf("legacy answer of %d bytes", len(answer))
				}
			}
			for _, record := range query.AnswerRecords {
				if record.Type == "" || record.Data == "" {
					t.Fatalf("incomplete record: %+v", record)
				}
				checkRecordText(t, record.Data)
			}
		}
	})
}
