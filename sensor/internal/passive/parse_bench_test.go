package passive

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// BenchmarkParseMDNSMessage decodes an mDNS message and extracts the host from it.
// The message announces one service: PTR, SRV, TXT and A records. It starts at the
// UDP payload, not at the frame, because gopacket has no DNS decoder registered for
// UDP port 5353.
func BenchmarkParseMDNSMessage(b *testing.B) {
	const instance = "Placeholder TV._googlecast._tcp.local"
	answers := []layers.DNSResourceRecord{
		ptrRecord("_googlecast._tcp.local", instance),
		srvRecord(instance, "tv.placeholder.local", 8009),
		txtRecord(instance, "md=Placeholder", "fn=Placeholder TV"),
		aRecord("tv.placeholder.local", "192.0.2.60"),
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true},
		&layers.DNS{QR: true, AA: true, ANCount: uint16(len(answers)), Answers: answers},
	); err != nil {
		b.Fatal(err)
	}
	message := buf.Bytes()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hosts := parseMDNS(gopacket.NewPacket(message, layers.LayerTypeDNS, gopacket.Default))
		if len(hosts) != 1 || hosts[0].IPAddress != "192.0.2.60" || !hasService(&hosts[0], "_googlecast._tcp") {
			b.Fatalf("parsed %+v", hosts)
		}
	}
}
