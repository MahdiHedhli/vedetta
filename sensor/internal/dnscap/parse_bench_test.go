//go:build !windows

package dnscap

import (
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func benchDNSFrame(b *testing.B, response bool, answers []layers.DNSResourceRecord) []byte {
	b.Helper()
	client, resolver := net.IPv4(192, 0, 2, 25).To4(), net.IPv4(192, 0, 2, 53).To4()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: client, DstIP: resolver}
	udp := &layers.UDP{SrcPort: 53530, DstPort: 53}
	if response {
		ip.SrcIP, ip.DstIP = resolver, client
		udp.SrcPort, udp.DstPort = 53, 53530
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		b.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{
			SrcMAC: net.HardwareAddr{0, 0, 0x5E, 0, 0x53, 1}, DstMAC: net.HardwareAddr{0, 0, 0x5E, 0, 0x53, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}, ip, udp,
		&layers.DNS{
			ID: 1, QR: response, RD: true, ANCount: uint16(len(answers)), Answers: answers,
			Questions: []layers.DNSQuestion{{
				Name: []byte("www.site.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN,
			}},
		}); err != nil {
		b.Fatal(err)
	}
	return buf.Bytes()
}

// BenchmarkParseDNSPacket decodes a captured frame and turns it into a query, which
// is the work the capture loop does for each packet.
func BenchmarkParseDNSPacket(b *testing.B) {
	answers := []layers.DNSResourceRecord{
		{Name: []byte("www.site.example"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 300, CNAME: []byte("edge.cdn.example")},
		{Name: []byte("edge.cdn.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: net.IPv4(198, 51, 100, 7).To4()},
		{Name: []byte("edge.cdn.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: net.IPv4(198, 51, 100, 8).To4()},
	}
	for _, input := range []struct {
		name    string
		frame   []byte
		answers int
	}{
		{"query", benchDNSFrame(b, false, nil), 0},
		{"response", benchDNSFrame(b, true, answers), len(answers)},
	} {
		b.Run(input.name, func(b *testing.B) {
			capturer := &Capturer{}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				query := capturer.parsePacket(gopacket.NewPacket(input.frame, layers.LayerTypeEthernet, gopacket.Default))
				if query == nil || len(query.Answers) != input.answers {
					b.Fatalf("parsed %+v, want %d answers", query, input.answers)
				}
			}
		})
	}
}
