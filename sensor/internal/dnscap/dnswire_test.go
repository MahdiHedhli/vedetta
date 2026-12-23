package dnscap

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The helpers in this file hand-encode DNS messages because gopacket can serialize
// neither the service-binding record types nor deliberately malformed rdata. The
// Ethernet/IP/UDP envelope still comes from gopacket serialization. All values are
// synthetic documentation addresses and reserved names.

type wireRecord struct {
	name  string
	typ   uint16
	ttl   uint32
	rdata []byte
}

func wireName(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	var out []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	return append(out, 0)
}

func wireParam(key uint16, value []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, key)
	out = binary.BigEndian.AppendUint16(out, uint16(len(value)))
	return append(out, value...)
}

func wireALPN(ids ...string) []byte {
	var out []byte
	for _, id := range ids {
		out = append(out, byte(len(id)))
		out = append(out, id...)
	}
	return out
}

func wireSVCB(priority uint16, target string, params ...[]byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, priority)
	out = append(out, wireName(target)...)
	for _, param := range params {
		out = append(out, param...)
	}
	return out
}

func wireCAA(flags byte, tag, value string) []byte {
	out := []byte{flags, byte(len(tag))}
	out = append(out, tag...)
	return append(out, value...)
}

func wireMessage(response bool, qname string, qtype uint16, answers, additionals []wireRecord) []byte {
	flags := uint16(0x0100)
	if response {
		flags = 0x8180
	}
	out := binary.BigEndian.AppendUint16(nil, 1)
	for _, value := range []uint16{flags, 1, uint16(len(answers)), 0, uint16(len(additionals))} {
		out = binary.BigEndian.AppendUint16(out, value)
	}
	out = append(out, wireName(qname)...)
	out = binary.BigEndian.AppendUint16(out, qtype)
	out = binary.BigEndian.AppendUint16(out, 1)
	for _, section := range [][]wireRecord{answers, additionals} {
		for _, record := range section {
			out = append(out, wireName(record.name)...)
			out = binary.BigEndian.AppendUint16(out, record.typ)
			out = binary.BigEndian.AppendUint16(out, 1)
			out = binary.BigEndian.AppendUint32(out, record.ttl)
			out = binary.BigEndian.AppendUint16(out, uint16(len(record.rdata)))
			out = append(out, record.rdata...)
		}
	}
	return out
}

// wireFrame wraps a DNS payload in a client/resolver Ethernet+IPv4+UDP envelope.
func wireFrame(tb testing.TB, response bool, payload []byte) []byte {
	tb.Helper()
	client, resolver := net.IPv4(192, 0, 2, 25).To4(), net.IPv4(192, 0, 2, 53).To4()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: client, DstIP: resolver}
	udp := &layers.UDP{SrcPort: 53530, DstPort: 53}
	if response {
		ip.SrcIP, ip.DstIP = resolver, client
		udp.SrcPort, udp.DstPort = 53, 53530
	}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("set UDP checksum layer: %v", err)
	}
	ethernet := &layers.Ethernet{
		SrcMAC:       net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01},
		DstMAC:       net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x02},
		EthernetType: layers.EthernetTypeIPv4,
	}
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ethernet, ip, udp, gopacket.Payload(payload)); err != nil {
		tb.Fatalf("serialize frame: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}
