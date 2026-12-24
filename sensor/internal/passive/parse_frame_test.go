package passive

import (
	"encoding/binary"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/vedetta-network/vedetta/sensor/internal/netscan"
)

// These tests start from whole Ethernet frames, decoded the way the capture loop decodes
// them. Tests that build a layers.DNS by hand cannot notice a payload that never reaches
// the mDNS parser.

func mdnsRecord(record layers.DNSResourceRecord, ttl uint32) layers.DNSResourceRecord {
	record.TTL = ttl
	record.Class = layers.DNSClassIN | 0x8000 // cache-flush bit, as responders set it
	return record
}

// mdnsPayload serializes an announcement and appends an NSEC record with a compressed
// owner name, which responders send routinely and gopacket cannot serialize.
func mdnsPayload(tb testing.TB, message *layers.DNS) []byte {
	tb.Helper()
	payload := fuzzSerialize(tb, message)
	if len(message.Answers) == 0 {
		return payload
	}
	binary.BigEndian.PutUint16(payload[10:], uint16(len(message.Additionals)+1))
	return append(payload, 0xc0, 12, 0, 47, 0x80, 1, 0, 0, 0, 120, 0, 6, 0xc0, 12, 0, 2, 0x40, 0)
}

func mdnsAnnouncement(ttl uint32) *layers.DNS {
	const instance = "Placeholder Speaker._http._tcp.local"
	return &layers.DNS{QR: true, AA: true,
		Answers: []layers.DNSResourceRecord{
			mdnsRecord(ptrRecord("_http._tcp.local", instance), ttl),
			mdnsRecord(ptrRecord("_music._sub._http._tcp.local", instance), ttl),
			mdnsRecord(srvRecord(instance, "placeholder.local", 80), ttl),
			mdnsRecord(txtRecord(instance, "md=Placeholder Model", "id=placeholder-53"), ttl),
		},
		Additionals: []layers.DNSResourceRecord{
			mdnsRecord(layers.DNSResourceRecord{Name: []byte("placeholder.local"), Type: layers.DNSTypeAAAA, IP: net.ParseIP("2001:db8::10")}, ttl),
			mdnsRecord(aRecord("placeholder.local", "192.0.2.10"), ttl),
		}}
}

func mdnsFrame(tb testing.TB, src string, srcPort, dstPort layers.UDPPort, payload []byte) []byte {
	tb.Helper()
	ethernet := &layers.Ethernet{SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01},
		DstMAC: net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x02}}
	udp := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}
	var ip gopacket.SerializableLayer
	if addr := net.ParseIP(src); addr.To4() != nil {
		ethernet.EthernetType = layers.EthernetTypeIPv4
		ip4 := &layers.IPv4{Version: 4, TTL: 255, Protocol: layers.IPProtocolUDP, SrcIP: addr.To4(), DstIP: net.IPv4(224, 0, 0, 251).To4()}
		_ = udp.SetNetworkLayerForChecksum(ip4)
		ip = ip4
	} else {
		ethernet.EthernetType = layers.EthernetTypeIPv6
		ip6 := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolUDP, SrcIP: addr, DstIP: net.ParseIP("ff02::fb")}
		_ = udp.SetNetworkLayerForChecksum(ip6)
		ip = ip6
	}
	return fuzzSerialize(tb, ethernet, ip, udp, gopacket.Payload(payload))
}

func parseFrame(frame []byte) []netscan.DiscoveredHost {
	return parsePacket(gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default), fuzzPassiveConfig)
}

func checkAnnouncedHost(t *testing.T, hosts []netscan.DiscoveredHost) {
	t.Helper()
	if len(hosts) != 1 {
		t.Fatalf("hosts = %+v, want one", hosts)
	}
	host := hosts[0]
	if host.IPAddress != "192.0.2.10" || host.Hostname != "placeholder.local" || host.FriendlyName != "Placeholder Speaker" ||
		host.Model != "Placeholder Model" || host.DiscoverySource != "passive_mdns" || host.Status != "up" ||
		!reflect.DeepEqual(host.Services, []string{"_http._tcp"}) || identityEvidenceValue(host.IdentityEvidence, "mdns_txt_id") != "placeholder-53" {
		t.Fatalf("host = %+v", host)
	}
}

func TestMDNSFramesYieldHosts(t *testing.T) {
	payload := mdnsPayload(t, mdnsAnnouncement(120))
	for name, src := range map[string]string{"IPv4": "192.0.2.10", "IPv6": "2001:db8::10", "another sender": "192.0.2.77"} {
		t.Run(name, func(t *testing.T) {
			checkAnnouncedHost(t, parseFrame(mdnsFrame(t, src, 5353, 5353, payload)))
		})
	}
}

func TestMDNSFrameWithoutAddressRecordUsesTheIPv4Sender(t *testing.T) {
	message := mdnsAnnouncement(120)
	message.Additionals = message.Additionals[:1] // AAAA only
	payload := mdnsPayload(t, message)
	hosts := parseFrame(mdnsFrame(t, "192.0.2.10", 5353, 5353, payload))
	if len(hosts) != 1 || hosts[0].IPAddress != "192.0.2.10" || hosts[0].FriendlyName != "Placeholder Speaker" {
		t.Fatalf("IPv4 sender: hosts = %+v", hosts)
	}
	if hosts = parseFrame(mdnsFrame(t, "2001:db8::10", 5353, 5353, payload)); len(hosts) != 0 {
		t.Fatalf("IPv6 sender: hosts = %+v", hosts)
	}
}

func TestMDNSFramesThatDescribeNoLiveHostAreIgnored(t *testing.T) {
	announcement := mdnsPayload(t, mdnsAnnouncement(120))
	query := mdnsAnnouncement(120) // known answers cached from another device
	query.QR, query.AA = false, false
	query.Questions = []layers.DNSQuestion{{Name: []byte("printer.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}
	long := strings.Repeat(strings.Repeat("a", 63)+".", 4) + "local"
	single := func(record layers.DNSResourceRecord) []byte {
		return fuzzSerialize(t, &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{mdnsRecord(record, 120)}})
	}
	frame := func(payload []byte) []byte { return mdnsFrame(t, "192.0.2.77", 5353, 5353, payload) }
	for name, data := range map[string][]byte{
		"query":                      frame(fuzzSerialize(t, query)),
		"withdrawn records":          frame(fuzzSerialize(t, mdnsAnnouncement(0))),
		"empty response":             frame(fuzzSerialize(t, &layers.DNS{QR: true})),
		"reverse mapping only":       frame(single(ptrRecord("10.2.0.192.in-addr.arpa", "placeholder.local"))),
		"loopback address":           frame(single(aRecord("placeholder.local", "127.0.0.1"))),
		"multicast address":          frame(single(aRecord("placeholder.local", "224.0.0.251"))),
		"name beyond the DNS limit":  frame(single(ptrRecord("_http._tcp.local", long))),
		"truncated message":          frame(announcement[:len(announcement)-3]),
		"header only":                frame(announcement[:12]),
		"decoder panic":              frame([]byte{0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0}), // question cut after its name
		"DNS server on port 5353":    mdnsFrame(t, "192.0.2.53", 5353, 53530, announcement),
		"DNS reply to a mDNS socket": mdnsFrame(t, "192.0.2.53", 53, 5353, announcement),
	} {
		if hosts := parseFrame(data); len(hosts) != 0 {
			t.Errorf("%s: hosts = %+v", name, hosts)
		}
	}
}
