package passive

import (
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/vedetta-network/vedetta/sensor/internal/netscan"
)

var fuzzPassiveConfig = Config{EnableARP: true, EnableDHCP: true, EnableMDNS: true, EnableSSDP: true}

func checkPassiveHosts(t *testing.T, hosts []netscan.DiscoveredHost) {
	t.Helper()
	if len(hosts) > maxMDNSHosts {
		t.Fatalf("%d hosts from one packet", len(hosts))
	}
	for _, host := range hosts {
		if net.ParseIP(host.IPAddress) == nil {
			t.Fatalf("invalid address %q from %s", host.IPAddress, host.DiscoverySource)
		}
		if host.MACAddress != "" {
			if mac, err := net.ParseMAC(host.MACAddress); err != nil || len(mac) != 6 {
				t.Fatalf("invalid MAC %q from %s", host.MACAddress, host.DiscoverySource)
			}
		}
		if len(host.Services) > netscan.MaxServicesPerHost || len(host.IdentityEvidence) > maxIdentityEvidenceHost {
			t.Fatalf("host accumulation exceeded its cap: %d services, %d evidence", len(host.Services), len(host.IdentityEvidence))
		}
		for _, evidence := range host.IdentityEvidence {
			if evidence.Type == "" || evidence.Value == "" || len(evidence.Value) > 512 {
				t.Fatalf("invalid evidence %q of %d bytes", evidence.Type, len(evidence.Value))
			}
		}
	}
}

func fuzzSerialize(tb testing.TB, parts ...gopacket.SerializableLayer) []byte {
	tb.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, parts...); err != nil {
		tb.Fatalf("serialize: %v", err)
	}
	return append([]byte(nil), buf.Bytes()...)
}

func fuzzUDPFrame(tb testing.TB, port layers.UDPPort, payload []byte) []byte {
	tb.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
		SrcIP: net.IPv4(192, 0, 2, 10).To4(), DstIP: net.IPv4(192, 0, 2, 255).To4()}
	udp := &layers.UDP{SrcPort: port, DstPort: port}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		tb.Fatalf("set UDP checksum layer: %v", err)
	}
	ethernet := &layers.Ethernet{
		SrcMAC: net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01}, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeIPv4,
	}
	return fuzzSerialize(tb, ethernet, ip, udp, gopacket.Payload(payload))
}

func fuzzARPFrame(tb testing.TB) []byte {
	tb.Helper()
	mac := net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01}
	return fuzzSerialize(tb,
		&layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP},
		&layers.ARP{AddrType: layers.LinkTypeEthernet, Protocol: layers.EthernetTypeIPv4, Operation: layers.ARPRequest,
			SourceHwAddress: mac, SourceProtAddress: net.IPv4(192, 0, 2, 10).To4(),
			DstHwAddress: make([]byte, 6), DstProtAddress: net.IPv4(192, 0, 2, 1).To4()})
}

const fuzzSSDPNotify = "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nLOCATION: http://speaker.example/desc.xml\r\n" +
	"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nSERVER: placeholder/1.0\r\nUSN: uuid:placeholder-id::upnp:rootdevice\r\n" +
	"FRIENDLYNAME.SMARTSPEAKER: Placeholder\r\n\r\n"

func TestPassiveParsersIgnoreAddressesOfTheWrongLength(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01}
	for name, arp := range map[string]*layers.ARP{
		"short protocol address": {SourceHwAddress: mac, SourceProtAddress: []byte{192, 0, 2}, DstHwAddress: mac, DstProtAddress: []byte{192, 0, 2}},
		"short hardware address": {SourceHwAddress: mac[:2], SourceProtAddress: []byte{192, 0, 2, 10}, DstHwAddress: mac[:2], DstProtAddress: []byte{192, 0, 2, 1}},
	} {
		frame := fuzzSerialize(t, &layers.Ethernet{SrcMAC: mac, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeARP}, arp)
		packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
		if packet.Layer(layers.LayerTypeARP) == nil {
			t.Fatalf("%s: fixture did not decode as ARP", name)
		}
		if hosts := parseARP(packet); len(hosts) != 0 {
			t.Errorf("%s: hosts = %+v", name, hosts)
		}
	}

	hosts := hostsFromMDNS(&layers.DNS{Answers: []layers.DNSResourceRecord{
		{Name: []byte("short.local"), Type: layers.DNSTypeA, IP: net.IP{192, 0, 2}},
		{Name: []byte("mismatch.local"), Type: layers.DNSTypeAAAA, IP: net.IP{192, 0, 2, 11}},
		{Name: []byte("placeholder.local"), Type: layers.DNSTypeA, IP: net.IP{192, 0, 2, 12}},
	}}, "")
	if len(hosts) != 1 || hosts[0].IPAddress != "192.0.2.12" {
		t.Errorf("mDNS hosts = %+v", hosts)
	}

	host := hostFromDHCPv4(&layers.DHCPv4{ClientIP: net.IP{192, 0, 2, 10}, ClientHWAddr: mac[:3]}, "")
	if host == nil || host.MACAddress != "" {
		t.Errorf("DHCP host = %+v", host)
	}
}

// payloadAnnouncesHost decides without the parser under test whether data is a response
// whose records include a live IPv4 host address. The parser must then report a host.
func payloadAnnouncesHost(data []byte) bool {
	if len(data) > 16*1024 {
		return false
	}
	var dns layers.DNS
	decoded := func() (ok bool) {
		defer func() { ok = recover() == nil && ok }()
		return dns.DecodeFromBytes(data, gopacket.NilDecodeFeedback) == nil
	}()
	if !decoded || !dns.QR || len(dns.Answers)+len(dns.Additionals) > maxMDNSRecords {
		return false
	}
	for _, record := range append(dns.Answers, dns.Additionals...) {
		name := strings.ToLower(string(record.Name))
		if record.Type == layers.DNSTypeA && record.TTL > 0 && len(name) <= maxMDNSNameBytes && len(record.IP) == net.IPv4len &&
			record.IP[0] >= 1 && record.IP[0] < 224 && record.IP[0] != 127 &&
			!strings.HasSuffix(name, ".arpa") && !strings.Contains(name, "._sub._") {
			return true
		}
	}
	return false
}

// FuzzPassiveParsePacket feeds each input as a whole frame and as the UDP payload of
// each protocol that passive discovery listens for.
func FuzzPassiveParsePacket(f *testing.F) {
	mdns := mdnsPayload(f, mdnsAnnouncement(120))
	dhcp := &layers.DHCPv4{Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		ClientIP: net.IPv4(192, 0, 2, 10).To4(), ClientHWAddr: net.HardwareAddr{0x00, 0x00, 0x5E, 0x00, 0x53, 0x01},
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("placeholder")),
			layers.NewDHCPOption(layers.DHCPOptParamsRequest, []byte{1, 3, 6}),
			layers.NewDHCPOption(layers.DHCPOptClientID, []byte{1, 0, 0}),
		}}
	f.Add(fuzzARPFrame(f))
	f.Add(mdns)
	f.Add(mdns[:len(mdns)-3])
	f.Add(mdnsFrame(f, "192.0.2.10", 5353, 5353, mdns))
	f.Add(mdnsFrame(f, "2001:db8::10", 5353, 5353, mdns))
	f.Add(fuzzSerialize(f, dhcp))
	f.Add([]byte(fuzzSSDPNotify))
	f.Fuzz(func(t *testing.T, data []byte) {
		if payloadAnnouncesHost(data) {
			for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
				if hosts := parseFrame(mdnsFrame(t, src, 5353, 5353, data)); len(hosts) == 0 {
					t.Fatalf("announcement from %s yielded no host", src)
				}
			}
		}
		frames := [][]byte{data}
		if len(data) <= 16*1024 {
			for _, port := range []layers.UDPPort{67, 1900, 5353} {
				frames = append(frames, fuzzUDPFrame(t, port, data))
			}
		}
		for _, frame := range frames {
			packet := gopacket.NewPacket(frame, layers.LayerTypeEthernet, gopacket.Default)
			checkPassiveHosts(t, parsePacket(packet, fuzzPassiveConfig))
			// parsePacket stops at the first match; also exercise each parser alone.
			checkPassiveHosts(t, parseDHCPv4(packet))
			checkPassiveHosts(t, parseMDNS(packet))
			checkPassiveHosts(t, parseSSDP(packet))
		}
	})
}

func FuzzSSDPPayload(f *testing.F) {
	f.Add([]byte(fuzzSSDPNotify))
	f.Add([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: speaker.example\r\n\r\n"))
	f.Add([]byte("NOTIFY * HTTP/1.1\r\nLOCATION: ://\r\nUSN: ::\r\n\r\n"))
	f.Fuzz(func(t *testing.T, payload []byte) {
		if host := hostFromSSDPPayload(payload, "192.0.2.10"); host != nil {
			checkPassiveHosts(t, []netscan.DiscoveredHost{*host})
		}
	})
}
