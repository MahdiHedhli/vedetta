//go:build !windows

package netscan

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func FuzzParseNmapXML(f *testing.F) {
	f.Add([]byte(`<nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>` +
		`<address addr="00:00:5E:00:53:01" addrtype="mac" vendor="Placeholder"/><hostnames><hostname name="portal.example"/></hostnames>` +
		`<ports><port protocol="tcp" portid="443"><state state="open"/></port></ports></host>` +
		`<runstats><finished elapsed="1.25" exit="success"/></runstats></nmaprun>`))
	f.Add([]byte(`<nmaprun><target status="skipped"/></nmaprun>`))
	f.Add([]byte(`<nmaprun><runstats><finished elapsed="NaN"/></runstats></nmaprun>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		result, _, err := parseNmapXMLDetailed(data, time.Time{}, 0)
		if err != nil {
			if result != nil {
				t.Fatal("result returned with an error")
			}
			return
		}
		for _, host := range result.Hosts {
			if ip := net.ParseIP(host.IPAddress); ip == nil || ip.To4() == nil || host.Status != "up" {
				t.Fatalf("invalid host accepted: %+v", host)
			}
		}
	})
}

func FuzzParseLinuxNeighbors(f *testing.F) {
	f.Add(fuzzProcNetARP)
	f.Fuzz(func(t *testing.T, table string) {
		rows, _ := parseLinuxNeighbors(context.Background(), strings.NewReader(table))
		for ip, mac := range rows {
			if !isRealNeighbor(ip, mac) {
				t.Fatalf("invalid neighbor accepted: %s %s", ip, mac)
			}
		}
	})
}
