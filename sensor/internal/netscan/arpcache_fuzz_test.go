package netscan

import (
	"strings"
	"testing"
)

const fuzzProcNetARP = "IP address       HW type     Flags       HW address            Mask     Device\n" +
	"192.0.2.10       0x1         0x2         00:00:5E:00:53:01     *        eth0\n" +
	"192.0.2.11       0x1         0x6         00:00:5E:00:53:02     *        eth0\n" +
	"192.0.2.12       0x1         0x0         00:00:00:00:00:00     *        eth0\n"

func FuzzParseProcNetARP(f *testing.F) {
	f.Add(fuzzProcNetARP)
	f.Add("192.0.2.10 0x1 0x2 00:00:5E:00:53:01 *")
	f.Fuzz(func(t *testing.T, table string) {
		rows, _ := parseProcNetARP(strings.NewReader(table))
		for _, row := range rows {
			if !isRealNeighbor(row.ip, row.mac) || row.state == neighborStateUnknown || row.iface == "" {
				t.Fatalf("invalid neighbor accepted: %+v", row)
			}
		}
	})
}
