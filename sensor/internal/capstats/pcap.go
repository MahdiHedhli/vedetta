//go:build !windows

package capstats

import "github.com/google/gopacket/pcap"

// PCAPHandle is the part of *pcap.Handle that reports loss.
type PCAPHandle interface {
	Stats() (*pcap.Stats, error)
}

// FromPCAP adapts an open libpcap handle.
func FromPCAP(handle PCAPHandle) Source { return pcapSource{handle} }

type pcapSource struct{ handle PCAPHandle }

func (s pcapSource) Dropped() (kernel, iface uint32, err error) {
	stats, err := s.handle.Stats()
	if err != nil {
		return 0, 0, err
	}
	// libpcap's counters are C unsigned ints that gopacket widens to int.
	return uint32(stats.PacketsDropped), uint32(stats.PacketsIfDropped), nil
}
