package readers

import (
	"encoding/binary"
	"net/netip"
)

// ParsePacket reads the source address, protocol and destination port of an
// IPv4 or IPv6 packet as NFLOG delivers it (starting at the IP header). Only
// TCP and UDP are accepted; IPv6 extension headers are not followed.
func ParsePacket(b []byte) (src netip.Addr, proto string, dport uint16, ok bool) {
	if len(b) < 1 {
		return
	}
	var next byte
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return
		}
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return // a later fragment: no ports in it
		}
		next = b[9]
		src = netip.AddrFrom4([4]byte(b[12:16]))
		l4 = b[ihl:]
	case 6:
		if len(b) < 40 {
			return
		}
		next = b[6]
		src = netip.AddrFrom16([16]byte(b[8:24])).Unmap()
		l4 = b[40:]
	default:
		return
	}
	switch next {
	case 6:
		proto = "tcp"
	case 17:
		proto = "udp"
	default:
		return netip.Addr{}, "", 0, false
	}
	if len(l4) < 4 {
		return netip.Addr{}, "", 0, false
	}
	return src, proto, binary.BigEndian.Uint16(l4[2:4]), true
}
