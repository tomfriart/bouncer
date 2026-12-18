package readers

import (
	"net/netip"
	"testing"
)

func ipv4(proto byte, ihl int, src [4]byte, l4 []byte) []byte {
	h := make([]byte, ihl*4)
	h[0] = 0x40 | byte(ihl)
	h[9] = proto
	copy(h[12:16], src[:])
	copy(h[16:20], []byte{198, 51, 100, 1})
	return append(h, l4...)
}

func ports(src, dst uint16) []byte {
	return []byte{byte(src >> 8), byte(src), byte(dst >> 8), byte(dst), 0, 0, 0, 0}
}

func TestPacketTCP4(t *testing.T) {
	src, proto, port, ok := ParsePacket(ipv4(6, 5, [4]byte{203, 0, 113, 5}, ports(40000, 3389)))
	if !ok || src != netip.MustParseAddr("203.0.113.5") || proto != "tcp" || port != 3389 {
		t.Fatalf("got %v %s %d %v", src, proto, port, ok)
	}
}

func TestPacketIPv4Options(t *testing.T) {
	src, proto, port, ok := ParsePacket(ipv4(17, 6, [4]byte{203, 0, 113, 6}, ports(1, 161)))
	if !ok || src != netip.MustParseAddr("203.0.113.6") || proto != "udp" || port != 161 {
		t.Fatalf("got %v %s %d %v", src, proto, port, ok)
	}
}

func TestPacketUDP6(t *testing.T) {
	h := make([]byte, 40)
	h[0] = 0x60
	h[6] = 17
	a := netip.MustParseAddr("2001:db8::7").As16()
	copy(h[8:24], a[:])
	src, proto, port, ok := ParsePacket(append(h, ports(5, 5060)...))
	if !ok || src != netip.MustParseAddr("2001:db8::7") || proto != "udp" || port != 5060 {
		t.Fatalf("got %v %s %d %v", src, proto, port, ok)
	}
}

func TestPacketShort(t *testing.T) {
	full := ipv4(6, 5, [4]byte{203, 0, 113, 5}, ports(1, 22))
	for _, n := range []int{0, 1, 19, 20, 23} {
		if _, _, _, ok := ParsePacket(full[:n]); ok {
			t.Fatalf("truncated to %d accepted", n)
		}
	}
	bad := ipv4(6, 5, [4]byte{203, 0, 113, 5}, ports(1, 22))
	bad[0] = 0x4f // IHL 15 → 60 bytes, longer than the packet
	if _, _, _, ok := ParsePacket(bad); ok {
		t.Fatal("IHL past the end accepted")
	}
}

func TestPacketICMP(t *testing.T) {
	if _, _, _, ok := ParsePacket(ipv4(1, 5, [4]byte{203, 0, 113, 5}, ports(0, 0))); ok {
		t.Fatal("icmp accepted")
	}
}

// A later fragment carries no ports: its bytes are data, never a port number.
func TestPacketFragment(t *testing.T) {
	b := ipv4(6, 5, [4]byte{203, 0, 113, 5}, ports(40000, 443))
	b[6], b[7] = 0x00, 0xb9 // fragment offset 185 (× 8 bytes)
	if _, _, _, ok := ParsePacket(b); ok {
		t.Fatal("a later fragment read as a connection")
	}
	b[6], b[7] = 0x20, 0x00 // more fragments follow, offset 0: the first fragment has the ports
	if _, _, p, ok := ParsePacket(b); !ok || p != 443 {
		t.Fatalf("first fragment: %d %v", p, ok)
	}
}
