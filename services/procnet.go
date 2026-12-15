package services

import (
	"bufio"
	"encoding/hex"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// ParseProcNet reads /proc/net/tcp, tcp6, udp and udp6 and returns the ports
// listening on a non-loopback address: TCP sockets in LISTEN, and unconnected UDP
// sockets (a client's socket is connected to its server). A nil reader is skipped.
func ParseProcNet(tcp, tcp6, udp, udp6 io.Reader) []Port {
	var out []Port
	read := func(r io.Reader, proto string) {
		if r == nil {
			return
		}
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 4 || !strings.HasSuffix(f[0], ":") {
				continue
			}
			addr, port, ok := hexAddr(f[1])
			if !ok || port == 0 || addr.IsLoopback() {
				continue
			}
			if proto == "tcp" && f[3] != "0A" {
				continue
			}
			if proto == "udp" {
				remote, rport, ok := hexAddr(f[2])
				if !ok || !remote.IsUnspecified() || rport != 0 {
					continue
				}
			}
			p := Port{proto, port, port}
			if !containsPort(out, p) {
				out = append(out, p)
			}
		}
	}
	read(tcp, "tcp")
	read(tcp6, "tcp")
	read(udp, "udp")
	read(udp6, "udp")
	sortPorts(out)
	return out
}

// hexAddr reads "0100007F:0016": the address in 32-bit words of host (little-endian) order.
func hexAddr(s string) (netip.Addr, uint16, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	b, err := hex.DecodeString(a)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, 0, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	addr, _ := netip.AddrFromSlice(b)
	return addr.Unmap(), uint16(port), true
}
