package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

var never = []struct {
	pfx netip.Prefix
	why string
}{
	{netip.MustParsePrefix("10.0.0.0/8"), "private network"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private network"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private network"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("100.64.0.0/10"), "carrier-grade NAT / Tailscale range"},
	{netip.MustParsePrefix("169.254.0.0/16"), "link-local"},
	{netip.MustParsePrefix("::1/128"), "loopback"},
	{netip.MustParsePrefix("fc00::/7"), "private network"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
}

// NeverRanges returns the fixed ranges that are never banned.
func NeverRanges() []netip.Prefix {
	out := make([]netip.Prefix, len(never))
	for i, n := range never {
		out[i] = n.pfx
	}
	return out
}

var (
	protMu sync.RWMutex
	extra  []netip.Prefix                    // the PROTECT setting's addresses
	home   func(netip.Prefix) (string, bool) // the home connection, by host name
)

// SetProtected replaces the address part of the PROTECT setting.
func SetProtected(entries []string) error {
	var out []netip.Prefix
	for _, e := range entries {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		p, err := ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("PROTECT: %q is not an IP address or network", e)
		}
		out = append(out, p)
	}
	protMu.Lock()
	extra = out
	protMu.Unlock()
	return nil
}

// Protect returns the PROTECT addresses and networks.
func Protect() []netip.Prefix {
	protMu.RLock()
	defer protMu.RUnlock()
	return append([]netip.Prefix(nil), extra...)
}

// SetHome sets the check for the home connection (home.Resolver.Covers); nil: none.
func SetHome(f func(netip.Prefix) (string, bool)) {
	protMu.Lock()
	home = f
	protMu.Unlock()
}

// Protected reports why a network may never be banned.
func Protected(network string, allow []string) (string, bool) {
	p, err := ParsePrefix(network)
	if err != nil {
		return "", false
	}
	for _, n := range never {
		if n.pfx.Overlaps(p) {
			return n.why + " (" + n.pfx.String() + ")", true
		}
	}
	protMu.RLock()
	h := home
	for _, x := range extra {
		if x.Overlaps(p) {
			protMu.RUnlock()
			return "protected by the PROTECT setting (" + x.String() + ")", true
		}
	}
	protMu.RUnlock()
	if h != nil {
		if name, ok := h(p); ok {
			return "home connection (" + name + ")", true
		}
	}
	for _, a := range allow {
		ap, err := ParsePrefix(a)
		if err == nil && ap.Overlaps(p) {
			return "on the allowlist (" + ap.String() + ")", true
		}
	}
	return "", false
}

// ParsePrefix accepts an IP or CIDR and returns the masked prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, err
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), nil
}

// Normalize turns user input into a masked CIDR string.
func Normalize(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}
	p, err := ParsePrefix(s)
	if err != nil {
		return "", fmt.Errorf("%q is not an IP address or network (CIDR)", s)
	}
	if p.Addr().Is4() && p.Bits() < 16 {
		return "", fmt.Errorf("%s is too wide: IPv4 networks must be /16 or smaller", p)
	}
	if p.Addr().Is6() && p.Bits() < 48 {
		return "", fmt.Errorf("%s is too wide: IPv6 networks must be /48 or smaller", p)
	}
	return p.String(), nil
}
