package detect

import (
	"fmt"
	"net/netip"
	"regexp"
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

// EnvProtect returns the PROTECT setting's addresses and networks.
func EnvProtect() []netip.Prefix {
	protMu.RLock()
	defer protMu.RUnlock()
	return append([]netip.Prefix(nil), extra...)
}

// PageProtect returns the addresses and networks protected on the page.
func PageProtect() []netip.Prefix {
	protMu.RLock()
	defer protMu.RUnlock()
	return append([]netip.Prefix(nil), page...)
}

// Protect returns the protected addresses and networks: PROTECT, then the page's.
func Protect() []netip.Prefix {
	protMu.RLock()
	defer protMu.RUnlock()
	return append(append([]netip.Prefix(nil), extra...), page...)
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
			return "protected by the PROTECT setting (" + showPrefix(x) + ")", true
		}
	}
	for _, x := range page {
		if x.Overlaps(p) {
			protMu.RUnlock()
			return "protected on the page (" + showPrefix(x) + ")", true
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
			return "on the allowlist (" + showPrefix(ap) + ")", true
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
	q := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	if !q.IsValid() { // an IPv4-mapped IPv6 network such as ::ffff:0:0/96
		return netip.Prefix{}, fmt.Errorf("%s: write an IPv4 network as such, like 192.0.2.0/24", s)
	}
	return q, nil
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

// Household is a network as a ban by hand takes it: one IPv6 address is its
// /64, as with the rules. A connection has the whole of it, and moves on to its
// next address.
func Household(network string) string {
	if p, err := ParsePrefix(network); err == nil && p.IsSingleIP() && p.Addr().Is6() {
		return Key(p.Addr()).String()
	}
	return network
}

var (
	page    []netip.Prefix // protected addresses added on the page
	hostRe  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	looksIP = func(e string) bool {
		return strings.ContainsAny(e, ":/") || (e != "" && e[0] >= '0' && e[0] <= '9' && strings.Count(e, ".") == 3)
	}
)

// SplitProtect separates protected entries into addresses or networks and host
// names (resolved again every few minutes, e.g. a home connection's dynamic DNS
// name). Empty entries are skipped.
func SplitProtect(entries []string) (nets, hosts []string, err error) {
	for _, e := range entries {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		if looksIP(e) {
			if _, err := ParsePrefix(e); err != nil {
				return nil, nil, fmt.Errorf("protect: %q: %w", e, err)
			}
			nets = append(nets, e)
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(e), ".")
		if !hostRe.MatchString(h) {
			return nil, nil, fmt.Errorf("protect: %q is not an address, a network or a host name", e)
		}
		hosts = append(hosts, h)
	}
	return nets, hosts, nil
}

// SetExtraProtected replaces the addresses and networks protected on the page.
func SetExtraProtected(entries []string) error {
	var out []netip.Prefix
	for _, e := range entries {
		if e = strings.TrimSpace(e); e == "" {
			continue
		}
		p, err := ParsePrefix(e)
		if err != nil {
			return fmt.Errorf("protect: %q is not an IP address or network", e)
		}
		out = append(out, p)
	}
	protMu.Lock()
	page = out
	protMu.Unlock()
	return nil
}

// showPrefix writes one address as itself and a range with its size.
func showPrefix(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}
