package detect

import (
	"net/netip"
	"sort"
)

// PrefixSet answers "does this network touch one of these" with a binary
// search: a blocklist has tens of thousands of entries, the protected side
// (allowlist, mail providers) can have thousands.
type PrefixSet struct{ v4, v6 []netip.Prefix } // sorted, none inside another: disjoint

// NewPrefixSet builds the set; overlapping and nested networks are fine.
func NewPrefixSet(ps []netip.Prefix) PrefixSet {
	var s PrefixSet
	for _, p := range compact(ps) {
		if p.Addr().Is4() {
			s.v4 = append(s.v4, p)
		} else {
			s.v6 = append(s.v6, p)
		}
	}
	return s
}

// compact sorts networks and drops those inside another one.
func compact(ps []netip.Prefix) []netip.Prefix {
	s := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		s = append(s, netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked())
	}
	sort.Slice(s, func(i, j int) bool {
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range s {
		if n := len(out); n > 0 && out[n-1].Addr().BitLen() == p.Addr().BitLen() && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// lastAddr is the highest address in p.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Overlaps reports whether p shares an address with a network of the set.
func (s PrefixSet) Overlaps(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	list := s.v6
	if p.Addr().Is4() {
		list = s.v4
	}
	lo, hi := p.Addr(), lastAddr(p)
	// the first network that ends at or after lo; disjoint and sorted, so
	// their ends are sorted too
	i := sort.Search(len(list), func(i int) bool { return lastAddr(list[i]).Compare(lo) >= 0 })
	return i < len(list) && list[i].Addr().Compare(hi) <= 0
}

// Key is the same for sets holding the same addresses (a cache key).
func (s PrefixSet) Key() string {
	b := make([]byte, 0, 20*(len(s.v4)+len(s.v6)))
	for _, p := range append(append([]netip.Prefix{}, s.v4...), s.v6...) {
		b = p.AppendTo(b)
		b = append(b, ',')
	}
	return string(b)
}
