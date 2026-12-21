// Package spf reads the networks a mail provider sends from, out of its SPF
// records in DNS (ip4:, ip6:, include:, redirect=). Mechanisms that need more
// than the record itself (a, mx, ptr, exists) are skipped.
package spf

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// Lookup returns the TXT records of a name.
type Lookup func(ctx context.Context, name string) ([]string, error)

// SystemLookup uses the system resolver.
func SystemLookup(ctx context.Context, name string) ([]string, error) {
	return net.DefaultResolver.LookupTXT(ctx, name)
}

// maxLookups bounds the records followed for one provider (RFC 7208 allows 10
// per check; providers nest a little deeper across their own records).
const maxLookups = 20

// Widest networks accepted: anything wider is refused, so a broken or hostile
// record can't allowlist a big part of the internet.
const (
	minBits4 = 12
	minBits6 = 28
)

// Caps on one provider's whole answer: the biggest real one (Microsoft) is
// about 460,000 IPv4 addresses in 11 networks. Past these the answer is refused,
// so many narrow networks can't add up to a big part of the internet.
const (
	maxAddrs4   = 1 << 21
	maxNetworks = 200
)

// Networks follows domain's SPF record and returns the networks it allows,
// sorted (IPv4 first). An error when no network was found or the record goes
// past maxLookups.
func Networks(ctx context.Context, domain string, look Lookup) ([]netip.Prefix, error) {
	seen := map[string]bool{}
	set := map[netip.Prefix]bool{}
	lookups := 0
	var walk func(name string) error
	walk = func(name string) error {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if seen[name] {
			return nil // a loop
		}
		seen[name] = true
		if lookups++; lookups > maxLookups {
			return fmt.Errorf("%s: more than %d records to follow", domain, maxLookups)
		}
		txts, err := look(ctx, name)
		if err != nil {
			return fmt.Errorf("looking up %s: %w", name, err)
		}
		var rec string
		for _, t := range txts {
			if f := strings.Fields(t); len(f) > 0 && strings.EqualFold(f[0], "v=spf1") {
				rec = t
				break
			}
		}
		if rec == "" {
			return fmt.Errorf("%s has no SPF record", name)
		}
		var redirect string
		for _, term := range strings.Fields(rec)[1:] {
			mech := strings.TrimLeft(strings.ToLower(term), "+")
			switch {
			case strings.HasPrefix(mech, "ip4:"), strings.HasPrefix(mech, "ip6:"):
				if p, ok := network(mech[4:]); ok {
					set[p] = true
				}
			case strings.HasPrefix(mech, "include:"):
				if err := walk(mech[len("include:"):]); err != nil {
					return err
				}
			case strings.HasPrefix(mech, "redirect="):
				redirect = mech[len("redirect="):]
			}
		}
		if redirect != "" {
			return walk(redirect)
		}
		return nil
	}
	if err := walk(domain); err != nil {
		return nil, err
	}
	if len(set) == 0 {
		return nil, errors.New(domain + ": no networks in its SPF record")
	}
	if len(set) > maxNetworks {
		return nil, fmt.Errorf("%s: %d networks, more than %d: refused", domain, len(set), maxNetworks)
	}
	var addrs uint64
	for p := range set {
		if p.Addr().Is4() {
			addrs += 1 << (32 - p.Bits())
		}
	}
	if addrs > maxAddrs4 {
		return nil, fmt.Errorf("%s: %d IPv4 addresses, more than %d: refused", domain, addrs, maxAddrs4)
	}
	out := make([]netip.Prefix, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr().Is4() != out[j].Addr().Is4() {
			return out[i].Addr().Is4()
		}
		if c := out[i].Addr().Compare(out[j].Addr()); c != 0 {
			return c < 0
		}
		return out[i].Bits() < out[j].Bits()
	})
	return out, nil
}

// network reads an ip4:/ip6: value; a bare address is one host. Too wide: refused.
func network(s string) (netip.Prefix, bool) {
	var p netip.Prefix
	var err error
	if strings.Contains(s, "/") {
		p, err = netip.ParsePrefix(s)
	} else {
		var a netip.Addr
		if a, err = netip.ParseAddr(s); err == nil {
			p = netip.PrefixFrom(a, a.BitLen())
		}
	}
	if err != nil {
		return netip.Prefix{}, false
	}
	p = p.Masked()
	if p.Addr().Is4In6() { // an IPv4 range written as IPv6: held to the IPv4 limit
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	if p.Addr().Is4() && p.Bits() < minBits4 || !p.Addr().Is4() && p.Bits() < minBits6 {
		return netip.Prefix{}, false
	}
	return p, true
}
