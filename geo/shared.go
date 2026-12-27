package geo

import (
	"net/netip"
	"strings"
)

// sharedNets are the networks people browse through with an app or a setting on
// their phone: iCloud Private Relay (at Cloudflare, Akamai and Fastly) and
// Cloudflare WARP. An address there is many people's at the same time, and
// someone else's minutes later. From the lists Apple and Cloudflare publish
// (mask-api.icloud.com/egress-ip-ranges.csv, api.cloudflare.com/warp-egress-ip-ranges.csv);
// the servers of the same companies are in other blocks.
var sharedNets = prefixes(
	"104.28.0.0/16", "104.30.128.0/18", // Cloudflare: both
	"172.224.224.0/19", "172.225.0.0/16", "172.226.0.0/16", // Akamai
	"140.248.0.0/18", "146.75.128.0/17", // Fastly
	"2606:54c0::/30", "2a09:bac0::/29", "2a02:26f7::/32", "2a04:4e41::/32",
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsShared says whether an address (or a network, by its first one) is on a
// network that many people browse through.
func IsShared(ip string) bool {
	a, err := netip.ParseAddr(strings.SplitN(ip, "/", 2)[0])
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, p := range sharedNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
