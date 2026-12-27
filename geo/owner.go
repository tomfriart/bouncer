package geo

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"unicode"
)

// asnURL: db-ip's free network-owner (ASN) database of a month (yyyy-mm)
var asnURL = "https://download.db-ip.com/free/dbip-asn-lite-%s.mmdb.gz"

const asnFile = "asn.mmdb"

// OpenOwners loads DB-IP's network-owner database (CC-BY 4.0) like Open
// loads the country one. Owner returns "" until it is downloaded.
func OpenOwners(dir string, log *slog.Logger) *DB {
	d := &DB{dir: dir, log: log, file: asnFile, url: asnURL}
	d.load()
	go d.refreshLoop()
	return d
}

func (d *DB) what() string {
	if d.file == asnFile {
		return "network owner database"
	}
	return "country database"
}

// Owner returns who runs an address's network, shortened ("Google",
// "DigitalOcean"), or "" when unknown.
func (d *DB) Owner(ip string) string {
	if d == nil {
		return ""
	}
	a, err := netip.ParseAddr(strings.SplitN(ip, "/", 2)[0])
	if err != nil {
		return ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return ""
	}
	var rec struct {
		Org string `maxminddb:"autonomous_system_organization"`
	}
	if err := d.r.Lookup(a.Unmap()).Decode(&rec); err != nil {
		return ""
	}
	return shortOwner(rec.Org)
}

// legalForms end a company's name and say nothing about who it is.
var legalForms = []string{"llc", "inc", "inc.", "ltd", "ltd.", "limited", "corp", "corp.", "corporation", "co.", "gmbh", "ag", "sas", "sa", "s.a.", "sarl", "bv", "b.v.", "nv", "n.v.", "oy", "ab", "as", "a/s", "srl", "s.r.l.", "spa", "plc", "pte", "pty", "kft", "sp. z o.o.", "llp"}

// shortOwner drops a company name's legal form: "DigitalOcean, LLC" →
// "DigitalOcean".
func shortOwner(s string) string {
	s = strings.TrimSpace(s)
	for {
		i := strings.LastIndexAny(s, " ,")
		if i < 0 {
			return s
		}
		last := strings.ToLower(strings.TrimSpace(s[i+1:]))
		found := false
		for _, f := range legalForms {
			if last == f {
				found = true
				break
			}
		}
		if !found {
			return s
		}
		s = strings.TrimRight(strings.TrimSpace(s[:i]), ",")
	}
}

// hostingWords name hosting and cloud providers, and the scanning services
// that run on them. Matched anywhere in the owner's name, ignoring case.
var hostingWords = []string{"hosting", "cloud", "server", "datacenter", "data center", "vps", "colocation", "firstcolo", "cologix", "flexential",
	"zcolo", "hkcolo", "colocenter", "colo4jax", "whitelabelcolo",
	"google", "microsoft", "azure", "digitalocean", "ovh", "hetzner", "linode", "akamai", "vultr",
	"constant company", "choopa", "contabo", "alibaba", "aliyun", "tencent", "oracle", "ionos", "1&1", "scaleway",
	"online s.a.s", "leaseweb", "m247", "datacamp", "cdn77", "hostinger", "godaddy", "namecheap", "fastly",
	"techties", "techoff", "hostglobal", "hydra communications", "ip volume", "wiit", "maxko", "mevspace", "1337 services", "gsl networks",
	"hivelocity", "psychz", "quadranet", "colocrossing", "frantech", "buyvm", "netcup", "host europe",
	"worldstream", "serverius", "nforce", "pfcloud", "aeza", "stark industries", "ponynet", "kamatera", "upcloud",
	"gcore", "g-core", "huawei", "baidu", "ucloud", "kingsoft", "byteplus", "bytedance", "zenlayer", "censys",
	"shodan", "driftnet", "palo alto", "expanse", "stretchoid", "onyphe", "binaryedge", "recyber", "internet-measurement",
	"internet measurement", "selectel", "timeweb", "beget", "ovhcloud", "packet", "equinix", "flokinet", "cherry servers"}

// hostingNames count only as a word of their own: they are also in the names of
// internet providers for people (Colombia, NetCologne, Amazonia).
var hostingNames = []string{"colo", "amazon", "strato"}

// homeNames are internet providers for people with such a word in their name.
var homeNames = []string{"google fiber", "versatel", "amazon telecom"}

// IsHosting says whether a network owner (as Owner gives it) is a hosting or
// cloud provider: machines, not people. Unknown is not hosting.
func IsHosting(owner string) bool {
	o := strings.ToLower(owner)
	if o == "" {
		return false
	}
	has := func(w string) bool { return strings.Contains(o, w) }
	if slices.ContainsFunc(homeNames, has) {
		return false
	}
	words := strings.FieldsFunc(o, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	return slices.ContainsFunc(hostingWords, has) || slices.ContainsFunc(words, func(w string) bool { return slices.Contains(hostingNames, w) })
}
