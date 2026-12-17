// Package firewall writes bouncer's own nftables table, inet bouncer: the
// protected addresses, the bans, the blocklists and the logging of connections
// to closed ports. It never touches any other table (UFW's, Docker's).
package firewall

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// List is one blocklist's networks.
type List struct {
	ID     int64
	V4, V6 []netip.Prefix
}

// PortRange is one port (From == To) or a range.
type PortRange struct {
	Proto    string // tcp | udp
	From, To uint16
}

func (p PortRange) String() string {
	if p.From == p.To {
		return strconv.Itoa(int(p.From))
	}
	return fmt.Sprintf("%d-%d", p.From, p.To)
}

// Spec is everything the table holds.
type Spec struct {
	Allow   []netip.Prefix // never dropped, never logged; accepted first
	Bans    []netip.Prefix // every packet dropped
	Lists   []List         // new connections dropped, except to ListsExempt ports
	Country List           // new connections dropped, except to CountryExempt ports; ID unused; empty: off
	// CountryAllow: Country holds the allowed countries; new connections from
	// everywhere else are dropped (same exempt ports). Empty Country: no rule.
	CountryAllow bool
	// Open: service ports, connections to them are not scans
	Open, ListsExempt, CountryExempt []PortRange
	LogGroup                         uint16 // NFLOG group for connections to closed ports; 0 = off
	ScanRate, ScanBurst              int    // scan log limit per source and minute; 0: 10 and 20
}

// Compact sorts networks and drops those inside another one of the list.
func Compact(ps []netip.Prefix) []netip.Prefix {
	s := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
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

func split(ps []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range Compact(ps) {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else {
			v6 = append(v6, p)
		}
	}
	return
}

func elements[T any](xs []T) string {
	if len(xs) == 0 {
		return ""
	}
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = fmt.Sprint(x)
	}
	return " elements = { " + strings.Join(s, ", ") + " }"
}

// portSet returns the ports of one protocol, sorted, with overlapping and
// touching ranges merged.
func portSet(ps []PortRange, proto string) []PortRange {
	var s []PortRange
	for _, p := range ps {
		if p.Proto == proto && p.From > 0 && p.From <= p.To {
			s = append(s, p)
		}
	}
	sort.Slice(s, func(i, j int) bool { return s[i].From < s[j].From })
	var out []PortRange
	for _, p := range s {
		if n := len(out); n > 0 && int(p.From) <= int(out[n-1].To)+1 {
			if p.To > out[n-1].To {
				out[n-1].To = p.To
			}
			continue
		}
		out = append(out, p)
	}
	return out
}

// Script returns an nft script that replaces table inet bouncer in one transaction.
func Script(s Spec) string {
	var b strings.Builder
	b.WriteString("table inet bouncer\ndelete table inet bouncer\ntable inet bouncer {\n")
	set := func(name, typ, elems string) {
		fmt.Fprintf(&b, "\tset %s { type %s; flags interval; auto-merge;%s }\n", name, typ, elems)
	}
	a4, a6 := split(s.Allow)
	set("allow4", "ipv4_addr", elements(a4))
	set("allow6", "ipv6_addr", elements(a6))
	b4, b6 := split(s.Bans)
	set("ban4", "ipv4_addr", elements(b4))
	set("ban6", "ipv6_addr", elements(b6))
	for _, l := range s.Lists {
		v4, _ := split(l.V4)
		_, v6 := split(l.V6)
		set(fmt.Sprintf("l%dv4", l.ID), "ipv4_addr", elements(v4))
		set(fmt.Sprintf("l%dv6", l.ID), "ipv6_addr", elements(v6))
	}
	country := len(s.Country.V4)+len(s.Country.V6) > 0
	if country {
		v4, _ := split(s.Country.V4)
		_, v6 := split(s.Country.V6)
		set("country4", "ipv4_addr", elements(v4))
		set("country6", "ipv6_addr", elements(v6))
	}
	for _, x := range []struct {
		name  string
		ports []PortRange
	}{{"open", s.Open}, {"lx", s.ListsExempt}, {"cx", s.CountryExempt}} {
		for _, proto := range []string{"tcp", "udp"} {
			set(x.name+"_"+proto, "inet_service", elements(portSet(x.ports, proto)))
		}
	}
	if s.LogGroup > 0 {
		b.WriteString("\tset scan4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
		b.WriteString("\tset scan6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
	}
	// mangle priority: before Docker's DNAT, so published ports are covered too
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString("\t\tfib saddr type local accept comment \"self\"\n") // the server's own addresses
	b.WriteString("\t\tip saddr @allow4 counter accept comment \"allow\"\n")
	b.WriteString("\t\tip6 saddr @allow6 counter accept comment \"allow\"\n")
	b.WriteString("\t\tip saddr @ban4 counter drop comment \"ban\"\n")
	b.WriteString("\t\tip6 saddr @ban6 counter drop comment \"ban\"\n")
	// new connections from a set, except to the exempt ports; other protocols always
	drops := func(set4, set6, exempt, comment string, outside bool) {
		op := ""
		if outside {
			op = "!= "
		}
		for _, f := range []struct{ fam, set string }{{"ip", set4}, {"ip6", set6}} {
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&b, "\t\tct state new %s saddr %s@%s meta l4proto %s %s dport != @%s_%s counter drop comment %q\n",
					f.fam, op, f.set, proto, proto, exempt, proto, comment)
			}
			fmt.Fprintf(&b, "\t\tct state new %s saddr %s@%s meta l4proto != { tcp, udp } counter drop comment %q\n", f.fam, op, f.set, comment)
		}
	}
	for _, l := range s.Lists {
		drops(fmt.Sprintf("l%dv4", l.ID), fmt.Sprintf("l%dv6", l.ID), "lx", fmt.Sprintf("l%d", l.ID), false)
	}
	if country {
		drops("country4", "country6", "cx", "country", s.CountryAllow)
	}
	if s.LogGroup > 0 {
		rate, burst := s.ScanRate, s.ScanBurst
		if rate <= 0 {
			rate = 10
		}
		if burst <= 0 {
			burst = 20
		}
		// log (never drop: UFW decides) new connections to this host's closed
		// ports, at most rate a minute per source
		for _, p := range []string{"tcp", "udp"} {
			for _, f := range []struct{ fam, set string }{{"ip", "scan4"}, {"ip6", "scan6"}} {
				fmt.Fprintf(&b, "\t\tmeta nfproto %s ct state new fib daddr type local %s dport != @open_%s update @%s { %s saddr limit rate %d/minute burst %d packets } counter log group %d comment \"scan\"\n",
					map[string]string{"ip": "ipv4", "ip6": "ipv6"}[f.fam], p, p, f.set, f.fam, rate, burst, s.LogGroup)
			}
		}
	}
	b.WriteString("\t}\n}\n")
	return b.String()
}

// Counters are packets per rule comment: "allow", "ban", "l<ID>", "scan".
type Counters map[string]uint64

// ParseCounters reads `nft -j list table inet bouncer`.
func ParseCounters(js []byte) (Counters, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, err
	}
	out := Counters{}
	for _, item := range doc.Nftables {
		raw, ok := item["rule"]
		if !ok {
			continue
		}
		var r struct {
			Comment string                       `json:"comment"`
			Expr    []map[string]json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(raw, &r) != nil || r.Comment == "" {
			continue
		}
		for _, e := range r.Expr {
			if c, ok := e["counter"]; ok {
				var cnt struct {
					Packets uint64 `json:"packets"`
				}
				json.Unmarshal(c, &cnt)
				out[r.Comment] += cnt.Packets
			}
		}
	}
	return out, nil
}

// ListID returns the blocklist id of a counter name "l<ID>".
func ListID(name string) (int64, bool) {
	if !strings.HasPrefix(name, "l") {
		return 0, false
	}
	id, err := strconv.ParseInt(name[1:], 10, 64)
	return id, err == nil
}

// Runner runs nft. Tests fake it.
type Runner interface {
	Check(script string) error
	Apply(script string) error
	ListJSON() ([]byte, error)
	// ListNAT lists `ip nat` and `ip6 nat` (read only); a table that doesn't exist is left out
	ListNAT() ([][]byte, error)
	// Delete removes the table inet bouncer; one that doesn't exist is no error
	Delete() error
}

// NFT runs the nft command (needs CAP_NET_ADMIN).
type NFT struct{ Bin string }

func (n NFT) bin() string {
	if n.Bin != "" {
		return n.Bin
	}
	return "nft"
}

func (n NFT) run(stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command(n.bin(), args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return nil, fmt.Errorf("%v: %s", err, msg)
	}
	return out, nil
}

func (n NFT) Check(s string) error { _, err := n.run(s, "-c", "-f", "-"); return err }
func (n NFT) Apply(s string) error { _, err := n.run(s, "-f", "-"); return err }
func (n NFT) ListJSON() ([]byte, error) {
	return n.run("", "-j", "list", "chain", "inet", "bouncer", "pre") // not the sets: thousands of entries
}

func (n NFT) Delete() error {
	_, err := n.run("", "delete", "table", "inet", "bouncer")
	if err != nil && strings.Contains(err.Error(), "No such file or directory") {
		return nil
	}
	return err
}

func (n NFT) ListNAT() ([][]byte, error) {
	var out [][]byte
	for _, fam := range []string{"ip", "ip6"} {
		js, err := n.run("", "-j", "list", "table", fam, "nat")
		if err != nil {
			if strings.Contains(err.Error(), "No such file or directory") {
				continue
			}
			return nil, err
		}
		out = append(out, js)
	}
	return out, nil
}

// Table keeps the kernel table in step with a Spec.
type Table struct {
	R   Runner
	Log *slog.Logger
	// OnReset gets the counters of the table about to be replaced (they restart at 0).
	OnReset func(Counters)

	mu      sync.Mutex
	errMsg  string
	errAt   int64
	applied int64
	removed bool // deleted by Remove, not written since
}

// Apply checks the script, then writes it. On failure the old table stays.
func (t *Table) Apply(s Spec) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	script := Script(s)
	// one transaction: a bad script is refused as a whole and the old table stays,
	// so there is no separate check run (it doubled the time of every write)
	var old Counters
	if js, lerr := t.R.ListJSON(); lerr == nil {
		old, _ = ParseCounters(js)
	}
	err := t.R.Apply(script)
	if err == nil && t.OnReset != nil && len(old) > 0 {
		t.OnReset(old)
	}
	now := time.Now().Unix()
	if err != nil {
		t.errMsg, t.errAt = err.Error(), now
		if t.Log != nil {
			t.Log.Error("firewall table not written", "err", err)
		}
		return err
	}
	t.errMsg, t.errAt, t.applied, t.removed = "", 0, now, false
	return nil
}

// Remove deletes the table: nothing is dropped or logged until the next Apply.
func (t *Table) Remove() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.R.Delete(); err != nil {
		t.errMsg, t.errAt = err.Error(), time.Now().Unix()
		return err
	}
	t.errMsg, t.errAt, t.applied, t.removed = "", 0, 0, true
	return nil
}

// Removed reports whether the table was deleted and not written since.
func (t *Table) Removed() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.removed
}

// LastError returns the error of the last write and when it happened ("" when it worked).
func (t *Table) LastError() (string, int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.errMsg, t.errAt
}

// Applied returns when the table was last written.
func (t *Table) Applied() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.applied
}

// Counters returns the live counters of the current table.
func (t *Table) Counters() (Counters, error) {
	js, err := t.R.ListJSON()
	if err != nil {
		return nil, err
	}
	return ParseCounters(js)
}

// AddBans puts new bans into the live ban sets at once, without writing the
// whole table (which takes seconds with large blocklists or country sets). The
// next full write still carries them; it stays the source of truth.
func (t *Table) AddBans(ps []netip.Prefix) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.applied == 0 {
		return fmt.Errorf("no table written yet")
	}
	v4, v6 := split(ps)
	var b strings.Builder
	if len(v4) > 0 {
		fmt.Fprintf(&b, "add element inet bouncer ban4%s\n", strings.TrimPrefix(elements(v4), " elements ="))
	}
	if len(v6) > 0 {
		fmt.Fprintf(&b, "add element inet bouncer ban6%s\n", strings.TrimPrefix(elements(v6), " elements ="))
	}
	if b.Len() == 0 {
		return nil
	}
	return t.R.Apply(b.String())
}
