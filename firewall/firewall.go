// Package firewall writes bouncer's own nftables table, inet bouncer: the
// protected addresses, the bans, the blocklists and the logging of connections
// to closed ports. It never touches any other table (UFW's, Docker's).
package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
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
	// Off: ports of services with bouncer off. Connections to them are
	// accepted before the bans, the blocklists and country blocking; with
	// OffLog, those they would have dropped are logged to that NFLOG group
	// first (prefix "bouncer-wb <ban|l<ID>|country>")
	Off                 []PortRange
	OffLog              uint16
	ScanRate, ScanBurst int // scan log limit per source and minute; 0: 10 and 20
	// BanCounters: the ban sets count packets per element, and what country
	// blocking stops is counted per address (Table sets it, unless the kernel
	// refused it once)
	BanCounters bool
}

// Compact sorts networks and drops those inside another one of the list.
func Compact(ps []netip.Prefix) []netip.Prefix {
	s := make([]netip.Prefix, 0, len(ps))
	for _, p := range ps {
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() { // ::ffff:a.b.c.d/n is a.b.c.d/(n-96)
			if p.Bits() < 96 {
				continue // not an IPv4 network
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		s = append(s, p.Masked())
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
	count := ""
	if s.BanCounters {
		count = " counter;" // packets per ban
	}
	set("ban4", "ipv4_addr", count+elements(b4))
	set("ban6", "ipv6_addr", count+elements(b6))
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
	tries := country && s.BanCounters
	if tries {
		// counted before the drop, in rules of their own: when a set is full, its
		// rule ends there, and the drop must not. IPv6 per /48.
		b.WriteString("\tset tried4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1d; counter; }\n")
		b.WriteString("\tset tried6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1d; counter; }\n")
		b.WriteString("\tchain blocked {\n\t\tupdate @tried4 { ip saddr }\n\t\tupdate @tried6 { ip6 saddr and ffff:ffff:ffff:: }\n\t\tdrop\n\t}\n")
	}
	for _, x := range []struct {
		name  string
		ports []PortRange
	}{{"open", s.Open}, {"lx", s.ListsExempt}, {"cx", s.CountryExempt}, {"off", s.Off}} {
		for _, proto := range []string{"tcp", "udp"} {
			set(x.name+"_"+proto, "inet_service", elements(portSet(x.ports, proto)))
		}
	}
	off := len(s.Off) > 0
	if off && s.OffLog > 0 {
		b.WriteString("\tset wb4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
		b.WriteString("\tset wb6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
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
	if off {
		// what bouncer would have dropped: logged (at most 6 a minute per
		// address), then accepted with everything else to these ports
		wb := func(set4, set6, exempt, what string, outside bool) {
			if s.OffLog == 0 {
				return
			}
			op := ""
			if outside {
				op = "!= "
			}
			for _, f := range []struct{ fam, set, meter string }{{"ip", set4, "wb4"}, {"ip6", set6, "wb6"}} {
				for _, proto := range []string{"tcp", "udp"} {
					ex := ""
					if exempt != "" {
						ex = fmt.Sprintf(" %s dport != @%s_%s", proto, exempt, proto)
					}
					fmt.Fprintf(&b, "\t\tct state new %s saddr %s@%s meta l4proto %s %s dport @off_%s%s update @%s { %s saddr limit rate 6/minute burst 6 packets } log prefix \"bouncer-wb %s\" group %d\n",
						f.fam, op, f.set, proto, proto, proto, ex, f.meter, f.fam, what, s.OffLog)
				}
			}
		}
		wb("ban4", "ban6", "", "ban", false)
		for _, l := range s.Lists {
			wb(fmt.Sprintf("l%dv4", l.ID), fmt.Sprintf("l%dv6", l.ID), "lx", fmt.Sprintf("l%d", l.ID), false)
		}
		if country {
			wb("country4", "country6", "cx", "country", s.CountryAllow)
		}
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&b, "\t\tmeta l4proto %s %s dport @off_%s counter accept comment \"off\"\n", proto, proto, proto)
		}
	}
	b.WriteString("\t\tip saddr @ban4 counter drop comment \"ban\"\n")
	b.WriteString("\t\tip6 saddr @ban6 counter drop comment \"ban\"\n")
	// new connections from a set, except to the exempt ports; other protocols always
	drops := func(set4, set6, exempt, comment, verdict string, outside bool) {
		op := ""
		if outside {
			op = "!= "
		}
		for _, f := range []struct{ fam, set string }{{"ip", set4}, {"ip6", set6}} {
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&b, "\t\tct state new %s saddr %s@%s meta l4proto %s %s dport != @%s_%s counter %s comment %q\n",
					f.fam, op, f.set, proto, proto, exempt, proto, verdict, comment)
			}
			fmt.Fprintf(&b, "\t\tct state new %s saddr %s@%s meta l4proto != { tcp, udp } counter %s comment %q\n", f.fam, op, f.set, verdict, comment)
		}
	}
	for _, l := range s.Lists {
		drops(fmt.Sprintf("l%dv4", l.ID), fmt.Sprintf("l%dv6", l.ID), "lx", fmt.Sprintf("l%d", l.ID), "drop", false)
	}
	if tries {
		drops("country4", "country6", "cx", "country", "goto blocked", s.CountryAllow)
	} else if country {
		drops("country4", "country6", "cx", "country", "drop", s.CountryAllow)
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

// NFT runs the nft command (needs CAP_NET_ADMIN). Each run has a time limit, so
// a hanging nft can't stop bouncer: a killed write changes nothing (nft -f is
// one transaction).
type NFT struct {
	Bin   string
	Limit time.Duration // overrides the limits below (tests)
}

const (
	writeLimit = 2 * time.Minute  // nft -f with the big sets
	readLimit  = 20 * time.Second // lists, deletes
)

func (n NFT) bin() string {
	if n.Bin != "" {
		return n.Bin
	}
	return "nft"
}

func (n NFT) run(stdin string, args ...string) ([]byte, error) {
	limit := readLimit
	if slices.Contains(args, "-f") {
		limit = writeLimit
	}
	if n.Limit > 0 {
		limit = n.Limit
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.bin(), args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("nft took longer than %v and was stopped", limit)
	}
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

// ListBans lists the two ban sets with their element counters, as one
// `nft -j` document.
func (n NFT) ListBans() ([]byte, error) { return n.listSets("ban4", "ban6") }

// ListTries lists the addresses country blocking stopped, the same way.
func (n NFT) ListTries() ([]byte, error) { return n.listSets("tried4", "tried6") }

func (n NFT) listSets(names ...string) ([]byte, error) {
	var all []json.RawMessage
	for _, set := range names {
		out, err := n.run("", "-j", "list", "set", "inet", "bouncer", set)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Nftables []json.RawMessage `json:"nftables"`
		}
		if err := json.Unmarshal(out, &doc); err != nil {
			return nil, err
		}
		all = append(all, doc.Nftables...)
	}
	return json.Marshal(map[string]any{"nftables": all})
}

// banLister: a Runner that can list the ban sets (NFT); others are asked
// ListJSON (tests).
type banLister interface{ ListBans() ([]byte, error) }

func (t *Table) listBans() ([]byte, error) {
	if l, ok := t.R.(banLister); ok {
		return l.ListBans()
	}
	return t.R.ListJSON()
}

// triesLister is the same for the tries country blocking stopped.
type triesLister interface{ ListTries() ([]byte, error) }

func (t *Table) listTries() ([]byte, error) {
	if l, ok := t.R.(triesLister); ok {
		return l.ListTries()
	}
	return t.R.ListJSON()
}

// ListTable lists one table (read only), such as UFW's ip filter.
func (n NFT) ListTable(family, name string) ([]byte, error) {
	return n.run("", "list", "table", family, name)
}

func (n NFT) Delete() error {
	_, err := n.run("", "delete", "table", "inet", "bouncer")
	if err != nil && strings.Contains(err.Error(), noTable) {
		return nil
	}
	return err
}

func (n NFT) ListNAT() ([][]byte, error) {
	var out [][]byte
	for _, fam := range []string{"ip", "ip6"} {
		js, err := n.run("", "-j", "list", "table", fam, "nat")
		if err != nil {
			if strings.Contains(err.Error(), noTable) {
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
	// OnResetHits gets the ban sets' element counts of that table.
	OnResetHits func([]BanHit)
	// OnResetTries gets that table's counts of what country blocking stopped.
	OnResetTries func([]BanHit)

	writes  sync.Mutex // one write at a time; held for seconds, so never needed to read what is below
	noCount time.Time  // the table was refused with counters per ban element: written without until then (writes)

	mu      sync.Mutex // guards what is below, for a moment only
	writing bool       // the whole table is being written
	counted Counters   // the counters read last
	errMsg  string
	errAt   int64
	applied int64
	removed bool // deleted by Remove, not written since
}

// countAgain: an older kernel refuses the counters every time, another error
// passes. This long after a refusal they are tried again.
const countAgain = time.Hour

// Apply checks the script, then writes it. On failure the old table stays.
func (t *Table) Apply(s Spec) error {
	t.writes.Lock()
	defer t.writes.Unlock()
	t.set(func() { t.writing = true })
	defer t.set(func() { t.writing = false })
	s.BanCounters = time.Now().After(t.noCount)
	script := Script(s)
	// one transaction: a bad script is refused as a whole and the old table stays,
	// so there is no separate check run (it doubled the time of every write)
	var old Counters
	var oldHits, oldTries []BanHit
	if js, lerr := t.R.ListJSON(); lerr == nil {
		old, _ = ParseCounters(js)
	}
	if js, lerr := t.listBans(); lerr == nil {
		oldHits, _ = ParseBanHits(js)
	}
	if t.OnResetTries != nil {
		oldTries, _ = t.Tries()
	}
	err := t.R.Apply(script)
	if err != nil && s.BanCounters { // an older kernel: the table without counters per ban
		s.BanCounters = false
		if err2 := t.R.Apply(Script(s)); err2 == nil {
			if t.Log != nil {
				t.Log.Warn("the firewall refused to count packets per ban; the table is written without for an hour", "err", err)
			}
			t.noCount, err = time.Now().Add(countAgain), nil
		}
	}
	if err == nil { // the new table counts from 0
		t.set(func() { t.writing, t.counted = false, nil })
	}
	if err == nil && t.OnReset != nil && len(old) > 0 {
		t.OnReset(old)
	}
	if err == nil && t.OnResetHits != nil && len(oldHits) > 0 {
		t.OnResetHits(oldHits)
	}
	if err == nil && len(oldTries) > 0 {
		t.OnResetTries(oldTries)
	}
	now := time.Now().Unix()
	if err != nil {
		t.set(func() { t.errMsg, t.errAt = err.Error(), now })
		if t.Log != nil {
			t.Log.Error("firewall table not written", "err", err)
		}
		return err
	}
	t.set(func() { t.errMsg, t.errAt, t.applied, t.removed, t.counted = "", 0, now, false, nil })
	return nil
}

func (t *Table) set(f func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	f()
}

// Remove deletes the table: nothing is dropped or logged until the next Apply.
func (t *Table) Remove() error {
	t.writes.Lock()
	defer t.writes.Unlock()
	if err := t.R.Delete(); err != nil {
		t.set(func() { t.errMsg, t.errAt = err.Error(), time.Now().Unix() })
		return err
	}
	t.set(func() { t.errMsg, t.errAt, t.applied, t.removed, t.counted = "", 0, 0, true, nil })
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

// noTable: what nft says when the table isn't there.
const noTable = "No such file or directory"

// Gone reports whether the table written last isn't there any more: another
// program deleted it, such as a restart of the nftables service. An nft that
// fails in another way says nothing about it.
func (t *Table) Gone() bool {
	there := func() (int64, bool) {
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.applied, t.applied > 0 && !t.removed
	}
	at, ok := there()
	if !ok {
		return false
	}
	_, err := t.R.ListJSON() // without the lock: it can take a while
	if err == nil || !strings.Contains(err.Error(), noTable) {
		return false
	}
	now, ok := there() // bouncer may have removed or written it meanwhile
	return ok && now == at
}

// Applied returns when the table was last written.
func (t *Table) Applied() int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.applied
}

// Counters returns the live counters of the current table; while it is being
// written, when nft would have to wait, those read last.
func (t *Table) Counters() (Counters, error) {
	t.mu.Lock()
	writing, last := t.writing, t.counted
	t.mu.Unlock()
	if writing && last != nil {
		return maps.Clone(last), nil
	}
	js, err := t.R.ListJSON()
	if err != nil {
		return nil, err
	}
	c, err := ParseCounters(js)
	if err == nil {
		t.set(func() {
			if !t.writing { // else maybe those of a table on its way out
				t.counted = maps.Clone(c)
			}
		})
	}
	return c, err
}

// AddBans puts new bans into the live ban sets at once, without writing the
// whole table (which takes seconds with large blocklists or country sets).
func (t *Table) AddBans(ps []netip.Prefix) error { return t.ChangeBans(ps, nil) }

// ChangeBans adds and removes bans in the live sets in one transaction,
// removals first, so a range that replaces addresses inside it keeps them
// dropped. It fails when an element to remove isn't there: write the whole
// table then.
func (t *Table) ChangeBans(add, del []netip.Prefix) error {
	t.writes.Lock()
	defer t.writes.Unlock()
	if t.Applied() == 0 || t.Removed() {
		return fmt.Errorf("no table written yet")
	}
	var b strings.Builder
	line := func(verb, set string, ps []netip.Prefix) {
		if len(ps) > 0 {
			fmt.Fprintf(&b, "%s element inet bouncer %s%s\n", verb, set, strings.TrimPrefix(elements(ps), " elements ="))
		}
	}
	d4, d6 := split(del)
	a4, a6 := split(add)
	line("delete", "ban4", d4)
	line("delete", "ban6", d6)
	line("add", "ban4", a4)
	line("add", "ban6", a6)
	if b.Len() == 0 {
		return nil
	}
	return t.R.Apply(b.String())
}

// BanChanges returns what turns the bans old into new, both compacted as the
// table holds them.
func BanChanges(old, new []netip.Prefix) (add, del []netip.Prefix) {
	o, n := Compact(old), Compact(new)
	in := func(ps []netip.Prefix) map[netip.Prefix]bool {
		m := make(map[netip.Prefix]bool, len(ps))
		for _, p := range ps {
			m[p] = true
		}
		return m
	}
	om, nm := in(o), in(n)
	for _, p := range n {
		if !om[p] {
			add = append(add, p)
		}
	}
	for _, p := range o {
		if !nm[p] {
			del = append(del, p)
		}
	}
	return add, del
}

// BanHit is the packet count of one element of the ban sets: an address, a
// network, or a range that auto-merge made of neighbouring bans.
type BanHit struct {
	From, To netip.Addr
	Packets  uint64
}

// ParseBanHits reads the element counters of the ban sets from
// `nft -j list table inet bouncer`.
func ParseBanHits(js []byte) ([]BanHit, error) { return parseHits(js, "ban4", "ban6") }

func parseHits(js []byte, names ...string) ([]BanHit, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		return nil, err
	}
	var out []BanHit
	for _, item := range doc.Nftables {
		raw, ok := item["set"]
		if !ok {
			continue
		}
		var set struct {
			Name string `json:"name"`
			Elem []struct {
				Elem struct {
					Val     json.RawMessage `json:"val"`
					Counter *struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"elem"`
			} `json:"elem"`
		}
		if json.Unmarshal(raw, &set) != nil || !slices.Contains(names, set.Name) {
			continue
		}
		for _, e := range set.Elem {
			if e.Elem.Counter == nil {
				continue
			}
			from, to, ok := elemRange(e.Elem.Val)
			if ok {
				out = append(out, BanHit{From: from, To: to, Packets: e.Elem.Counter.Packets})
			}
		}
	}
	return out, nil
}

// elemRange reads a set element's value: "a", {"prefix": {"addr", "len"}} or
// {"range": [a, b]}.
func elemRange(raw json.RawMessage) (netip.Addr, netip.Addr, bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		a, err := netip.ParseAddr(s)
		return a, a, err == nil
	}
	var v struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Range []string `json:"range"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return netip.Addr{}, netip.Addr{}, false
	}
	if v.Prefix != nil {
		a, err := netip.ParseAddr(v.Prefix.Addr)
		if err != nil {
			return netip.Addr{}, netip.Addr{}, false
		}
		p, err := a.Prefix(v.Prefix.Len)
		if err != nil {
			return netip.Addr{}, netip.Addr{}, false
		}
		return p.Addr(), lastAddr(p), true
	}
	if len(v.Range) == 2 {
		a, err1 := netip.ParseAddr(v.Range[0])
		b, err2 := netip.ParseAddr(v.Range[1])
		return a, b, err1 == nil && err2 == nil
	}
	return netip.Addr{}, netip.Addr{}, false
}

// lastAddr is the last address of a network.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// BanHits returns the live element counters of the ban sets.
func (t *Table) BanHits() ([]BanHit, error) {
	js, err := t.listBans()
	if err != nil {
		return nil, err
	}
	return ParseBanHits(js)
}

// Tries returns how often country blocking stopped each address since the table
// was written (IPv6: each /48).
func (t *Table) Tries() ([]BanHit, error) {
	js, err := t.listTries()
	if err != nil {
		return nil, err
	}
	return parseHits(js, "tried4", "tried6")
}
