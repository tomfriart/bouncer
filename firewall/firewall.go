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

// Spec is everything the table holds.
type Spec struct {
	Allow            []netip.Prefix // never dropped, never logged; accepted first
	Bans             []netip.Prefix // every packet dropped
	Lists            []List         // new connections dropped
	OpenTCP, OpenUDP []uint16       // ports that are open: connections to them are not scans
	LogGroup         uint16         // NFLOG group for connections to closed ports; 0 = off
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

func ports(ps []uint16) []uint16 {
	s := append([]uint16(nil), ps...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	var out []uint16
	for i, p := range s {
		if i == 0 || p != s[i-1] {
			out = append(out, p)
		}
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
	if s.LogGroup > 0 {
		b.WriteString("\tset scan4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
		b.WriteString("\tset scan6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 2m; }\n")
		fmt.Fprintf(&b, "\tset open_tcp { type inet_service;%s }\n", elements(ports(s.OpenTCP)))
		fmt.Fprintf(&b, "\tset open_udp { type inet_service;%s }\n", elements(ports(s.OpenUDP)))
	}
	// mangle priority: before Docker's DNAT, so published ports are covered too
	b.WriteString("\tchain pre {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n")
	b.WriteString("\t\tip saddr @allow4 counter accept comment \"allow\"\n")
	b.WriteString("\t\tip6 saddr @allow6 counter accept comment \"allow\"\n")
	b.WriteString("\t\tip saddr @ban4 counter drop comment \"ban\"\n")
	b.WriteString("\t\tip6 saddr @ban6 counter drop comment \"ban\"\n")
	for _, l := range s.Lists {
		fmt.Fprintf(&b, "\t\tct state new ip saddr @l%dv4 counter drop comment \"l%d\"\n", l.ID, l.ID)
		fmt.Fprintf(&b, "\t\tct state new ip6 saddr @l%dv6 counter drop comment \"l%d\"\n", l.ID, l.ID)
	}
	if s.LogGroup > 0 {
		// log (never drop: UFW decides) new connections to this host's closed ports,
		// at most 10 a minute per source
		for _, p := range []struct{ proto, set string }{{"tcp", "open_tcp"}, {"udp", "open_udp"}} {
			for _, f := range []struct{ fam, set string }{{"ip", "scan4"}, {"ip6", "scan6"}} {
				fmt.Fprintf(&b, "\t\tmeta nfproto %s ct state new fib daddr type local %s dport != @%s update @%s { %s saddr limit rate 10/minute burst 20 packets } counter log group %d comment \"scan\"\n",
					map[string]string{"ip": "ipv4", "ip6": "ipv6"}[f.fam], p.proto, p.set, f.set, f.fam, s.LogGroup)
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
	return n.run("", "-j", "list", "table", "inet", "bouncer")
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
}

// Apply checks the script, then writes it. On failure the old table stays.
func (t *Table) Apply(s Spec) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	script := Script(s)
	err := t.R.Check(script)
	if err == nil {
		var old Counters
		if js, lerr := t.R.ListJSON(); lerr == nil {
			old, _ = ParseCounters(js)
		}
		if err = t.R.Apply(script); err == nil && t.OnReset != nil && len(old) > 0 {
			t.OnReset(old)
		}
	}
	now := time.Now().Unix()
	if err != nil {
		t.errMsg, t.errAt = err.Error(), now
		if t.Log != nil {
			t.Log.Error("firewall table not written", "err", err)
		}
		return err
	}
	t.errMsg, t.errAt, t.applied = "", 0, now
	return nil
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
