package firewall

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func pfx(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

var full = Spec{
	Allow:         pfx("192.168.0.0/16", "2001:db8:1::/64"),
	Bans:          pfx("203.0.113.5/32", "2001:db8:2::/64"),
	Lists:         []List{{ID: 3, V4: pfx("198.51.100.0/24"), V6: pfx("2001:db8:3::/48")}},
	Open:          []PortRange{{"tcp", 22, 22}, {"tcp", 443, 443}, {"udp", 51820, 51820}, {"tcp", 8000, 8010}},
	Country:       List{V4: pfx("192.0.2.0/24"), V6: pfx("2001:db8:4::/48")},
	CountryExempt: []PortRange{{"tcp", 25, 25}},
	ListsExempt:   []PortRange{{"udp", 51820, 51820}},
	LogGroup:      7,
}

func TestScriptOrder(t *testing.T) {
	s := Script(full)
	order := []string{`comment "allow"`, `comment "ban"`, `comment "l3"`, `comment "scan"`}
	last := -1
	for _, o := range order {
		i := strings.Index(s, o)
		if i < 0 || i < last {
			t.Fatalf("%s missing or out of order in\n%s", o, s)
		}
		last = i
	}
	if !strings.HasPrefix(s, "table inet bouncer\ndelete table inet bouncer\n") {
		t.Fatalf("script does not replace the table:\n%s", s)
	}
	if !strings.Contains(s, "hook prerouting priority mangle") {
		t.Fatal("wrong hook")
	}
	for _, want := range []string{"203.0.113.5", "2001:db8:2::/64", "198.51.100.0/24", "22, 443", "51820", "log group 7"} {
		if !strings.Contains(s, want) {
			t.Fatalf("%q missing in\n%s", want, s)
		}
	}
}

func TestBanDropsAllNotOnlyNew(t *testing.T) {
	for _, l := range strings.Split(Script(full), "\n") {
		if strings.Contains(l, `comment "ban"`) && strings.Contains(l, "ct state") {
			t.Fatalf("ban rule limited to new connections: %s", l)
		}
	}
}

func TestScriptEmptySets(t *testing.T) {
	s := Script(Spec{LogGroup: 7})
	if strings.Contains(s, "elements = {  }") || strings.Contains(s, "elements = { }") {
		t.Fatalf("empty elements clause:\n%s", s)
	}
	if !strings.Contains(s, "set ban4") || !strings.Contains(s, `comment "ban"`) {
		t.Fatalf("empty ban set must still exist:\n%s", s)
	}
}

func TestScriptNoLogGroup(t *testing.T) {
	s := Script(Spec{Bans: pfx("203.0.113.5/32")})
	if strings.Contains(s, "scan") || strings.Contains(s, "log group") {
		t.Fatalf("scan logging without a group:\n%s", s)
	}
}

func TestScriptSyntax(t *testing.T) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft not installed")
	}
	allow := full
	allow.CountryAllow = true
	offAllow := withOff
	offAllow.CountryAllow = true
	counted := full
	counted.BanCounters = true
	for _, sp := range []Spec{full, allow, withOff, offAllow, counted} {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(Script(sp))
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), "Operation not permitted") {
				t.Skip("no CAP_NET_ADMIN for nft -c: " + string(out))
			}
			t.Fatalf("nft -c: %v\n%s\n%s", err, out, Script(sp))
		}
	}
}

type fakeRunner struct {
	refuse             string // Apply fails for scripts holding this
	tries              int
	deleted            int
	checkErr, applyErr error
	applied            []string
	json               string
}

func (f *fakeRunner) Check(s string) error { return f.checkErr }
func (f *fakeRunner) Apply(s string) error {
	f.tries++
	if f.refuse != "" && strings.Contains(s, f.refuse) {
		return errors.New("Error: Could not process rule: Operation not supported")
	}
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, s)
	return nil
}
func (f *fakeRunner) Delete() error              { f.deleted++; return nil }
func (f *fakeRunner) ListJSON() ([]byte, error)  { return []byte(f.json), nil }
func (f *fakeRunner) ListNAT() ([][]byte, error) { return nil, nil }

// One transaction: nft refuses a bad script as a whole and the old table stays, so
// there is no separate check run (it doubled the time of every write).
func TestApplyFails(t *testing.T) {
	r := &fakeRunner{applyErr: errors.New("syntax error"), checkErr: errors.New("check must not run")}
	tb := &Table{R: r}
	if err := tb.Apply(full); err == nil || !strings.Contains(err.Error(), "syntax error") {
		t.Fatalf("got %v", err)
	}
	if msg, at := tb.LastError(); !strings.Contains(msg, "syntax error") || at == 0 {
		t.Fatalf("LastError = %q %d", msg, at)
	}
	r.applyErr, r.checkErr = nil, nil
	if err := tb.Apply(full); err != nil {
		t.Fatal(err)
	}
	if msg, _ := tb.LastError(); msg != "" {
		t.Fatalf("error not cleared: %q", msg)
	}
}

const sampleJSON = `{"nftables":[{"metainfo":{}},{"rule":{"family":"inet","table":"bouncer","chain":"pre","comment":"ban","expr":[{"match":{}},{"counter":{"packets":5,"bytes":300}},{"drop":null}]}},
{"rule":{"family":"inet","table":"bouncer","chain":"pre","comment":"ban","expr":[{"counter":{"packets":2,"bytes":100}},{"drop":null}]}},
{"rule":{"family":"inet","table":"bouncer","chain":"pre","comment":"l3","expr":[{"counter":{"packets":4,"bytes":0}}]}}]}`

func TestCountersParse(t *testing.T) {
	got, err := ParseCounters([]byte(sampleJSON))
	if err != nil || got["ban"] != 7 || got["l3"] != 4 || len(got) != 2 {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestCountersCarriedOverRewrite(t *testing.T) {
	r := &fakeRunner{json: sampleJSON}
	var lost Counters
	tb := &Table{R: r, OnReset: func(c Counters) { lost = c }}
	if err := tb.Apply(full); err != nil {
		t.Fatal(err)
	}
	if lost["ban"] != 7 || lost["l3"] != 4 {
		t.Fatalf("counts about to be reset not handed over: %v", lost)
	}
}

func line(t *testing.T, s, has string) string {
	t.Helper()
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, has) {
			return l
		}
	}
	t.Fatalf("no line with %q in\n%s", has, s)
	return ""
}

func TestScriptPortRanges(t *testing.T) {
	s := Script(full)
	if !strings.Contains(line(t, s, "set open_tcp"), "22, 443, 8000-8010") || !strings.Contains(line(t, s, "set open_tcp"), "flags interval") {
		t.Fatalf("open_tcp: %s", line(t, s, "set open_tcp"))
	}
}

func TestCountryExemptPorts(t *testing.T) {
	s := Script(full)
	if !strings.Contains(line(t, s, "set cx_tcp"), "elements = { 25 }") {
		t.Fatalf("cx_tcp: %s", line(t, s, "set cx_tcp"))
	}
	for _, want := range []string{
		`ct state new ip saddr @country4 meta l4proto tcp tcp dport != @cx_tcp counter drop comment "country"`,
		`ct state new ip saddr @country4 meta l4proto udp udp dport != @cx_udp counter drop comment "country"`,
		`ct state new ip saddr @country4 meta l4proto != { tcp, udp } counter drop comment "country"`,
		`ct state new ip6 saddr @country6 meta l4proto tcp tcp dport != @cx_tcp counter drop comment "country"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	// allow is accepted before the country drop
	if strings.Index(s, `comment "allow"`) > strings.Index(s, `comment "country"`) {
		t.Fatal("country before allow")
	}
}

func TestListsExemptPorts(t *testing.T) {
	s := Script(full)
	if !strings.Contains(line(t, s, "set lx_udp"), "elements = { 51820 }") {
		t.Fatalf("lx_udp: %s", line(t, s, "set lx_udp"))
	}
	if !strings.Contains(s, `ct state new ip saddr @l3v4 meta l4proto udp udp dport != @lx_udp counter drop comment "l3"`) {
		t.Fatalf("list rule:\n%s", s)
	}
}

func TestScanRate(t *testing.T) {
	if !strings.Contains(Script(full), "limit rate 10/minute burst 20 packets") {
		t.Fatal("default rate")
	}
	sp := full
	sp.ScanRate, sp.ScanBurst = 30, 60
	if !strings.Contains(Script(sp), "limit rate 30/minute burst 60 packets") {
		t.Fatal("set rate")
	}
}

func TestNoCountryNoRule(t *testing.T) {
	sp := full
	sp.Country = List{}
	if s := Script(sp); strings.Contains(s, "country4") {
		t.Fatalf("country rule without countries:\n%s", s)
	}
}

// The server's own addresses (its public IP included) are never dropped: a
// ban on them would cut the host off from itself.
func TestOwnAddressesAccepted(t *testing.T) {
	s := Script(full)
	i := strings.Index(s, "fib saddr type local accept")
	if i < 0 || i > strings.Index(s, `comment "ban"`) {
		t.Fatalf("own addresses not accepted before the bans:\n%s", s)
	}
}

// Allow mode: everything outside the chosen countries is dropped, still after
// the server's own addresses and the allow set, and never to exempt ports.
func TestCountryAllowMode(t *testing.T) {
	sp := full
	sp.CountryAllow = true
	s := Script(sp)
	for _, want := range []string{
		`ct state new ip saddr != @country4 meta l4proto tcp tcp dport != @cx_tcp counter drop comment "country"`,
		`ct state new ip6 saddr != @country6 meta l4proto udp udp dport != @cx_udp counter drop comment "country"`,
		`ct state new ip saddr != @country4 meta l4proto != { tcp, udp } counter drop comment "country"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %q in\n%s", want, s)
		}
	}
	if i := strings.Index(s, `comment "country"`); i < strings.Index(s, `comment "allow"`) || i < strings.Index(s, `comment "self"`) {
		t.Fatal("country rule before the accepts")
	}
}

// No countries chosen: no rule, whichever mode (allow mode must not drop everyone).
func TestCountryAllowEmpty(t *testing.T) {
	sp := full
	sp.CountryAllow, sp.Country = true, List{}
	if strings.Contains(Script(sp), `comment "country"`) {
		t.Fatal("allow mode without countries writes a rule")
	}
}

// Deleting a table that's already gone is not an error.
func TestNFTDeleteMissing(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "nft")
	os.WriteFile(bin, []byte("#!/bin/sh\necho 'Error: No such file or directory; did you mean table bouncer in family inet?' >&2\nexit 1\n"), 0o755)
	if err := (NFT{Bin: bin}).Delete(); err != nil {
		t.Fatalf("got %v", err)
	}
	os.WriteFile(bin, []byte("#!/bin/sh\necho 'Error: Operation not permitted' >&2\nexit 1\n"), 0o755)
	if err := (NFT{Bin: bin}).Delete(); err == nil {
		t.Fatal("a real error was hidden")
	}
}

func TestTableRemove(t *testing.T) {
	f := &fakeRunner{}
	tb := &Table{R: f}
	if err := tb.Remove(); err != nil || f.deleted != 1 {
		t.Fatalf("err %v deleted %d", err, f.deleted)
	}
}

// Counters come from the chain alone: listing the whole table also prints every
// blocklist and country network, which takes seconds on a real server.
func TestListJSONOnlyTheChain(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "nft")
	os.WriteFile(bin, []byte("#!/bin/sh\necho \"$*\" > "+filepath.Join(dir, "args")+"\necho '{\"nftables\":[]}'\n"), 0o755)
	if _, err := (NFT{Bin: bin}).ListJSON(); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "args"))
	if got := strings.TrimSpace(string(b)); got != "-j list chain inet bouncer pre" {
		t.Fatalf("nft %s", got)
	}
}

// With real nft (in a container of its own): a broken script is refused as a
// whole and the table written before stays, which is why Apply needs no
// separate check run.
func TestApplyAtomicRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	n := NFT{}
	if err := n.Apply(Script(full)); err != nil {
		t.Fatal(err)
	}
	broken := strings.Replace(Script(full), "203.0.113.5", "203.0.113.999", 1)
	if err := n.Apply(broken); err == nil {
		t.Fatal("broken script accepted")
	}
	js, err := n.ListJSON()
	if err != nil {
		t.Fatalf("table gone after a refused script: %v", err)
	}
	if c, _ := ParseCounters(js); len(c) == 0 {
		t.Fatal("old table's rules gone")
	}
	out, _ := n.run("", "list", "set", "inet", "bouncer", "ban4")
	if !strings.Contains(string(out), "203.0.113.5") {
		t.Fatalf("old ban set gone:\n%s", out)
	}
}

// A new ban goes into the live ban set at once, without writing the whole table.
func TestAddBans(t *testing.T) {
	f := &fakeRunner{}
	tb := &Table{R: f}
	if err := tb.AddBans(pfx("203.0.113.9/32")); err == nil || len(f.applied) != 0 {
		t.Fatal("added to a table that was never written")
	}
	if err := tb.Apply(full); err != nil {
		t.Fatal(err)
	}
	if err := tb.AddBans(pfx("203.0.113.9/32", "198.51.100.7/32", "2001:db8:9::/64")); err != nil {
		t.Fatal(err)
	}
	got := f.applied[len(f.applied)-1]
	want := "add element inet bouncer ban4 { 198.51.100.7/32, 203.0.113.9/32 }\nadd element inet bouncer ban6 { 2001:db8:9::/64 }\n"
	if got != want {
		t.Fatalf("got\n%s", got)
	}
	n := len(f.applied)
	if err := tb.AddBans(nil); err != nil || len(f.applied) != n {
		t.Fatal("nothing to add, but nft ran")
	}
	tb.Remove()
	if err := tb.AddBans(pfx("203.0.113.10/32")); err == nil {
		t.Fatal("added to a removed table")
	}
}

// Adding needs no counters carried over: the rules stay as they are.
func TestAddBansKeepsCounters(t *testing.T) {
	f := &fakeRunner{json: `{"nftables":[{"rule":{"comment":"ban","expr":[{"counter":{"packets":5}}]}}]}`}
	var reset int
	tb := &Table{R: f, OnReset: func(Counters) { reset++ }}
	tb.Apply(full)
	reset = 0
	tb.AddBans(pfx("203.0.113.9/32"))
	if reset != 0 {
		t.Fatal("counters reset by an add")
	}
}

func TestAddBansRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	tb := &Table{R: NFT{}}
	if err := tb.Apply(full); err != nil {
		t.Fatal(err)
	}
	// inside a banned range, next to one, and twice: all must be accepted
	if err := tb.AddBans(pfx("203.0.113.9/32", "203.0.113.6/32", "2001:db8:2::/64", "2001:db8:7::/64")); err != nil {
		t.Fatal(err)
	}
	if err := tb.AddBans(pfx("203.0.113.9/32")); err != nil {
		t.Fatal(err)
	}
	out, _ := NFT{}.run("", "list", "set", "inet", "bouncer", "ban4")
	if !strings.Contains(string(out), "203.0.113.9") {
		t.Fatalf("not in the set:\n%s", out)
	}
	out, _ = NFT{}.run("", "list", "set", "inet", "bouncer", "ban6")
	if !strings.Contains(string(out), "2001:db8:7::/64") {
		t.Fatalf("not in the set:\n%s", out)
	}
}

// A hanging nft must not hold the table's lock (and the engine's) for ever.
func TestNftTimeLimit(t *testing.T) {
	n := NFT{Bin: "sleep", Limit: 100 * time.Millisecond}
	start := time.Now()
	_, err := n.run("", "5")
	if err == nil || !strings.Contains(err.Error(), "took longer than") {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("waited %v", d)
	}
}

// The UFW check reads UFW's table this way: the log prefix must show in the text.
func TestListTableRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	n := NFT{}
	if err := n.Apply("table ip filter {\n chain ufw-logging-deny {\n  limit rate 3/minute burst 10 packets log prefix \"[UFW BLOCK] \"\n }\n}\n"); err != nil {
		t.Fatal(err)
	}
	out, err := n.ListTable("ip", "filter")
	if err != nil || !strings.Contains(string(out), "[UFW BLOCK]") {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := n.ListTable("ip", "nosuch"); err == nil {
		t.Fatal("no error for a missing table")
	}
}

func TestBanChanges(t *testing.T) {
	ps := pfx
	add, del := BanChanges(ps("203.0.113.5/32", "198.51.100.0/24", "2001:db8::1/128"),
		ps("198.51.100.0/24", "192.0.2.0/24", "192.0.2.9/32", "2001:db8::1/128"))
	if fmt.Sprint(add) != "[192.0.2.0/24]" || fmt.Sprint(del) != "[203.0.113.5/32]" {
		t.Fatalf("add %v del %v", add, del)
	}
	if add, del := BanChanges(ps("203.0.113.5/32"), ps("203.0.113.5/32")); len(add)+len(del) != 0 {
		t.Fatalf("add %v del %v", add, del)
	}
}

// Deletes come before adds: a new range replacing addresses inside it keeps them dropped.
func TestChangeBansScript(t *testing.T) {
	f := &fakeRunner{}
	tb := &Table{R: f}
	if err := tb.ChangeBans(nil, nil); err == nil {
		t.Fatal("changed bans before any table was written")
	}
	tb.Apply(Spec{})
	err := tb.ChangeBans([]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/64")},
		[]netip.Prefix{netip.MustParsePrefix("192.0.2.9/32")})
	if err != nil {
		t.Fatal(err)
	}
	want := "delete element inet bouncer ban4 { 192.0.2.9/32 }\nadd element inet bouncer ban4 { 192.0.2.0/24 }\nadd element inet bouncer ban6 { 2001:db8::/64 }\n"
	if got := f.applied[len(f.applied)-1]; got != want {
		t.Fatalf("got %q", got)
	}
}

func TestChangeBansRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	tb := &Table{R: NFT{}}
	p := netip.MustParsePrefix
	if err := tb.Apply(Spec{Bans: []netip.Prefix{p("192.0.2.4/32"), p("192.0.2.5/32"), p("192.0.2.6/32")}}); err != nil {
		t.Fatal(err)
	}
	// one address out of a merged range
	if err := tb.ChangeBans(nil, []netip.Prefix{p("192.0.2.5/32")}); err != nil {
		t.Fatal(err)
	}
	out, _ := NFT{}.run("", "list", "set", "inet", "bouncer", "ban4")
	if s := string(out); strings.Contains(s, "192.0.2.4-192.0.2.6") || !strings.Contains(s, "192.0.2.4") || !strings.Contains(s, "192.0.2.6") {
		t.Fatalf("set %s", out)
	}
	// an element that isn't there fails: the engine then writes the whole table
	if err := tb.ChangeBans(nil, []netip.Prefix{p("198.51.100.1/32")}); err == nil {
		t.Fatal("no error deleting a missing element")
	}
}

var withOff = func() Spec {
	s := full
	s.Off = []PortRange{{"tcp", 443, 443}, {"udp", 51820, 51820}}
	s.OffLog = 9
	return s
}()

// Ports with bouncer off are accepted before the bans, the blocklists and
// country blocking; what those would have dropped is logged first.
func TestOffPorts(t *testing.T) {
	s := Script(withOff)
	for _, want := range []string{
		`set off_tcp { type inet_service; flags interval; auto-merge; elements = { 443 } }`,
		`ct state new ip saddr @ban4 meta l4proto tcp tcp dport @off_tcp update @wb4 { ip saddr limit rate 6/minute burst 6 packets } log prefix "bouncer-wb ban" group 9`,
		`ct state new ip saddr @l3v4 meta l4proto tcp tcp dport @off_tcp tcp dport != @lx_tcp update @wb4 { ip saddr limit rate 6/minute burst 6 packets } log prefix "bouncer-wb l3" group 9`,
		`ct state new ip saddr @country4 meta l4proto tcp tcp dport @off_tcp tcp dport != @cx_tcp update @wb4 { ip saddr limit rate 6/minute burst 6 packets } log prefix "bouncer-wb country" group 9`,
		`meta l4proto tcp tcp dport @off_tcp counter accept comment "off"`,
		`meta l4proto udp udp dport @off_udp counter accept comment "off"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("%q missing in\n%s", want, s)
		}
	}
	// before the ban drop
	if strings.Index(s, `comment "off"`) > strings.Index(s, `comment "ban"`) || strings.Index(s, `comment "allow"`) > strings.Index(s, `bouncer-wb ban`) {
		t.Fatalf("order:\n%s", s)
	}
	// country allow mode logs those outside the allowed countries
	a := withOff
	a.CountryAllow = true
	if !strings.Contains(Script(a), `ip saddr != @country4 meta l4proto tcp tcp dport @off_tcp tcp dport != @cx_tcp`) {
		t.Fatalf("allow mode:\n%s", Script(a))
	}
	// no group: accepted, nothing logged
	n := withOff
	n.OffLog = 0
	if ns := Script(n); strings.Contains(ns, "bouncer-wb") || !strings.Contains(ns, `comment "off"`) {
		t.Fatalf("no group:\n%s", ns)
	}
	// nothing off: no rules
	if strings.Contains(Script(full), `comment "off"`) || strings.Contains(Script(full), "wb4") {
		t.Fatal("off rules without off ports")
	}
}

// An IPv4 network written as IPv6 (::ffff:a.b.c.d) is its IPv4 network; one
// that can't be is left out, never written as "invalid Prefix".
func TestCompactMapped(t *testing.T) {
	got := Compact([]netip.Prefix{netip.MustParsePrefix("::ffff:192.0.2.7/128"), netip.MustParsePrefix("::ffff:198.51.100.0/120"),
		netip.MustParsePrefix("::ffff:0:0/80"), netip.MustParsePrefix("203.0.113.0/24")})
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if strings.Join(s, " ") != "192.0.2.7/32 198.51.100.0/24 203.0.113.0/24" {
		t.Fatalf("got %v", s)
	}
}

// The ban sets count packets per element, so each ban shows what it blocked.
func TestBanSetsCount(t *testing.T) {
	s := Script(Spec{Bans: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}, BanCounters: true})
	for _, set := range []string{"ban4", "ban6"} {
		if !strings.Contains(s, "set "+set+" { type ") || !strings.Contains(s[strings.Index(s, "set "+set):], "auto-merge; counter;") {
			t.Fatalf("%s without counter:\n%s", set, s)
		}
	}
	if s := Script(Spec{}); strings.Contains(s, "counter;") {
		t.Fatalf("counter without BanCounters:\n%s", s)
	}
}

// A kernel without counters per element gets the table without them.
func TestApplyWithoutBanCounters(t *testing.T) {
	f := &fakeRunner{}
	f.refuse = "counter;"
	tb := &Table{R: f}
	if err := tb.Apply(Spec{Bans: []netip.Prefix{netip.MustParsePrefix("203.0.113.5/32")}}); err != nil {
		t.Fatal(err)
	}
	if f.tries != 2 || len(f.applied) != 1 || strings.Contains(f.applied[0], "counter;") {
		t.Fatalf("tries %d, applied %d", f.tries, len(f.applied))
	}
	f.tries = 0
	if err := tb.Apply(Spec{}); err != nil || f.tries != 1 { // known now: without at once
		t.Fatalf("%v, %d tries", err, f.tries)
	}
}

func TestParseBanHits(t *testing.T) {
	js := `{"nftables": [{"metainfo": {"version": "1.1.7"}}, {"set": {"family": "inet", "name": "ban4", "table": "bouncer", "type": "ipv4_addr", "elem": [{"elem": {"val": "192.0.2.7", "counter": {"packets": 3, "bytes": 0}}}, {"elem": {"val": {"prefix": {"addr": "198.51.100.0", "len": 24}}, "counter": {"packets": 0, "bytes": 0}}}, {"elem": {"val": {"range": ["203.0.113.5", "203.0.113.6"]}, "counter": {"packets": 9, "bytes": 0}}}]}},
	{"set": {"family": "inet", "name": "ban6", "table": "bouncer", "elem": [{"elem": {"val": {"prefix": {"addr": "2001:db8::", "len": 64}}, "counter": {"packets": 2}}}]}},
	{"set": {"family": "inet", "name": "l1v4", "table": "bouncer", "elem": [{"elem": {"val": "192.0.2.99", "counter": {"packets": 5}}}]}}]}`
	hits, err := ParseBanHits([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, h := range hits {
		got[h.From.String()+"-"+h.To.String()] = h.Packets
	}
	want := map[string]uint64{"192.0.2.7-192.0.2.7": 3, "198.51.100.0-198.51.100.255": 0, "203.0.113.5-203.0.113.6": 9,
		"2001:db8::-2001:db8::ffff:ffff:ffff:ffff": 2}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %d, want %d (all %v)", k, got[k], v, got)
		}
	}
}

// Before the table is rewritten, the ban sets' counts are handed over.
func TestApplyHandsOverBanHits(t *testing.T) {
	f := &fakeRunner{json: `{"nftables": [{"set": {"name": "ban4", "elem": [{"elem": {"val": "192.0.2.7", "counter": {"packets": 3}}}]}}]}`}
	var got []BanHit
	tb := &Table{R: f, OnResetHits: func(h []BanHit) { got = h }}
	if err := tb.Apply(Spec{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Packets != 3 {
		t.Fatalf("got %+v", got)
	}
}

// With real nft: the ban sets count per element, also for bans added later.
func TestBanHitsRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	tb := &Table{R: NFT{}}
	if err := tb.Apply(full); err != nil {
		t.Fatal(err)
	}
	if !tb.noCount.IsZero() {
		t.Fatal("this kernel refused counters per ban")
	}
	if err := tb.AddBans([]netip.Prefix{netip.MustParsePrefix("192.0.2.200/32")}); err != nil {
		t.Fatal(err)
	}
	hits, err := tb.BanHits()
	if err != nil {
		t.Fatal(err)
	}
	var added bool
	for _, h := range hits {
		added = added || h.From == netip.MustParseAddr("192.0.2.200")
	}
	if len(hits) < 2 || !added {
		t.Fatalf("hits %+v", hits)
	}
}

// With counters, a try country blocking stops is counted per address, in a rule
// before the drop: a full set must never let anyone in.
func TestBlockedTriesAreCounted(t *testing.T) {
	sp := full
	sp.BanCounters = true
	s := Script(sp)
	for _, want := range []string{
		`ct state new ip saddr @country4 meta l4proto tcp tcp dport != @cx_tcp counter goto blocked comment "country"`,
		`ct state new ip6 saddr @country6 meta l4proto != { tcp, udp } counter goto blocked comment "country"`,
		"set tried4 { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 1d; counter; }",
		"set tried6 { type ipv6_addr; size 65535; flags dynamic,timeout; timeout 1d; counter; }",
		"\tchain blocked {\n\t\tupdate @tried4 { ip saddr }\n\t\tupdate @tried6 { ip6 saddr and ffff:ffff:ffff:: }\n\t\tdrop\n\t}\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
	if strings.Index(s, "chain blocked") > strings.Index(s, "chain pre") {
		t.Error("the chain comes after the rules that go to it")
	}
	if !strings.Contains(s, `counter drop comment "l3"`) {
		t.Error("blocklists don't drop by themselves any more")
	}
	sp.Country = List{}
	if s := Script(sp); strings.Contains(s, "tried4") || strings.Contains(s, "chain blocked") {
		t.Errorf("counts tries without country blocking:\n%s", s)
	}
}

const triedJSON = `{"nftables": [{"set": {"name": "tried4", "elem": [
 {"elem": {"val": "192.0.2.7", "timeout": 86400, "expires": 86000, "counter": {"packets": 3, "bytes": 180}}},
 {"elem": {"val": "198.51.100.9", "counter": {"packets": 2, "bytes": 120}}}]}},
 {"set": {"name": "tried6", "elem": [{"elem": {"val": "2001:db8:5::", "counter": {"packets": 4}}}]}},
 {"set": {"name": "ban4", "elem": [{"elem": {"val": "203.0.113.5", "counter": {"packets": 9}}}]}}]}`

// The tries are read live, and handed over before the table is rewritten.
func TestTries(t *testing.T) {
	f := &fakeRunner{json: triedJSON}
	var got []BanHit
	tb := &Table{R: f, OnResetTries: func(h []BanHit) { got = h }}
	live, err := tb.Tries()
	if err != nil || len(live) != 3 || live[0].From.String() != "192.0.2.7" || live[0].Packets != 3 || live[2].From.String() != "2001:db8:5::" || live[2].Packets != 4 {
		t.Fatalf("live %+v %v", live, err)
	}
	if err := tb.Apply(Spec{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("handed over %+v", got)
	}
	f.applyErr, got = errors.New("no"), nil
	if tb.Apply(Spec{}); got != nil {
		t.Fatalf("handed over although the old table stays: %+v", got)
	}
}

// With real nft: tries from a blocked country are dropped and counted, also when
// the set is full.
func TestBlockedTriesRealNft(t *testing.T) {
	if os.Getenv("REAL_NFT") == "" {
		t.Skip("set REAL_NFT=1, in a container of its own")
	}
	try := func(from string) error {
		d := net.Dialer{Timeout: 300 * time.Millisecond, LocalAddr: &net.UDPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("udp", "127.0.0.1:9")
		if err == nil {
			_, err = c.Write([]byte("x"))
			c.Close()
		}
		return err
	}
	sp := Spec{Country: List{V4: pfx("127.0.0.0/8")}}
	sp.BanCounters = true
	// the server's own addresses are accepted first: leave that rule out here
	script := strings.Replace(Script(sp), "\t\tfib saddr type local accept comment \"self\"\n", "", 1)
	script = strings.Replace(script, "set tried4 { type ipv4_addr; size 65535;", "set tried4 { type ipv4_addr; size 2;", 1)
	if err := (NFT{}).Apply(script); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, from := range []string{"127.0.0.2", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5"} {
		if err := try(from); err != nil {
			t.Fatal(err)
		}
	}
	l.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, from, err := l.ReadFrom(make([]byte, 9)); err == nil {
		t.Fatalf("%v got in", from)
	}
	tb := &Table{R: NFT{}}
	tries, err := tb.Tries()
	if err != nil || len(tries) != 2 {
		t.Fatalf("tries %+v %v", tries, err)
	}
	c, err := tb.Counters()
	if err != nil || c["country"] < 4 {
		t.Fatalf("counters %+v %v", c, err)
	}
	out, err := (NFT{}).run("", "list", "chain", "inet", "bouncer", "blocked")
	if err != nil || !strings.Contains(string(out), "drop") {
		t.Fatalf("%s %v", out, err)
	}
}

// One failed write is no proof of an older kernel: the counts per ban come back
// within the hour.
func TestOneErrorKeepsTheCounters(t *testing.T) {
	f := &onceRunner{fakeRunner: &fakeRunner{}, err: errors.New("exit status 1: netlink: Error: Could not process rule: Device or resource busy")}
	tb := &Table{R: f}
	if err := tb.Apply(Spec{}); err != nil {
		t.Fatal(err)
	}
	tb.noCount = tb.noCount.Add(-countAgain) // later
	if err := tb.Apply(Spec{}); err != nil {
		t.Fatal(err)
	}
	if last := f.applied[len(f.applied)-1]; !strings.Contains(last, "counter;") {
		t.Fatal("the bans aren't counted any more")
	}
}

type onceRunner struct {
	*fakeRunner
	err error
}

func (o *onceRunner) Apply(s string) error {
	if err := o.err; err != nil {
		o.err = nil
		return err
	}
	return o.fakeRunner.Apply(s)
}

type goneRunner struct {
	fakeRunner
	err error
}

func (g *goneRunner) ListJSON() ([]byte, error) { return nil, g.err }

// Gone: the table was written, and another program deleted it since.
func TestGone(t *testing.T) {
	missing := errors.New("exit status 1: Error: No such file or directory\nlist chain inet bouncer pre")
	r := &goneRunner{err: missing}
	tb := &Table{R: r}
	if tb.Gone() {
		t.Error("nothing was written yet")
	}
	if err := tb.Apply(Spec{}); err != nil {
		t.Fatal(err)
	}
	if !tb.Gone() {
		t.Error("the table is missing, and nobody says so")
	}
	r.err = errors.New("nft took longer than 20s and was stopped")
	if tb.Gone() {
		t.Error("an nft that fails says nothing about the table")
	}
	r.err = missing
	if err := tb.Remove(); err != nil {
		t.Fatal(err)
	}
	if tb.Gone() {
		t.Error("bouncer removed it itself")
	}
}
