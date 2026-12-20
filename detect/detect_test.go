package detect

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"bouncer/event"
)

const now = int64(1_800_000_000)

type evb struct {
	evs []Stored
}

func (b *evb) add(at int64, k event.Kind, ip, detail string) {
	b.evs = append(b.evs, Stored{ID: int64(len(b.evs) + 1), Event: event.Event{Time: at, Kind: k, IP: ip, Detail: detail}})
}

// n events of kind k from ip, one every step seconds, ending at now
func (b *evb) burst(n int, step int64, k event.Kind, ip string, detail func(i int) string) {
	for i := 0; i < n; i++ {
		b.add(now-int64(n-1-i)*step, k, ip, detail(i))
	}
}

func same(s string) func(int) string { return func(int) string { return s } }

func eval(t *testing.T, evs []Stored, bans []BanInfo, mod func(*Settings)) []Decision {
	t.Helper()
	st := DefaultSettings
	st.DryRun = false
	if mod != nil {
		mod(&st)
	}
	return Evaluate(Input{Now: now, Events: evs, Bans: bans, Settings: st})
}

func one(t *testing.T, ds []Decision, network, rule string) Decision {
	t.Helper()
	if len(ds) != 1 || ds[0].Network != network || ds[0].Rule != rule {
		t.Fatalf("decisions %+v, want one %s on %s", ds, rule, network)
	}
	return ds[0]
}

func TestScanDistinctPorts(t *testing.T) {
	var b evb
	b.burst(5, 60, event.Scan, "203.0.113.5", func(i int) string { return fmt.Sprintf("tcp/%d", 1000+i) })
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "scan")
	if d.Reason != "5 connections to 5 closed ports within 10 minutes" || len(d.EvidenceIDs) != 5 {
		t.Fatalf("got %+v", d)
	}
}

func TestScanDistinctPortsBelow(t *testing.T) {
	var b evb
	b.burst(4, 60, event.Scan, "203.0.113.5", func(i int) string { return fmt.Sprintf("tcp/%d", 1000+i) })
	if ds := eval(t, b.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestScanDistinctPortsOutsideWindow(t *testing.T) {
	var b evb
	b.burst(5, 200, event.Scan, "203.0.113.5", func(i int) string { return fmt.Sprintf("tcp/%d", 1000+i) }) // 800 s > 600 s
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.ScanEvents.Count = 0 }); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestScanOnePortNeverDistinctRule(t *testing.T) {
	var b evb
	b.burst(30, 20, event.Scan, "203.0.113.5", same("tcp/8443"))
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.ScanEvents.Count = 0 }); len(ds) != 0 {
		t.Fatalf("one port tripped the distinct-port rule: %+v", ds)
	}
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "scan")
	if d.Reason != "30 connections to closed ports within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
}

func TestSSH(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "203.0.113.6", same("root"))
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.6/32", "ssh"); d.Reason != "5 failed SSH logins within 10 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var below evb
	below.burst(4, 60, event.SSH, "203.0.113.6", same("root"))
	if ds := eval(t, below.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestProbe(t *testing.T) {
	// one probe for a known weak spot is enough: nobody asks for /.env by accident
	var b evb
	b.burst(1, 600, event.Probe, "203.0.113.7", same("/.env"))
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.7/32", "probe"); !strings.HasPrefix(d.Reason, "1 probe ") {
		t.Fatalf("reason %q", d.Reason)
	}
}

func TestWeb(t *testing.T) {
	var b evb
	b.burst(40, 10, event.Web, "203.0.113.8", same("404 /x"))
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.8/32", "web"); d.Reason != "40 refused web requests within 10 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var below evb
	below.burst(39, 10, event.Web, "203.0.113.8", same("404 /x"))
	if ds := eval(t, below.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestLogin(t *testing.T) {
	var b evb
	b.burst(10, 60, event.Login, "203.0.113.9", same("Username or password incorrect.")) // default since 0.5: 10
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.9/32", "login"); d.Reason != "10 failed logins within 15 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var below evb
	below.burst(4, 60, event.Login, "203.0.113.9", same("x"))
	if ds := eval(t, below.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestKindsNotMixed(t *testing.T) {
	var b evb
	b.burst(3, 60, event.SSH, "203.0.113.6", same("root"))
	b.burst(3, 60, event.Login, "203.0.113.6", same("x"))
	if ds := eval(t, b.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("kinds added up: %+v", ds)
	}
}

func TestIPv6Groups64(t *testing.T) {
	var b evb
	for i := 0; i < 5; i++ {
		b.add(now-int64(i)*10, event.SSH, fmt.Sprintf("2001:db8:5:6::%x", i+1), "root")
	}
	one(t, eval(t, b.evs, nil, nil), "2001:db8:5:6::/64", "ssh")
}

func TestPardonResetsCount(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "203.0.113.6", same("root"))
	pardon := now - 120 // after the first 3
	bans := []BanInfo{{Network: "203.0.113.6/32", Source: "manual", Created: now - 1000, Unbanned: &pardon}}
	if ds := eval(t, b.evs, bans, nil); len(ds) != 0 {
		t.Fatalf("attempts before the pardon counted: %+v", ds)
	}
}

func TestCoveredByActive(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "203.0.113.6", same("root"))
	bans := []BanInfo{{Network: "203.0.113.0/24", Source: "manual", Created: now - 1000, Active: true}}
	if ds := eval(t, b.evs, bans, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestProtectedReturnedWithReason(t *testing.T) {
	SetHome(func(p netip.Prefix) (string, bool) {
		return "home.example.net", p.Overlaps(netip.MustParsePrefix("203.0.113.6/32"))
	})
	defer SetHome(nil)
	var b evb
	b.burst(5, 60, event.SSH, "203.0.113.6", same("root"))
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.6/32", "ssh")
	if !strings.Contains(d.Protected, "home connection") || !strings.Contains(d.Protected, "home.example.net") {
		t.Fatalf("protected %q", d.Protected)
	}
}

func TestPrivateProtected(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "172.16.5.20", same("root"))
	if d := one(t, eval(t, b.evs, nil, nil), "172.16.5.20/32", "ssh"); d.Protected == "" {
		t.Fatal("private address not marked protected")
	}
}

func TestRangeFromRuleBans(t *testing.T) {
	var bans []BanInfo
	for i := 1; i <= 5; i++ { // default since 0.5: 5
		bans = append(bans, BanInfo{Network: fmt.Sprintf("198.51.100.%d/32", i), Source: "rule", Created: now - int64(i)*86400, Active: i != 2})
	}
	d := one(t, eval(t, nil, bans, nil), "198.51.100.0/24", "range")
	if d.Reason != "5 banned addresses in this /24 within 30 days" {
		t.Fatalf("reason %q", d.Reason)
	}
	old := append([]BanInfo{}, bans...)
	old[2].Created = now - 31*86400
	if ds := eval(t, nil, old, nil); len(ds) != 0 {
		t.Fatalf("ban older than 30 days counted: %+v", ds)
	}
	manual := append([]BanInfo{}, bans...)
	manual[0].Source = "manual"
	if ds := eval(t, nil, manual, nil); len(ds) != 0 {
		t.Fatalf("manual ban counted: %+v", ds)
	}
}

func TestRuleOff(t *testing.T) {
	var b evb
	b.burst(10, 10, event.SSH, "203.0.113.6", same("root"))
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.SSH.Count = 0 }); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestOneDecisionPerAddress(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "203.0.113.6", same("root"))
	b.burst(5, 60, event.Login, "203.0.113.6", same("x"))
	if ds := eval(t, b.evs, nil, nil); len(ds) != 1 {
		t.Fatalf("got %d decisions", len(ds))
	}
}

func TestGarbageAddressSkipped(t *testing.T) {
	var b evb
	b.burst(5, 60, event.SSH, "not-an-ip", same("root"))
	if ds := eval(t, b.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

// Unbanning one address must not wipe the range evidence of its neighbours.
func TestRangePardonOnlyOwnAddress(t *testing.T) {
	unb := now - 3*86400
	var bans []BanInfo
	for i := 1; i <= 5; i++ { // default since 0.5: 5
		bans = append(bans, BanInfo{Network: fmt.Sprintf("192.0.2.%d/32", i), Source: "rule", Created: now - int64(8-i)*86400, Active: true})
	}
	withOne := append(append([]BanInfo{}, bans...), BanInfo{Network: "192.0.2.50/32", Source: "manual", Created: now - 9*86400, Unbanned: &unb})
	one(t, eval(t, nil, withOne, nil), "192.0.2.0/24", "range")
	withRange := append(append([]BanInfo{}, bans...), BanInfo{Network: "192.0.2.0/24", Source: "rule", Created: now - 9*86400, Unbanned: &unb})
	if ds := eval(t, nil, withRange, nil); len(ds) != 0 {
		t.Fatalf("pardoned /24 gave %+v", ds)
	}
}

// servedAt: a Served func from the times each address group was answered.
func servedAt(times map[string][]int64) func(netip.Prefix, int64, int64) int {
	return func(k netip.Prefix, from, to int64) int {
		n := 0
		for _, t := range times[k.String()] {
			if t >= from && t <= to {
				n++
			}
		}
		return n
	}
}

func evalServed(evs []Stored, served func(netip.Prefix, int64, int64) int) []Decision {
	st := DefaultSettings
	st.DryRun = false
	return Evaluate(Input{Now: now, Events: evs, Settings: st, Served: served})
}

// Refused requests ban only when they are most of what the address asked for:
// a Plex TV gets the odd 404 among hundreds of answers, a scanner almost
// nothing but refusals.
func TestWebNeedsMostlyRefused(t *testing.T) {
	var b evb
	b.burst(40, 10, event.Web, "203.0.113.8", same("404 /media/providers"))
	var times []int64
	for i := int64(0); i < 100; i++ {
		times = append(times, now-i*3)
	}
	if ds := evalServed(b.evs, servedAt(map[string][]int64{"203.0.113.8/32": times})); len(ds) != 0 {
		t.Fatalf("a busy user was banned: %+v", ds)
	}
	// as many answers as refusals: still not mostly refused
	if ds := evalServed(b.evs, servedAt(map[string][]int64{"203.0.113.8/32": times[:40]})); len(ds) != 0 {
		t.Fatalf("half refused was banned: %+v", ds)
	}
	d := one(t, evalServed(b.evs, servedAt(map[string][]int64{"203.0.113.8/32": times[:39]})), "203.0.113.8/32", "web")
	if d.Reason != "40 refused web requests within 10 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
}

// Only answers within the same stretch count, and a later stretch that is
// mostly refused still bans.
func TestWebServedWindow(t *testing.T) {
	var b evb
	b.burst(40, 10, event.Web, "203.0.113.8", same("404 /x"))
	old := make([]int64, 500)
	for i := range old {
		old[i] = now - 3600 - int64(i)
	}
	one(t, evalServed(b.evs, servedAt(map[string][]int64{"203.0.113.8/32": old})), "203.0.113.8/32", "web")

	// answered while the first 40 refusals came, then 45 more refusals alone
	var c evb
	for i := 0; i < 40; i++ {
		c.add(now-3000+int64(i)*10, event.Web, "203.0.113.8", "404 /x")
	}
	for i := 0; i < 45; i++ {
		c.add(now-440+int64(i)*10, event.Web, "203.0.113.8", "404 /x")
	}
	busy := make([]int64, 200)
	for i := range busy {
		busy[i] = now - 3000 + int64(i)*2
	}
	one(t, evalServed(c.evs, servedAt(map[string][]int64{"203.0.113.8/32": busy})), "203.0.113.8/32", "web")
}

// IPv6 answers count for the whole /64, as the refusals do.
func TestWebServedIPv6Group(t *testing.T) {
	var b evb
	b.burst(40, 10, event.Web, "2001:db8:1:2::5", same("404 /x"))
	times := make([]int64, 100)
	for i := range times {
		times[i] = now - int64(i)
	}
	if ds := evalServed(b.evs, servedAt(map[string][]int64{"2001:db8:1:2::/64": times})); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

// A rule switched off never bans, and keeps its numbers for when it is
// switched on again. Each threshold rule and the range rule can be.
func TestRulesOff(t *testing.T) {
	var b evb
	b.burst(5, 10, event.SSH, "203.0.113.5", same("root"))
	b.burst(1, 10, event.Probe, "203.0.113.6", same("/.env"))
	ds := eval(t, b.evs, nil, func(s *Settings) { s.RulesOff = []string{"ssh"} })
	one(t, ds, "203.0.113.6/32", "probe")
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.RulesOff = []string{"ssh", "probe"} }); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
	// two scan rules, one setting each
	var sc evb
	for i := 0; i < 30; i++ {
		sc.add(now-int64(30-i)*10, event.Scan, "203.0.113.7", fmt.Sprintf("tcp/%d", 1000+i%3))
	}
	one(t, eval(t, sc.evs, nil, func(s *Settings) { s.RulesOff = []string{"scanPorts"} }), "203.0.113.7/32", "scan")
	var bans []BanInfo
	for i := 1; i <= 5; i++ {
		bans = append(bans, BanInfo{Network: fmt.Sprintf("198.51.100.%d/32", i), Source: "rule", Created: now - int64(i)*86400, Active: true})
	}
	if ds := eval(t, nil, bans, func(s *Settings) { s.RulesOff = []string{"range"} }); len(ds) != 0 {
		t.Fatalf("range off: %+v", ds)
	}
	for _, k := range RuleKeys {
		if k == "" {
			t.Fatal("empty key")
		}
	}
	if len(RuleKeys) != 17 { // 16 rules and Triage's stray rule
		t.Fatalf("keys %q", RuleKeys)
	}
}

// One request for a trap name bans; the reason names it.
func TestTrapName(t *testing.T) {
	var b evb
	b.add(now, event.TrapName, "203.0.113.5", "test.example.com")
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "trapname")
	if d.Reason != "1 request for a trap name within 60 minutes: test.example.com" {
		t.Fatalf("reason %q", d.Reason)
	}
	var two evb
	two.add(now-5, event.TrapName, "203.0.113.5", "a.lab.example.com")
	two.add(now-4, event.TrapName, "203.0.113.5", "b.lab.example.com")
	two.add(now, event.TrapName, "203.0.113.5", "a.lab.example.com")
	d = one(t, eval(t, two.evs, nil, func(s *Settings) { s.TrapName.Count = 3 }), "203.0.113.5/32", "trapname")
	if d.Reason != "3 requests for a trap name within 60 minutes: a.lab.example.com, b.lab.example.com" {
		t.Fatalf("reason %q", d.Reason)
	}
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.RulesOff = []string{"trapName"} }); len(ds) != 0 {
		t.Fatalf("off: %+v", ds)
	}
}

// A burst of refused web requests bans at once: scanners fire a dozen in a
// second, people don't. Answers in the same stretch still protect a user.
func TestBurst(t *testing.T) {
	high := func(s *Settings) { s.NoHost = Threshold{50, 60} }
	var b evb
	b.burst(5, 0, event.NoHost, "203.0.113.20", same("192.0.2.1"))
	b.burst(5, 0, event.Web, "203.0.113.20", same("404 /x"))
	d := one(t, eval(t, b.evs, nil, high), "203.0.113.20/32", "burst")
	if d.Reason != "10 refused web requests within 2 seconds" {
		t.Fatalf("reason %q", d.Reason)
	}
	// 9 is not enough, and 10 spread over 30 seconds isn't a burst
	b = evb{}
	b.burst(9, 0, event.NoHost, "203.0.113.21", same("192.0.2.1"))
	b.burst(10, 3, event.NoHost, "203.0.113.22", same("192.0.2.1"))
	if ds := eval(t, b.evs, nil, high); len(ds) != 0 {
		t.Fatalf("%+v", ds)
	}
	// a page loading many missing images: 12 refused, 6 answered (more
	// refused, but not twice as many)
	b = evb{}
	b.burst(12, 0, event.Web, "203.0.113.23", same("404 /img.png"))
	if ds := evalServed(b.evs, servedAt(map[string][]int64{"203.0.113.23/32": {now, now, now, now, now, now}})); len(ds) != 0 {
		t.Fatalf("user banned: %+v", ds)
	}
	// switched off
	b = evb{}
	b.burst(10, 0, event.NoHost, "203.0.113.24", same("192.0.2.1"))
	if ds := eval(t, b.evs, nil, func(s *Settings) { s.RulesOff = []string{"burst"}; high(s) }); len(ds) != 0 {
		t.Fatalf("off: %+v", ds)
	}
}

// The range rule bans only ranges of hosting providers.
func TestRangeHostingOnly(t *testing.T) {
	var bans []BanInfo
	for i := 1; i <= 5; i++ {
		bans = append(bans, BanInfo{Network: fmt.Sprintf("198.51.100.%d/32", i), Source: "rule", Created: now - 86400, Active: true})
	}
	in := Input{Now: now, Bans: bans, Settings: DefaultSettings, Hosting: func(p netip.Prefix) bool { return false }}
	if ds := Evaluate(in); len(ds) != 0 {
		t.Fatalf("home range banned: %+v", ds)
	}
	in.Hosting = func(p netip.Prefix) bool { return p.Contains(netip.MustParseAddr("198.51.100.1")) }
	if ds := Evaluate(in); len(ds) != 1 || ds[0].Network != "198.51.100.0/24" {
		t.Fatalf("hosting range: %+v", ds)
	}
}

// A probe path your sites answer for other visitors is no probe: the site has
// it. Hidden files (/.env) count whatever happens.
func TestProbeUsedPath(t *testing.T) {
	var b evb
	b.burst(1, 0, event.Probe, "203.0.113.5", same("/admin/login"))
	b.burst(1, 0, event.Probe, "203.0.113.6", same("/.env"))
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		UsedPath: func(path, ip string) bool { return path == "/admin/login" || path == "/.env" }}
	ds := Evaluate(in)
	if len(ds) != 1 || ds[0].Network != "203.0.113.6/32" {
		t.Fatalf("decisions %+v", ds)
	}
}

// A regular visitor is not banned by the rules a real person can set off by
// mistake, only by those that show a scanner.
func TestRegularVisitor(t *testing.T) {
	var b evb
	b.burst(3, 60, event.NoHost, "203.0.113.5", same("old.example.org"))
	b.burst(1, 0, event.Probe, "203.0.113.6", same("/.env"))
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		Regular: func(k netip.Prefix) (string, bool) { return "regular visitor (answered on 5 days)", true }}
	got := map[string]string{}
	for _, d := range Evaluate(in) {
		got[d.Network+" "+d.Rule] = d.Protected
	}
	if got["203.0.113.5/32 nohost"] != "regular visitor (answered on 5 days)" || got["203.0.113.6/32 probe"] != "" {
		t.Fatalf("decisions %q", got)
	}
}

// With a judge, an uncertain rule asks it: a person is spared, an unsure
// address goes to review, a bot is banned with the judge's reason. Certain
// rules don't ask.
func TestJudge(t *testing.T) {
	var b evb
	b.burst(3, 60, event.NoHost, "203.0.113.5", same("old.example.org"))
	b.burst(3, 60, event.NoHost, "203.0.113.7", same("old.example.org"))
	b.burst(3, 60, event.NoHost, "203.0.113.8", same("old.example.org"))
	b.burst(1, 0, event.Probe, "203.0.113.6", same("/.env"))
	var asked []string
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		Regular: func(k netip.Prefix) (string, bool) { t.Fatal("Regular asked with a judge"); return "", false },
		Judge: func(k netip.Prefix, rule string, count, need int) Judgement {
			asked = append(asked, fmt.Sprintf("%s %s %d/%d", k, rule, count, need))
			switch k.Addr().String() {
			case "203.0.113.5":
				return Judgement{Verdict: "person", Why: "a person: logged in at Jellyfin", Signs: "{}"}
			case "203.0.113.7":
				return Judgement{Verdict: "unsure", Why: "no clear sign either way", Signs: "{}"}
			}
			return Judgement{Verdict: "bot", Why: "a bot: never HTTP/2, no User-Agent", Short: true, Signs: "{}"}
		}}
	got := map[string]Decision{}
	for _, d := range Evaluate(in) {
		got[d.Network] = d
	}
	if d := got["203.0.113.5/32"]; d.Protected != "a person: logged in at Jellyfin" || d.Verdict != "person" {
		t.Fatalf("person %+v", d)
	}
	if d := got["203.0.113.7/32"]; d.Review != "no clear sign either way" || d.Protected != "" || d.Verdict != "unsure" {
		t.Fatalf("unsure %+v", d)
	}
	if d := got["203.0.113.8/32"]; !strings.HasSuffix(d.Reason, "; a bot: never HTTP/2, no User-Agent") || !d.Short || d.Review != "" || d.Protected != "" {
		t.Fatalf("bot %+v", d)
	}
	if d := got["203.0.113.6/32"]; d.Verdict != "" || d.Protected != "" {
		t.Fatalf("probe asked the judge %+v", d)
	}
	if len(asked) != 3 || !strings.HasSuffix(asked[0], fmt.Sprintf(" nohost 3/%d", DefaultSettings.NoHost.Count)) {
		t.Fatalf("asked %q", asked)
	}
}
