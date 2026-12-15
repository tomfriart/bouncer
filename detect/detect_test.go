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
	var b evb
	b.burst(2, 600, event.Probe, "203.0.113.7", same("/.env"))
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.7/32", "probe"); d.Reason != "2 probes for known weak spots within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var below evb
	below.burst(1, 600, event.Probe, "203.0.113.7", same("/.env"))
	if ds := eval(t, below.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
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
	if d := one(t, eval(t, b.evs, nil, nil), "203.0.113.9/32", "login"); d.Reason != "10 failed Pangolin logins within 15 minutes" {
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
