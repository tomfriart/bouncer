package detect

import (
	"slices"
	"strings"
	"testing"

	"bouncer/event"
)

func evalOpen(t *testing.T, evs []Stored, open func(string, uint16) bool) []Decision {
	t.Helper()
	st := DefaultSettings
	st.DryRun = false
	return Evaluate(Input{Now: now, Events: evs, Settings: st, IsOpen: open})
}

func TestTrapOneHit(t *testing.T) {
	var b evb
	b.add(now, event.Scan, "203.0.113.5", "tcp/3389")
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "trap")
	if d.Reason != "1 connection to trap ports within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
}

func TestTrapIgnoresOpenPorts(t *testing.T) {
	var b evb
	b.add(now, event.Scan, "203.0.113.5", "tcp/6379")
	open := func(proto string, n uint16) bool { return proto == "tcp" && n == 6379 }
	if ds := evalOpen(t, b.evs, open); len(ds) != 0 {
		t.Fatalf("open trap port counted: %+v", ds)
	}
	// udp 6379 is not a trap port
	var c evb
	c.add(now, event.Scan, "203.0.113.6", "udp/6379")
	if ds := eval(t, c.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("udp counted: %+v", ds)
	}
}

func TestNoHostRule(t *testing.T) {
	var b evb
	b.burst(2, 60, event.NoHost, "203.0.113.5", same("198.51.100.1"))
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "nohost")
	if d.Reason != "2 requests for sites this server doesn't have within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var c evb
	c.add(now, event.NoHost, "203.0.113.6", "x")
	if ds := eval(t, c.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("one no-site request banned: %+v", ds)
	}
}

func TestExploitRule(t *testing.T) {
	var b evb
	b.add(now, event.Exploit, "203.0.113.5", "${jndi: in /x")
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "exploit")
	if d.Reason != "1 request with exploit strings within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
}

func TestAgentRule(t *testing.T) {
	var b evb
	b.add(now, event.Agent, "203.0.113.5", "zgrab/0.x")
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "agent")
	if d.Reason != "1 request from scanner tools within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
}

func TestSSHUserRule(t *testing.T) {
	var b evb
	b.add(now, event.SSH, "203.0.113.5", "invalid user Admin")
	d := one(t, eval(t, b.evs, nil, nil), "203.0.113.5/32", "sshuser")
	if d.Reason != "1 login as an unused user name within 60 minutes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var c evb
	c.add(now, event.SSH, "203.0.113.6", "root")
	c.add(now, event.SSH, "203.0.113.7", "invalid user ubuntu")
	if ds := eval(t, c.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("got %+v", ds)
	}
}

func TestMultiKinds(t *testing.T) {
	var b evb
	b.add(now-600, event.Scan, "203.0.113.5", "tcp/8080")
	b.add(now, event.Probe, "203.0.113.5", "/.env")
	ds := eval(t, b.evs, nil, func(s *Settings) { s.Probe.Count = 5 })
	d := one(t, ds, "203.0.113.5/32", "multi")
	if d.Reason != "2 different kinds of attack within 60 minutes: port scans, probes" {
		t.Fatalf("reason %q", d.Reason)
	}
	var c evb
	c.add(now-600, event.Web, "203.0.113.6", "404 /x")
	c.add(now, event.Login, "203.0.113.6", "")
	if ds := eval(t, c.evs, nil, nil); len(ds) != 0 {
		t.Fatalf("web+login counted: %+v", ds)
	}
}

func TestDefaultsHaveNewRules(t *testing.T) {
	s := DefaultSettings
	for name, got := range map[string]Threshold{"trap": s.Trap, "exploit": s.Exploit, "agent": s.Agent, "sshUser": s.SSHUser} {
		if got != (Threshold{1, 60}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	if s.NoHost != (Threshold{2, 60}) || s.Multi != (Threshold{2, 60}) {
		t.Errorf("nohost %+v multi %+v", s.NoHost, s.Multi)
	}
	if len(s.TrapPorts) != 16 || s.TrapPorts[0] != "23/tcp" || !slices.Contains(s.TrapPorts, "2376/tcp") {
		t.Errorf("trap ports %v", s.TrapPorts)
	}
	if strings.Join(s.SSHUsers, " ") != "admin test ubnt oracle guest pi support user ftpuser postgres" {
		t.Errorf("ssh users %v", s.SSHUsers)
	}
	if !slices.Equal(s.WebCodes, []int{400, 403, 404}) || s.ScanRate != 10 || s.ScanBurst != 20 {
		t.Errorf("codes %v rate %d burst %d", s.WebCodes, s.ScanRate, s.ScanBurst)
	}
	if len(s.Exploits) == 0 || len(s.Agents) == 0 || len(s.Protect) != 0 || len(s.Countries) != 0 || len(s.CatchAll) != 0 {
		t.Errorf("lists %+v", s)
	}
}

func TestSplitProtect(t *testing.T) {
	nets, hosts, err := SplitProtect([]string{"198.51.100.4", "203.0.113.0/24", "2001:db8::/48", "home.example.net", "Other.Example.org.", " "})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nets, []string{"198.51.100.4", "203.0.113.0/24", "2001:db8::/48"}) {
		t.Fatalf("nets %v", nets)
	}
	if !slices.Equal(hosts, []string{"home.example.net", "other.example.org"}) {
		t.Fatalf("hosts %v", hosts)
	}
	for _, bad := range []string{"not a host", "203.0.113.0/33", "-x.example.net", "a..b"} {
		_, _, err := SplitProtect([]string{bad})
		if err == nil || !strings.HasPrefix(err.Error(), "protect: ") {
			t.Errorf("%q: want a protect: error, got %v", bad, err)
		}
	}
}

func TestExtraProtected(t *testing.T) {
	t.Cleanup(func() { SetProtected(nil); SetExtraProtected(nil) })
	if err := SetProtected([]string{"198.51.100.4"}); err != nil {
		t.Fatal(err)
	}
	if err := SetExtraProtected([]string{"203.0.113.0/24"}); err != nil {
		t.Fatal(err)
	}
	if why, ok := Protected("203.0.113.9", nil); !ok || why != "protected on the page (203.0.113.0/24)" {
		t.Fatalf("got %q %v", why, ok)
	}
	if len(Protect()) != 2 {
		t.Fatalf("Protect %v", Protect())
	}
	if err := SetExtraProtected([]string{"x.example.net"}); err == nil {
		t.Fatal("host name accepted as page address")
	}
	SetExtraProtected(nil)
	if _, ok := Protected("198.51.100.4", nil); !ok {
		t.Fatal("env entry lost")
	}
	if _, ok := Protected("203.0.113.9", nil); ok {
		t.Fatal("page entry kept")
	}
}

func TestOwnDomainMatch(t *testing.T) {
	own := []string{"example.com", "Example.ORG."}
	for host, want := range map[string]bool{
		"example.com": true, "mta-sts.example.com": true, "a.b.example.com:443": true, "WWW.EXAMPLE.ORG": true,
		"evilexample.com": false, "example.com.evil.net": false, "198.51.100.1": false, "": false,
	} {
		if got := ownDomain(host, own); got != want {
			t.Errorf("%q: got %v", host, got)
		}
	}
}

// Unknown names under the owner's domains count at their own, higher bar; the
// bare IP and other domains at the strict one.
func TestNoHostOwnDomains(t *testing.T) {
	st := DefaultSettings
	st.OwnDomains = []string{"example.com"}
	own := func(n int) []Stored {
		var evs []Stored
		for i := 0; i < n; i++ {
			evs = append(evs, Stored{ID: int64(i + 1), Event: event.Event{Time: now - int64(n-i)*30, Kind: event.NoHost, IP: "203.0.113.5", Detail: "mta-sts.example.com"}})
		}
		return evs
	}
	if ds := Evaluate(Input{Now: now, Events: own(3), Settings: st}); len(ds) != 0 {
		t.Fatalf("3 requests for own names banned: %+v", ds)
	}
	if ds := Evaluate(Input{Now: now, Events: own(10), Settings: st}); len(ds) != 1 || ds[0].Rule != "owndomain" {
		t.Fatalf("10 within 10 minutes not banned: %+v", ds)
	}
	other := own(2)
	for i := range other {
		other[i].Detail = "198.51.100.1"
	}
	if ds := Evaluate(Input{Now: now, Events: other, Settings: st}); len(ds) != 1 {
		t.Fatalf("bare IP twice not banned: %+v", ds)
	}
}

func noHosts(ip string, names ...string) []Stored {
	var evs []Stored
	for i, n := range names {
		evs = append(evs, Stored{ID: int64(i + 1), Event: event.Event{Time: now - int64(len(names)-i)*20, Kind: event.NoHost, IP: ip, Detail: n}})
	}
	return evs
}

// A name Traefik served with a route of its own is a site of yours: asking
// for it is never an unknown name, also not when the route is gone for a while.
func TestKnownSiteNotUnknown(t *testing.T) {
	st := DefaultSettings
	st.OwnDomains = []string{"example.com"}
	evs := noHosts("203.0.113.5", "cloud.example.com", "cloud.example.com", "cloud.example.com", "cloud.example.com",
		"cloud.example.com", "cloud.example.com", "cloud.example.com", "cloud.example.com", "cloud.example.com", "cloud.example.com")
	seen := func(h string) int64 {
		if h == "cloud.example.com" {
			return now - 3600
		}
		return 0
	}
	if ds := Evaluate(Input{Now: now, Events: evs, Settings: st, Seen: seen}); len(ds) != 0 {
		t.Fatalf("a visitor of a known site was banned: %+v", ds)
	}
	// with a port and in capitals it is the same name
	if Seen(seen, "Cloud.Example.com:443") == 0 {
		t.Fatal("name with port and capitals not matched")
	}
}

// While a known site finds no route, routing is down (Pangolin restarting):
// every unknown-name rule waits, also for names bouncer hasn't learned yet.
func TestRoutingDownPausesNoHost(t *testing.T) {
	st := DefaultSettings
	st.OwnDomains = []string{"example.com"}
	seen := func(h string) int64 {
		if h == "cloud.example.com" {
			return now - 3600
		}
		return 0
	}
	visitor := append(noHosts("203.0.113.5", "cloud.example.com"), noHosts("203.0.113.6", "cloud.example.com")...)
	visitor[1].ID = 50
	visitor[0].Time, visitor[1].Time = now-14*60, now-14*60
	stranger := noHosts("198.51.100.9", "rarely.example.com", "rarely.example.com", "rarely.example.com", "rarely.example.com",
		"rarely.example.com", "rarely.example.com", "rarely.example.com", "rarely.example.com", "rarely.example.com", "rarely.example.com",
		"other.test", "other.test")
	for i := range stranger {
		stranger[i].ID += 100
	}
	evs := append(visitor, stranger...)
	if at := RoutingDown(evs, seen, now); at != visitor[0].Time {
		t.Fatalf("routing down at %d", at)
	}
	if ds := Evaluate(Input{Now: now, Events: evs, Settings: st, Seen: seen}); len(ds) != 0 {
		t.Fatalf("banned while routing was down: %+v", ds)
	}
	// 15 minutes after the last such request, the rules count again
	visitor[0].Time, visitor[1].Time = now-16*60, now-16*60
	evs = append(visitor, stranger...)
	if RoutingDown(evs, seen, now) != 0 {
		t.Fatal("still down after 15 minutes")
	}
	if ds := Evaluate(Input{Now: now, Events: evs, Settings: st, Seen: seen}); len(ds) == 0 {
		t.Fatalf("rules did not come back: %+v", ds)
	}
}

func seenAt(t0 int64) func(string) int64 {
	return func(h string) int64 {
		if h == "cloud.example.com" {
			return t0
		}
		return 0
	}
}

// What can't pause the rules: one address alone, a name not served for a day
// (a deleted site), a name served again after the miss (routing is back), and
// a name with extra dots that only looks like a site.
func TestRoutingDownNotFaked(t *testing.T) {
	miss := func(ip, host string, at int64) Stored {
		return Stored{ID: at, Event: event.Event{Time: at, Kind: event.NoHost, IP: ip, Detail: host}}
	}
	two := []Stored{miss("203.0.113.5", "cloud.example.com", now-60), miss("203.0.113.6", "cloud.example.com", now-50)}
	if RoutingDown(two, seenAt(now-3600), now) == 0 {
		t.Fatal("two addresses missing a site served an hour ago: not down")
	}
	if RoutingDown(two[:1], seenAt(now-3600), now) != 0 {
		t.Fatal("one address paused the rules")
	}
	if RoutingDown(two, seenAt(now-25*3600), now) != 0 {
		t.Fatal("a site not served for a day paused the rules")
	}
	if RoutingDown(two, seenAt(now-10), now) != 0 {
		t.Fatal("served again after the misses, still down")
	}
	dots := []Stored{miss("203.0.113.5", "cloud.example.com..", now-60), miss("203.0.113.6", "cloud.example.com..", now-50)}
	if RoutingDown(dots, seenAt(now-3600), now) != 0 {
		t.Fatal("extra dots paused the rules")
	}
}
