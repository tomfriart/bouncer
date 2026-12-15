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
	if d.Reason != "2 different kinds of attack within 60 minutes" {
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
