package main

import (
	"bouncer/engine"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/readers"
	"bouncer/triage"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bouncer/store"
)

// A Pangolin log glob follows the newest match.
func TestNewestMatch(t *testing.T) {
	dir := t.TempDir()
	old, cur := filepath.Join(dir, "pangolin-1.log"), filepath.Join(dir, "pangolin-2.log")
	os.WriteFile(old, []byte("a\n"), 0o644)
	os.WriteFile(cur, []byte("b\n"), 0o644)
	os.Chtimes(old, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	if got := readers.NewestMatch(filepath.Join(dir, "pangolin-*.log")); got != cur {
		t.Fatalf("got %q", got)
	}
	if got := readers.NewestMatch(filepath.Join(dir, "plain.log")); got != filepath.Join(dir, "plain.log") {
		t.Fatalf("a path without a match is kept as it is: %q", got)
	}
}

func TestTokenFromFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "token")
	os.WriteFile(f, []byte("from-file\n"), 0o600)
	envOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if tok, err := apiToken(envOf(map[string]string{"API_TOKEN": " plain ", "API_TOKEN_FILE": f})); err != nil || tok != "from-file" {
		t.Fatalf("file should win: %q %v", tok, err)
	}
	if tok, _ := apiToken(envOf(map[string]string{"API_TOKEN": " plain "})); tok != "plain" {
		t.Fatalf("env: %q", tok)
	}
	if tok, _ := apiToken(envOf(nil)); tok != "" {
		t.Fatalf("none: %q", tok)
	}
	if _, err := apiToken(envOf(map[string]string{"API_TOKEN_FILE": filepath.Join(dir, "missing")})); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestSeedOpenPorts(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := seedOpenPorts(st, "22/tcp, 51820/udp"); err != nil {
		t.Fatal(err)
	}
	if err := seedOpenPorts(st, "22/tcp, 51820/udp"); err != nil {
		t.Fatal(err)
	}
	m, _ := st.ManualServices()
	if len(m) != 1 || m[0].Name != "From OPEN_PORTS" || len(m[0].Ports) != 2 || !m[0].Country || !m[0].Lists {
		t.Fatalf("got %+v", m)
	}
	st.DeleteService(m[0].ID)
	seedOpenPorts(st, "22/tcp")
	if m, _ := st.ManualServices(); len(m) != 0 {
		t.Fatalf("seeded again after the owner removed it: %+v", m)
	}
	if err := seedOpenPorts(st, "22"); err == nil {
		t.Fatal("bad OPEN_PORTS accepted")
	}
}

func TestPageURL(t *testing.T) {
	for listen, want := range map[string]string{
		"10.0.0.1:47233": "http://10.0.0.1:47233/", "[fd00::1]:47233": "http://[fd00::1]:47233/",
		":47233": "", "0.0.0.0:47233": "", "[::]:47233": "", "nonsense": "",
	} {
		if got := pageURL(listen); got != want {
			t.Errorf("%q: got %q want %q", listen, got, want)
		}
	}
}

func TestBuildChecksPorts(t *testing.T) {
	env := map[string]string{"SSH_PORT": "2022"}
	cs, err := buildChecks(func(k string) string { return env[k] }, nil, firewall.NFT{})
	if err != nil {
		t.Fatal(err)
	}
	if cs["sshd"].What != "sshd listens on 2022/tcp" || cs["traefik"].What != "Traefik answers on 443/tcp" {
		t.Fatalf("%q %q", cs["sshd"].What, cs["traefik"].What)
	}
	if cs["pangolin"].Run != nil {
		t.Fatal("pangolin can't be checked from here")
	}
	for _, bad := range []string{"0", "70000", "ssh"} {
		env["TRAEFIK_PORT"] = bad
		if _, err := buildChecks(func(k string) string { return env[k] }, nil, firewall.NFT{}); err == nil {
			t.Fatalf("TRAEFIK_PORT=%s accepted", bad)
		}
	}
}

// Docker's networks are not in the default: a container must not reach the page.
func TestAllowNetDefault(t *testing.T) {
	nets, def, err := allowNets(func(string) string { return "" })
	if err != nil || !def {
		t.Fatal(err, def)
	}
	for _, p := range nets {
		if p.Overlaps(netip.MustParsePrefix("172.17.0.0/16")) {
			t.Fatalf("default holds %s, Docker's range", p)
		}
	}
	nets, def, err = allowNets(func(string) string { return "10.0.0.0/24" })
	if err != nil || def || len(nets) != 1 {
		t.Fatal(nets, def, err)
	}
	if _, _, err := allowNets(func(string) string { return "nonsense" }); err == nil {
		t.Fatal("bad value accepted")
	}
}

// The Logs tab hears what a reader's parser counts a line as.
func TestKindOf(t *testing.T) {
	k := kindOf(func(l string) (event.Event, bool) {
		return event.Event{Kind: event.Probe}, l == "x"
	})
	if k("x") != "probe" || k("y") != "" {
		t.Fatal(k("x"), k("y"))
	}
}

// The reader gets the trap names from the settings.
func TestWebRulesTrapNames(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s, _ := st.Settings()
	s.TrapNames = []string{"*.lab.example.com"}
	st.SaveSettings(s)
	r := (&webRules{st: st}).get()
	ev, ok := readers.ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"x.lab.example.com","DownstreamStatus":404,"RequestPath":"/"}`, r)
	if !ok || ev.Kind != event.TrapName {
		t.Fatalf("%v %+v", ok, ev)
	}
}

// With the trap-name rule off (switched off or count 0), a request for a trap
// name counts as whatever else it is.
func TestWebRulesTrapNamesOff(t *testing.T) {
	for _, mod := range []func(*store.Settings){
		func(s *store.Settings) { s.RulesOff = []string{"trapName"} },
		func(s *store.Settings) { s.TrapName.Count = 0 },
	} {
		st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
		if err != nil {
			t.Fatal(err)
		}
		s, _ := st.Settings()
		s.TrapNames = []string{"*.lab.example.com"}
		mod(&s)
		st.SaveSettings(s)
		r := (&webRules{st: st}).get()
		ev, ok := readers.ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"x.lab.example.com","RouterName":"x@http","DownstreamStatus":404,"RequestPath":"/.env"}`, r)
		st.Close()
		if !ok || ev.Kind != event.Probe {
			t.Fatalf("%v %+v", ok, ev)
		}
	}
}

// At start the answered paths are read back from the end of Traefik's log, so
// a learned probe pattern can't cover them after a restart.
func TestLearnSitesFillsPaths(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(log, []byte(`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":200,"RequestPath":"/api/health","StartUTC":"2026-12-18T20:24:05Z"}`+"\n"), 0o644)
	paths := &engine.Paths{}
	profiles := triage.New()
	learnSites(st, log, &engine.Sites{}, &engine.Served{}, paths, &readers.Fields{}, &readers.Resources{}, profiles.Saw)
	if p := profiles.Get(netip.MustParsePrefix("203.0.113.5/32"), 1797560645); p.Answered != 1 {
		t.Fatalf("Triage not filled: %+v", p)
	}
	if !paths.Snapshot().Covers("/api/health") {
		t.Fatal("not filled")
	}
}

// Logins and known apps outlive a restart: stored as they are seen, put back
// before the log is replayed.
func TestPersonSignsSurviveRestart(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	before, _ := startProfiles(st, 1000)
	before.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/identity/connect/token", Login: "Vaultwarden", Time: 1000})
	after, _ := startProfiles(st, 1000+600) // a restart ten minutes later
	g := after.Get(netip.MustParsePrefix("203.0.113.5/32"), 1000+600)
	if len(g.Logins) != 1 || g.Logins[0] != "Vaultwarden" {
		t.Fatalf("after a restart %+v", g)
	}
}

// The first start counts the last 24 hours from the end of the log. A later one
// goes on with what was saved, and the same lines don't count twice.
func TestProfilesCountOnce(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	log := filepath.Join(t.TempDir(), "access.log")
	line := `{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":200,"RequestPath":"/","StartUTC":"2026-12-18T20:24:05Z"}` + "\n"
	os.WriteFile(log, []byte(strings.Repeat(line, 3)), 0o644)
	const now = 1797560645 + 60
	start := func(at int64) (*triage.Profiles, bool) {
		p, fromLog := startProfiles(st, at)
		learnSites(st, log, &engine.Sites{}, &engine.Served{}, &engine.Paths{}, &readers.Fields{}, &readers.Resources{}, fromLog)
		return p, fromLog == nil
	}
	count := func(p *triage.Profiles, at int64) int {
		return p.Get(netip.MustParsePrefix("203.0.113.5/32"), at).Answered
	}
	first, kept := start(now)
	if n := count(first, now); kept || n != 3 {
		t.Fatalf("first start: kept %v, %d answers", kept, n)
	}
	if err := first.Flush(func(ps []triage.Saved) error { return st.SaveProfiles(ps, now-triage.Window) }); err != nil {
		t.Fatal(err)
	}
	again, kept := start(now + 60)
	if n := count(again, now+60); !kept || n != 3 {
		t.Fatalf("second start: kept %v, %d answers", kept, n)
	}
	// away for longer than a day: the log again
	if _, kept := start(now + 2*86400); kept {
		t.Fatal("kept what is over a day old")
	}
}

// A saved change counts from the next line on: a probe pattern just dropped
// doesn't catch the same person again.
func TestWebRulesFollowASave(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rules := &webRules{st: st}
	line := `{"ClientAddr":"203.0.113.5:1","RequestHost":"chat.example.com","RouterName":"chat@http","DownstreamStatus":200,"RequestPath":"/config.json","StartUTC":"2026-12-18T20:24:05Z"}`
	probe := func() bool {
		_, ok := readers.ParseTraefik(line, rules.get())
		return ok
	}
	s, _ := st.Settings()
	was := s.ProbePaths
	s.ProbePaths = append(slices.Clone(was), "/config.js")
	st.SaveSettings(s)
	if !probe() {
		t.Fatal("not a probe")
	}
	s.ProbePaths = was
	st.SaveSettings(s)
	if probe() {
		t.Fatal("still a probe after the pattern went")
	}
}

func TestCrowdSecSwitch(t *testing.T) {
	for v, want := range map[string]bool{"": false, "off": false, "false": false, "no": false, "0": false, "on": true, "True": true, " yes ": true, "1": true} {
		t.Setenv("CROWDSEC", v)
		if c, err := crowdsec(); err != nil || (c != nil) != want {
			t.Errorf("CROWDSEC=%q: %v %v", v, c, err)
		} else if want && c.Path != "/host/crowdsec/crowdsec.db" {
			t.Errorf("path %q", c.Path)
		}
	}
	t.Setenv("CROWDSEC", "maybe")
	if _, err := crowdsec(); err == nil {
		t.Error("CROWDSEC=maybe was accepted")
	}
	os.Unsetenv("CROWDSEC")
	if c, err := crowdsec(); c != nil || err != nil {
		t.Errorf("not set: %v %v", c, err)
	}
}

// Names Pangolin's catch-all routers answered were kept as sites until 0.30, so
// asking for them counted for nothing: they go, real sites stay.
func TestLearnSitesForgetsCaught(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	at := time.Now().Unix() - 600
	stamp := func(d int64) string { return time.Unix(at+d, 0).UTC().Format(time.RFC3339) }
	line := func(router, host string, status int, d int64) string {
		return fmt.Sprintf(`{"ClientAddr":"203.0.113.5:1","RequestHost":%q,"RouterName":%q,"DownstreamStatus":%d,"RequestPath":"/","StartUTC":%q}`+"\n", host, router, status, stamp(d))
	}
	log := filepath.Join(t.TempDir(), "access.log")
	os.WriteFile(log, []byte(line("pangolin-catch-all-http@http", "192.0.2.1", 301, 0)+line("pangolin-catch-all-http@http", "wiki.example.com", 301, 1)+
		line("34-My-Wiki-router@http", "wiki.example.com", 200, 2)+line("pangolin-catch-all-https@http", "off.example.com", 404, 3)), 0o644)
	// as 0.30 left them; off.example.com is a site switched off this week, still asked for
	st.SaveSites(map[string]int64{"192.0.2.1": at, "wiki.example.com": at + 2, "off.example.com": at - 5*86400})
	sites, resources := &engine.Sites{Now: func() int64 { return at + 600 }}, &readers.Resources{KV: st}
	sites.Load(st)
	learnSites(st, log, sites, &engine.Served{}, &engine.Paths{}, &readers.Fields{}, resources, nil)
	if got := fmt.Sprint(sites.Names()); got != "[off.example.com wiki.example.com]" {
		t.Errorf("sites %s", got)
	}
	if saved, _ := st.Sites(0); saved["192.0.2.1"] != 0 {
		t.Errorf("still saved: %v", saved)
	}
	if resources.Names()["34"] != "My-Wiki" {
		t.Errorf("resources %v", resources.Names())
	}
}
