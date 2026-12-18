package services

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

const now = int64(1_800_000_000)

func ports(t *testing.T, s string) []Port {
	t.Helper()
	p, err := ParsePorts(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func strs(ps []Port) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ",")
}

func TestParsePorts(t *testing.T) {
	got := ports(t, "25/tcp, 8000-8010/tcp ,51820/udp,25/tcp")
	if strs(got) != "25/tcp,8000-8010/tcp,51820/udp" {
		t.Fatalf("got %s", strs(got))
	}
	if p, err := ParsePorts(""); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	for _, bad := range []string{"25", "0/tcp", "70000/tcp", "25/icmp", "10-5/tcp", "x/tcp"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestPortString(t *testing.T) {
	p := Port{"tcp", 8000, 8010}
	if p.String() != "8000-8010/tcp" || (Port{"udp", 53, 53}).String() != "53/udp" {
		t.Fatal(p.String())
	}
	if !p.Contains("tcp", 8005) || p.Contains("udp", 8005) || p.Contains("tcp", 8011) {
		t.Fatal("Contains")
	}
	b, _ := json.Marshal([]Port{p})
	if string(b) != `["8000-8010/tcp"]` {
		t.Fatalf("json %s", b)
	}
	var back []Port
	if err := json.Unmarshal(b, &back); err != nil || back[0] != p {
		t.Fatalf("back %v %v", back, err)
	}
}

func natFixture(t *testing.T) []Forward {
	t.Helper()
	b, err := os.ReadFile("testdata/nat.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := ParseNAT(b)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseNAT(t *testing.T) {
	f := natFixture(t)
	if len(f) != 3 {
		t.Fatalf("forwards %+v", f)
	}
	want := map[string]string{
		"10.9.0.2":   "25/tcp,110/tcp,143/tcp,465/tcp,587/tcp,993/tcp,995/tcp,4190/tcp",
		"10.9.0.5":   "8000/tcp,8001/tcp,9000-9010/tcp",
		"172.31.0.2": "80/tcp,443/tcp,21820/udp,51820/udp",
	}
	for _, x := range f {
		if strs(x.Ports) != want[x.Dest] {
			t.Errorf("%s: %s", x.Dest, strs(x.Ports))
		}
	}
	if _, err := ParseNAT([]byte("{not json")); err == nil {
		t.Fatal("bad json accepted")
	}
	if f, err := ParseNAT(nil); err != nil || len(f) != 0 {
		t.Fatalf("missing table: %v %v", f, err)
	}
}

func TestParseProcNet(t *testing.T) {
	open := func(n string) *os.File {
		f, err := os.Open("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	got := ParseProcNet(open("tcp"), open("tcp6"), open("udp"), open("udp6"))
	if strs(got) != "22/tcp,80/tcp,443/tcp,51820/udp" {
		t.Fatalf("got %s", strs(got))
	}
}

func svc(r Result, id string) *Service {
	for i := range r.Services {
		if r.Services[i].ID == id {
			return &r.Services[i]
		}
	}
	return nil
}

func has(ps []Port, s string) bool {
	return slices.ContainsFunc(ps, func(p Port) bool { return p.String() == s })
}

func TestBuildPrecedence(t *testing.T) {
	mail := Service{ID: "manual:1", Name: "Mail", Source: "manual", Ports: []Port{{"tcp", 25, 25}}, Country: false, Lists: true}
	r := Build(now, natFixture(t), nil, []Service{mail}, nil, nil)
	if !has(r.CountryExempt, "25/tcp") {
		t.Fatalf("25 not exempt: %s", strs(r.CountryExempt))
	}
	if has(r.CountryExempt, "110/tcp") || has(r.ListsExempt, "25/tcp") {
		t.Fatalf("country %s lists %s", strs(r.CountryExempt), strs(r.ListsExempt))
	}
	if s := svc(r, "fwd:10.9.0.2"); s == nil || s.Name != "Forwarded to 10.9.0.2" || s.Source != "forward" || !s.Country || !s.Lists {
		t.Fatalf("forward service %+v", s)
	}
}

func TestListeningSplitAndDockerProxy(t *testing.T) {
	fwd := []Forward{{Dest: "172.31.0.2", Ports: []Port{{"tcp", 80, 80}, {"tcp", 443, 443}}}}
	r := Build(now, fwd, []Port{{"tcp", 22, 22}, {"tcp", 80, 80}, {"tcp", 443, 443}}, nil, nil, nil)
	if len(r.Services) != 2 {
		t.Fatalf("services %+v", r.Services)
	}
	if s := svc(r, "listen:22/tcp"); s == nil || s.Name != "Listening: 22/tcp" || s.Source != "listening" {
		t.Fatalf("listening %+v", s)
	}
	if strs(r.Open) != "22/tcp,80/tcp,443/tcp" {
		t.Fatalf("open %s", strs(r.Open))
	}
}

func TestVanishedPortStaysOpen(t *testing.T) {
	fwd := []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 25, 25}}}}
	r := Build(now-3600, fwd, nil, nil, nil, nil)
	r = Build(now, nil, nil, nil, r.Seen, nil)
	if !has(r.Open, "25/tcp") {
		t.Fatalf("25 closed an hour after it vanished: %s", strs(r.Open))
	}
	s := svc(r, "fwd:10.9.0.2")
	if s == nil || len(s.Ports) != 0 || !has(s.Gone, "25/tcp") {
		t.Fatalf("service %+v", s)
	}
	if len(r.New) != 0 {
		t.Fatalf("a gone port is new: %s", strs(r.New))
	}
	r = Build(now+Grace, nil, nil, nil, r.Seen, nil)
	if has(r.Open, "25/tcp") || len(r.Services) != 0 || len(r.Seen) != 0 {
		t.Fatalf("still there after the grace period: %+v", r)
	}
}

func TestSwitchesRememberedPerPort(t *testing.T) {
	prefs := map[string]Pref{"25/tcp": {Country: false, Lists: true, Answered: true}}
	r := Build(now, natFixture(t), nil, nil, nil, prefs)
	if !has(r.CountryExempt, "25/tcp") || has(r.CountryExempt, "110/tcp") {
		t.Fatalf("country exempt %s", strs(r.CountryExempt))
	}
	if has(r.New, "25/tcp") || !has(r.New, "110/tcp") {
		t.Fatalf("new %s", strs(r.New))
	}
}

func TestNewDestinationKeepsSwitches(t *testing.T) {
	prefs := map[string]Pref{"25/tcp": {Country: false, Lists: true, Answered: true, Name: "Mail"}}
	r := Build(now, []Forward{{Dest: "10.9.0.3", Ports: []Port{{"tcp", 25, 25}}}}, nil, nil, nil, prefs)
	if !has(r.CountryExempt, "25/tcp") {
		t.Fatal("switch lost with the new destination")
	}
	if s := svc(r, "fwd:10.9.0.3"); s == nil || s.Name != "Mail" || s.Country {
		t.Fatalf("service %+v", s)
	}
}

func TestNewPortsNotice(t *testing.T) {
	manual := Service{ID: "manual:1", Name: "x", Source: "manual", Ports: []Port{{"tcp", 8443, 8443}}, Country: true, Lists: true}
	r := Build(now, []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 25, 25}, {"tcp", 8443, 8443}}}}, nil, []Service{manual}, nil, nil)
	if strs(r.New) != "25/tcp" {
		t.Fatalf("new %s", strs(r.New))
	}
}

func TestNewOnlyForwarded(t *testing.T) {
	r := Build(now, nil, []Port{{"tcp", 22, 22}}, nil, nil, nil)
	if len(r.New) != 0 {
		t.Fatalf("a listening port is announced as a new forward: %s", strs(r.New))
	}
}

// A service added by hand wins per port; the found service has to say so, or
// its switches look like they work.
func TestOverriddenByManual(t *testing.T) {
	fwd := []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 25, 25}, {"tcp", 587, 587}}}}
	manual := []Service{{ID: "manual:1", Name: "From OPEN_PORTS", Ports: []Port{{"tcp", 25, 25}}, Country: true, Lists: true}}
	r := Build(now, fwd, nil, manual, nil, nil)
	var got []Overridden
	for _, s := range r.Services {
		if s.Source == "forward" {
			got = s.Overridden
		}
	}
	if len(got) != 1 || got[0].Port.String() != "25/tcp" || got[0].By != "From OPEN_PORTS" {
		t.Fatalf("got %+v", got)
	}
}

// iptables-nft (UFW's before.rules, Docker) writes DNAT as an xt target, and
// nft's JSON leaves its destination out: real output from a VPS, addresses replaced.
func TestParseNATIptablesNft(t *testing.T) {
	b, err := os.ReadFile("testdata/nat-iptables-nft.json")
	if err != nil {
		t.Fatal(err)
	}
	fw, err := ParseNAT(b)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range fw {
		got[f.Dest] = strs(f.Ports)
	}
	if got["firewall"] != "25/tcp,110/tcp,143/tcp,465/tcp,587/tcp,993/tcp,995/tcp,4190/tcp" ||
		got["docker"] != "80/tcp,443/tcp,21820/udp,51820/udp" || len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	r := Build(now, fw, nil, nil, nil, nil)
	names := map[string]string{}
	for _, s := range r.Services {
		names[s.ID] = s.Name
	}
	if names["fwd:firewall"] != "Forwarded by the firewall" || names["fwd:docker"] != "Published by Docker" {
		t.Fatalf("names %v", names)
	}
}

func TestCountNATRules(t *testing.T) {
	b, _ := os.ReadFile("testdata/nat-iptables-nft.json")
	if n := CountNATRules(b, nil); n != 18 {
		t.Fatalf("got %d rules", n)
	}
	if n := CountNATRules([]byte("{bad")); n != 0 {
		t.Fatalf("bad json: %d", n)
	}
}

// A service whose ports have all gone is sent with an empty list, never null:
// the page joins it.
func TestGoneServicePortsNotNull(t *testing.T) {
	fwd := []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 25, 25}}}}
	r := Build(now-3600, fwd, nil, nil, nil, nil)
	r = Build(now, nil, nil, nil, r.Seen, nil)
	b, _ := json.Marshal(svc(r, "fwd:10.9.0.2"))
	if !strings.Contains(string(b), `"ports":[]`) {
		t.Fatalf("%s", b)
	}
}

// Bouncer off for a service: its ports go to Off, the service says so, and
// the state of a port is that of the service that decides it (by hand first).
func TestApplyOff(t *testing.T) {
	manual := Service{ID: "manual:1", Name: "Web", Source: "manual", Ports: []Port{{"tcp", 443, 443}}, Country: true, Lists: true}
	fwd := []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 25, 25}, {"tcp", 443, 443}}}}
	r := Build(now, fwd, []Port{{"tcp", 2022, 2022}}, []Service{manual}, nil, nil)
	r.ApplyOff(map[string]Off{
		"443/tcp":  {Off: true, Since: now - 60}, // decided by the manual service
		"25/tcp":   {OnSince: now - 30},          // turned on again
		"2022/tcp": {Off: true, Since: now - 10}, // the listening port
	})
	if strs(r.Off) != "443/tcp,2022/tcp" {
		t.Fatalf("off ports %s", strs(r.Off))
	}
	if s := svc(r, "manual:1"); s.Bouncer || s.OffSince != now-60 {
		t.Fatalf("manual %+v", s)
	}
	if s := svc(r, "fwd:10.9.0.2"); !s.Bouncer || s.OnSince != now-30 {
		t.Fatalf("forward %+v", s)
	}
	if off, since := r.OffState("tcp", 25); off || since != now-30 {
		t.Fatalf("25: %v %d", off, since)
	}
	if off, _ := r.OffState("tcp", 443); !off {
		t.Fatal("443 not off")
	}
	if off, _ := r.OffState("tcp", 9999); off {
		t.Fatal("a port of no service is off")
	}
	if n := r.ServiceName("tcp", 2022); n != "Listening: 2022/tcp" {
		t.Fatalf("name %q", n)
	}
}

// A range that partly overlaps a port of a service that wins keeps its own
// choices for the rest of the range.
func TestPartialOverlap(t *testing.T) {
	manual := Service{ID: "manual:1", Name: "One", Source: "manual", Ports: []Port{{"tcp", 8005, 8005}}, Country: true, Lists: true}
	fwd := []Forward{{Dest: "10.9.0.2", Ports: []Port{{"tcp", 8000, 8010}}}}
	r := Build(now, fwd, nil, []Service{manual}, nil, map[string]Pref{"8000-8010/tcp": {Country: false, Lists: true}})
	if strs(r.CountryExempt) != "8000-8004/tcp,8006-8010/tcp" {
		t.Fatalf("country exempt %s", strs(r.CountryExempt))
	}
	r.ApplyOff(map[string]Off{"8000-8010/tcp": {Off: true, Since: now - 60}})
	if strs(r.Off) != "8000-8004/tcp,8006-8010/tcp" {
		t.Fatalf("off %s", strs(r.Off))
	}
	if off, _ := r.OffState("tcp", 8003); !off {
		t.Fatal("8003 on")
	}
	if off, _ := r.OffState("tcp", 8005); off {
		t.Fatal("8005 of the manual service off")
	}
	if n := r.ServiceName("tcp", 8010); n == "" {
		t.Fatal("8010 has no service")
	}
}
