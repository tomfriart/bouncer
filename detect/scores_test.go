package detect

import (
	"fmt"
	"testing"

	"bouncer/event"
)

func TestScores(t *testing.T) {
	var b evb
	b.burst(2, 30, event.SSH, "203.0.113.5", same("root")) // 2 of SSH's 3 in 5 minutes
	b.add(now-3600, event.SSH, "203.0.113.5", "root")      // out of the window
	b.add(now-10, event.Probe, "198.51.100.7", "/.env")    // certain
	b.burst(3, 30, event.SSH, "192.0.2.9", same("root"))   // banned already: not scored
	b.burst(4, 10, event.Scan, "198.51.100.8", func(i int) string { return []string{"tcp/1", "tcp/2", "tcp/3", "tcp/3"}[i] })
	st := DefaultSettings
	st.SSH = Threshold{Count: 3, Minutes: 5}
	got := Scores(Input{Now: now, Events: b.evs, Settings: st,
		Bans: []BanInfo{{Network: "192.0.2.9/32", Active: true, Source: "rule"}}})
	find := func(net, setting string) *Score {
		for i := range got {
			if got[i].Network == net && got[i].Setting == setting {
				return &got[i]
			}
		}
		return nil
	}
	if s := find("203.0.113.5/32", "ssh"); s == nil || s.Count != 2 || s.Need != 3 || len(s.EvidenceIDs) != 2 {
		t.Errorf("ssh %+v", s)
	}
	if s := find("198.51.100.7/32", "probe"); s == nil || s.Count != 1 || s.Need != 1 || !CertainRules[s.Rule] {
		t.Errorf("probe %+v", s)
	}
	if s := find("198.51.100.8/32", "scanPorts"); s == nil || s.Count != 3 { // distinct ports
		t.Errorf("scan ports %+v", s)
	}
	if s := find("198.51.100.8/32", "scanEvents"); s == nil || s.Count != 4 {
		t.Errorf("scan events %+v", s)
	}
	for _, s := range got {
		if s.Network == "192.0.2.9/32" {
			t.Errorf("a banned address scored: %+v", s)
		}
	}
}

// The reason says what people here do, once that is known.
func TestReasonNamesTheMost(t *testing.T) {
	st := DefaultSettings
	st.OwnDomains, st.NoHostOwn = []string{"example.com"}, Threshold{5, 10}
	var evs []Stored
	for i := 0; i < 6; i++ {
		host := fmt.Sprintf("old%d.example.com", i)
		evs = append(evs, Stored{ID: int64(i + 1), Event: event.Event{Time: 1000 + int64(i), Kind: event.NoHost, IP: "203.0.113.5", Detail: host, Host: host, Page: "/"}})
	}
	for _, c := range []struct {
		most map[string]int
		want string
	}{
		{nil, "6 different unknown names under your domains within 10 minutes"},
		{map[string]int{"nohost": 1}, "6 different unknown names under your domains within 10 minutes"},
		{map[string]int{"nohostOwn": 2}, "6 different unknown names under your domains within 10 minutes; no person here ever did more than 2"},
		{map[string]int{"nohostOwn": 0}, "6 different unknown names under your domains within 10 minutes; no person here ever did that"},
		{map[string]int{"nohostOwn": 6}, "6 different unknown names under your domains within 10 minutes"},
	} {
		got := ""
		for _, s := range Scores(Input{Now: 1100, Events: evs, Settings: st, Most: c.most}) {
			if s.Rule == "owndomain" {
				got = s.Reason
			}
		}
		if got != c.want {
			t.Errorf("%v:\n%s\n%s", c.most, got, c.want)
		}
	}
	evs = evs[:0]
	for i := 0; i < 12; i++ {
		evs = append(evs, Stored{ID: int64(i + 1), Event: event.Event{Time: 1000, Kind: event.Web, IP: "203.0.113.5", Detail: "404 /x", Host: "www.example.com", Page: fmt.Sprintf("/p/%c", 'a'+i)}})
	}
	for _, s := range Scores(Input{Now: 1100, Events: evs, Settings: st, Most: map[string]int{"burst": 5, "web": 12}}) {
		if s.Rule == "burst" && s.Reason != "12 different refused requests within 2 seconds; no person here ever did more than 5" || s.Rule == "web" && s.Reason != "12 different refused pages within 10 minutes" {
			t.Errorf("%s: %s", s.Rule, s.Reason)
		}
	}
}
