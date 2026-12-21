package detect

import (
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
	// Evaluate is unchanged by it: the same decisions either way.
	if d := Evaluate(Input{Now: now, Events: b.evs, Settings: st}); len(d) == 0 {
		t.Error("no decisions")
	}
}

// Multi counts different kinds of attack: one kind is none of it.
func TestScoresMultiNeedsTwoKinds(t *testing.T) {
	var b evb
	b.add(now-10, event.NoHost, "203.0.113.5", "192.0.2.1")          // one kind
	b.add(now-20, event.NoHost, "198.51.100.7", "192.0.2.1")         // two kinds
	b.add(now-10, event.Exploit, "198.51.100.7", "/?q=${jndi:ldap}") // the second
	got := Scores(Input{Now: now, Events: b.evs, Settings: DefaultSettings})
	for _, s := range got {
		if s.Rule != "multi" {
			continue
		}
		switch s.Network {
		case "203.0.113.5/32":
			t.Errorf("one kind scored as multi: %+v", s)
		case "198.51.100.7/32":
			if s.Count != 2 || s.Reason != "2 different kinds of attack within 60 minutes: unknown site names, exploit strings" {
				t.Errorf("multi %+v", s)
			}
		}
	}
}
