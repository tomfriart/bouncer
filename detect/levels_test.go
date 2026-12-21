package detect

import (
	"testing"

	"bouncer/event"
)

// Careful needs twice the counts, strict half (at least 1); minutes stay.
func TestLevels(t *testing.T) {
	s := DefaultSettings
	for _, c := range Categories {
		if got := Level(s, c.ID); got != "normal" {
			t.Errorf("%s by default: %s", c.ID, got)
		}
	}
	SetLevel(&s, "web", "careful")
	if s.Web != (Threshold{80, 10}) || s.NoHost != (Threshold{4, 60}) || s.Burst != (Burst{20, 2}) || Level(s, "web") != "careful" {
		t.Errorf("careful web: %+v %+v %+v", s.Web, s.NoHost, s.Burst)
	}
	SetLevel(&s, "ssh", "strict")
	if s.SSH != (Threshold{2, 10}) || Level(s, "ssh") != "strict" {
		t.Errorf("strict ssh: %+v", s.SSH)
	}
	s.Login.Count = 7
	if Level(s, "logins") != "custom" {
		t.Errorf("changed count: %s", Level(s, "logins"))
	}
	if SetLevel(&s, "logins", "bogus") || SetLevel(&s, "nothing", "normal") {
		t.Error("unknown level or category taken")
	}
}

// An event's worth: certain kinds 100, the others 100 ÷ their rule's count.
func TestWorth(t *testing.T) {
	s := DefaultSettings
	s.SSH.Count = 5
	s.Web.Count = 40
	for k, want := range map[event.Kind]float64{event.Probe: 100, event.Exploit: 100, event.TrapName: 100, event.SSH: 20, event.Web: 2.5, event.Scan: 100.0 / 30} {
		if got := Worth(s, k); got != want {
			t.Errorf("%s: %v, want %v", k, got, want)
		}
	}
	s.Agent.Count = 2 // scanner tools are uncertain: their own count
	if Worth(s, event.Agent) != 50 {
		t.Errorf("agent %v", Worth(s, event.Agent))
	}
	s.SSH.Count = 0 // a rule switched off: worth nothing
	if Worth(s, event.SSH) != 0 {
		t.Error("ssh off")
	}
}
