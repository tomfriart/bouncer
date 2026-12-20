package store

import (
	"path/filepath"
	"slices"
	"testing"

	"bouncer/internal/store019"
	"bouncer/modes"
)

// A database this version wrote opens in 0.19.1 with what 0.19.1 knows:
// bans, reviews, the allowlist, people, settings, the Off button and the
// service switches. A rule or service in Watch is off to 0.19.1 (it bans
// nothing for it).
func TestRollbackTo019(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st := openAt(t, path)
	now := nowUnix()
	if err := st.PutBan(&Ban{Network: "203.0.113.5/32", Source: "rule", Rule: "ssh", Reason: "ssh", Created: now, Started: now, Active: true, Strikes: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddReview(Review{Network: "198.51.100.7/32", Created: now, Rule: "web", Reason: "web", Why: "unsure"}); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetAllow("192.0.2.0/24", "office", true))
	must(st.SetAllow("192.0.2.200/32", "old", false))
	must(st.MarkPerson("198.51.100.9/32", "you marked it as a person", now+86400))
	must(st.SetMode("rule:ssh", modes.Watch, now))
	must(st.SetMode("rule:web", modes.Off, now))
	must(st.SetMode("port:443/tcp", modes.Watch, now))
	must(st.SetAllOff(true, now))
	s, _ := st.Settings()
	s.FirstDays = 77
	must(st.SaveSettings(s))
	must(st.SetMode("rule:probe", modes.Watch, now)) // after the settings: the modes win
	st.Close()

	old, err := store019.Open(path)
	if err != nil {
		t.Fatalf("0.19.1 can't open it: %v", err)
	}
	defer old.Close()
	if b, _ := old.ActiveBans(); len(b) != 1 || b[0].Network != "203.0.113.5/32" {
		t.Errorf("bans: %+v", b)
	}
	if r, _ := old.OpenReviews(); len(r) != 1 || r[0].Network != "198.51.100.7/32" {
		t.Errorf("reviews: %+v", r)
	}
	if a, _ := old.Allowlist(); !slices.Equal(a, []string{"192.0.2.0/24"}) {
		t.Errorf("allowlist: %q", a)
	}
	if _, ok := old.Marked("198.51.100.9/32", now); !ok {
		t.Error("the person mark is lost")
	}
	os, err := old.Settings()
	if err != nil {
		t.Fatal(err)
	}
	if os.FirstDays != 77 || !os.DryRun { // a new database starts in Watch: dry run
		t.Errorf("settings: first days %d, dry run %v", os.FirstDays, os.DryRun)
	}
	for _, k := range []string{"ssh", "web", "probe"} {
		if !slices.Contains(os.RulesOff, k) {
			t.Errorf("rule %s isn't off in 0.19.1: %q", k, os.RulesOff)
		}
	}
	if v, _ := old.Get("off"); v != "1" {
		t.Errorf("the Off button: %q", v)
	}
	p, _ := old.PortOff()
	if !p["443/tcp"].Off {
		t.Errorf("the service switch: %+v", p)
	}
}

// Turning back on, unmarking and removing also reach 0.19.1.
func TestRollbackTo019AfterUndo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st := openAt(t, path)
	now := nowUnix()
	st.SetMode(modes.All, modes.Enforce, now) // so that Watch at the end is a change
	st.SetAllow("192.0.2.0/24", "office", true)
	st.MarkPerson("198.51.100.9/32", "you marked it as a person", now+86400)
	st.SetMode("port:443/tcp", modes.Watch, now)
	st.SetAllOff(true, now)
	st.DeleteAllow("192.0.2.0/24")
	st.UnmarkPerson("198.51.100.9/32")
	st.SetMode("port:443/tcp", modes.Enforce, now+1)
	st.SetAllOff(false, now+1)
	st.SetMode(modes.All, modes.Watch, now+2)
	st.Close()

	old, err := store019.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if a, _ := old.Allowlist(); len(a) != 0 {
		t.Errorf("allowlist: %q", a)
	}
	if _, ok := old.Marked("198.51.100.9/32", now); ok {
		t.Error("still a person")
	}
	if v, _ := old.Get("off"); v == "1" {
		t.Error("still off")
	}
	if p, _ := old.PortOff(); p["443/tcp"].Off {
		t.Errorf("the service is still off: %+v", p)
	}
	if s, _ := old.Settings(); !s.DryRun {
		t.Error("Watch isn't dry run in 0.19.1")
	}
}
