package engine

import (
	"strings"
	"testing"

	"bouncer/modes"
)

// A rule in Watch lists what it would ban; the other rules still ban.
func TestRuleInWatchListsOnly(t *testing.T) {
	v := setup(t, false)
	v.e.Hosting = func(string) bool { return true }
	if err := v.st.SetMode("rule:ssh", modes.Watch, v.now); err != nil {
		t.Fatal(err)
	}
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned by a rule in Watch: %+v", b)
	}
	if p := v.e.Pending(); len(p) != 1 || p[0].Network != "203.0.113.5/32" {
		t.Fatalf("pending %+v", p)
	}
	if strings.Contains(banSet(v.fw.last()), "203.0.113.5") {
		t.Fatal("in the table")
	}
	v.st.SetMode("rule:ssh", modes.Enforce, v.now)
	v.now += 60
	v.ssh("203.0.113.6", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || !b.Active {
		t.Fatalf("not banned with the rule enforcing: %+v", b)
	}
}

// Everything Off: nothing is banned.
func TestEverythingOffBansNothing(t *testing.T) {
	v := setup(t, false)
	if err := v.e.SetOff(v.ctx, true); err != nil {
		t.Fatal(err)
	}
	if !v.e.Off() || v.st.Mode(modes.All) != modes.Off {
		t.Fatal("not off")
	}
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned while off: %+v", b)
	}
	v.e.SetOff(v.ctx, false)
	if v.st.Mode(modes.All) != modes.Enforce {
		t.Fatalf("back on in %q", v.st.Mode(modes.All))
	}
}

// NeverBan answers with the kind for each source of the list.
func TestNeverBanKinds(t *testing.T) {
	v := setup(t, false)
	v.e.Served = &Served{Now: func() int64 { return v.now }}
	for d := int64(1); d <= 3; d++ {
		v.e.Served.Saw("198.51.100.50", "/library", v.now-d*86400)
	}
	v.st.SetAllow("198.51.100.200", "my other server", true)
	v.st.MarkPerson("192.0.2.33/32", "you marked it as a person", v.now+86400)
	v.st.MarkPerson("192.0.2.34/32", "you marked it as a person", v.now-1)
	for n, want := range map[string]string{
		"198.51.100.200": "allowed",
		"192.0.2.77":     "home",
		"192.0.2.33":     "person",
		"198.51.100.50":  "regular",
		"10.0.0.1":       "reserved",
		"192.0.2.34":     "", // the mark ended
		"203.0.113.9":    "",
	} {
		nb, ok := v.e.NeverBan(n, v.now)
		if got := nb.Kind; got != want || ok != (want != "") {
			t.Errorf("%s: %q %v (%q), want %q", n, got, ok, nb.Why, want)
		}
	}
}
