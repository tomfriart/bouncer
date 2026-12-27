package engine

import (
	"strings"
	"testing"

	"bouncer/store"
)

// sharedNet: 203.0.113.0/24 is a network many people browse through.
func sharedNet(v *env) {
	v.e.Shared = func(ip string) bool { return strings.HasPrefix(ip, "203.0.113.") }
	v.e.Hosting = func(ip string) bool { return !v.e.Shared(ip) }
}

// Hard proof on a shared network: the first home length every time, as the next
// one there is someone else.
func TestSharedNetworkNeverClimbs(t *testing.T) {
	v := setup(t, false)
	v.src.name = "traefik"
	sharedNet(v)
	for i := 1; i <= 4; i++ {
		v.probe(tripIP)
		v.round(t)
		b := v.ban(t)
		if b == nil || !b.Active || b.Expires == nil || *b.Expires-b.Created != 3*days {
			t.Fatalf("ban %d: %+v", i, b)
		}
		v.now = *b.Expires
		v.round(t)
		if b = v.ban(t); b.Active {
			t.Fatalf("ban %d didn't end: %+v", i, b)
		}
		v.now += 100
	}
}

// Uncertain evidence climbs, but not past that length.
func TestSharedNetworkUnsureStops(t *testing.T) {
	v := unsure(t, false)
	sharedNet(v)
	st, _ := v.st.Settings()
	for step, want := range map[int]int64{1: minute, 3: 10 * minute, 4: days, 5: 3 * days, 6: 3 * days} {
		if got := v.e.stepSecs(st, tripNet, step); got != want {
			t.Errorf("step %d: %d s, want %d", step, got, want)
		}
		if got, want := v.e.stepSecs(st, "198.51.100.5/32", step), stepSecs(st, step); got != want {
			t.Errorf("another network, step %d: %d s, want %d", step, got, want)
		}
	}
	v.onStep(t, tripNet, 5)
	if l, err := v.e.Length(v.ban(t)); err != nil || l.Next != 3*days/60 {
		t.Errorf("the next one: %+v %v", l, err)
	}
}

// Five banned addresses there never ban the /24.
func TestSharedNetworkNoRange(t *testing.T) {
	v := setup(t, false)
	v.src.name = "traefik"
	sharedNet(v)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.5", "203.0.113.6"} {
		v.probe(ip)
	}
	v.round(t)
	v.now += minute
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.0/24"); b != nil {
		t.Errorf("the range is banned: %+v", b)
	}
}

// Bans from before are shortened; those of the owner, and their end dates, stay.
func TestSharedNetworkOldBans(t *testing.T) {
	v := setup(t, false)
	sharedNet(v)
	month, year := v.now+20*days, v.now+365*days
	put := func(b store.Ban) {
		t.Helper()
		b.Created, b.Started, b.Active = v.now-2*days, v.now-2*days, true
		if err := v.st.PutBan(&b); err != nil {
			t.Fatal(err)
		}
	}
	put(store.Ban{Network: "203.0.113.1/32", Source: "rule", Rule: "probe", Strikes: 1, Expires: &month})
	put(store.Ban{Network: "203.0.113.2/32", Source: "rule", Rule: "probe", Strikes: 3})
	put(store.Ban{Network: "203.0.113.3/32", Source: "rule", Rule: "probe", Strikes: 1, Expires: &year, HandSet: true})
	put(store.Ban{Network: "203.0.113.4/32", Source: "manual"})
	put(store.Ban{Network: "198.51.100.9/32", Source: "rule", Rule: "probe", Strikes: 1, Expires: &month})
	v.round(t)
	end := func(n string) int64 {
		b, _ := v.st.BanByNetwork(n)
		if b == nil || !b.Active {
			t.Fatalf("%s: %+v", n, b)
		}
		if b.Expires == nil {
			return 0
		}
		return *b.Expires
	}
	for n, want := range map[string]int64{"203.0.113.1/32": v.now + days, "203.0.113.2/32": v.now + days, "203.0.113.3/32": year, "203.0.113.4/32": 0, "198.51.100.9/32": month} {
		if got := end(n); got != want {
			t.Errorf("%s ends %d, want %d", n, got, want)
		}
	}
}

// With "these bans end" turned off the owner wants them for good, there too.
func TestSharedNetworkForGood(t *testing.T) {
	v := setup(t, false)
	v.src.name = "traefik"
	sharedNet(v)
	st, _ := v.st.Settings()
	st.Escalate = false
	v.st.SaveSettings(st)
	v.probe(tripIP)
	v.round(t)
	v.round(t)
	if b := v.ban(t); b == nil || !b.Active || b.Expires != nil {
		t.Errorf("%+v", b)
	}
}
