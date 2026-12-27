package engine

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/store"
)

// nights is an engine whose people were here on the last three days, with the
// owner's limits at 20 and 15.
func nights(t *testing.T) *env {
	t.Helper()
	v := taught(t)
	v.now = time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC).Unix()
	s, _ := v.st.Settings()
	s.NoHost, s.NoHostOwn = detect.Threshold{Count: 20, Minutes: 60}, detect.Threshold{Count: 15, Minutes: 10}
	s.Web, s.Burst = detect.Threshold{Count: 40, Minutes: 10}, detect.Burst{Count: 15, Seconds: 2}
	v.st.SaveSettings(s)
	v.e.Sites.Saw(chat, v.now)
	var ds []store.PersonDay
	for i := int64(1); i <= 3; i++ {
		ds = append(ds, store.PersonDay{Network: tripNet, Day: v.now/86400 - i, Why: "home"})
	}
	if err := v.st.AddPersonDays(ds); err != nil {
		t.Fatal(err)
	}
	return v
}

// logged puts what an address asked for in the log, without the engine judging
// it.
func (v *env) logged(t *testing.T, at int64, ip string, kind event.Kind, host, page string) {
	t.Helper()
	detail := host
	if kind != event.NoHost {
		detail = page
		if kind == event.Web {
			detail = "404 " + page
		}
	}
	if _, err := v.st.AddEvents("x", fmt.Sprint(at, ip, host, page), []event.Event{{Time: at, Kind: kind, IP: ip, Detail: detail, Host: host, Page: page, Source: "traefik"}}); err != nil {
		t.Fatal(err)
	}
}

// inForce are the counts of the rules that learn, as the engine uses them.
func (v *env) inForce(t *testing.T) [4]int {
	t.Helper()
	s, err := v.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	s, _ = v.e.effective(s)
	return [4]int{s.NoHost.Count, s.NoHostOwn.Count, s.Web.Count, s.Burst.Count}
}

func (v *env) night(t *testing.T) {
	t.Helper()
	if err := v.e.Night(v.now); err != nil {
		t.Fatal(err)
	}
}

// At four in the morning, once. After a night bouncer was off, at the next
// start, once.
func TestNightRunsOnceADay(t *testing.T) {
	v := nights(t)
	at := func(day, hour, minute int) int {
		t.Helper()
		now := time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
		v.now = now.Unix()
		v.e.MaybeNight(now)
		return v.inForce(t)[0]
	}
	for _, c := range []struct{ day, hour, minute, want int }{
		{22, 10, 0, 15}, // the first start
		{22, 10, 1, 15},
		{23, 3, 59, 15},
		{23, 4, 0, 12},
		{23, 4, 1, 12},
		{23, 23, 59, 12},
		{25, 10, 0, 9}, // it was off on the 24th
		{25, 10, 1, 9},
		{26, 3, 59, 9},
		{26, 4, 0, 7},
	} {
		if got := at(c.day, c.hour, c.minute); got != c.want {
			t.Fatalf("22 → %d Dec %02d:%02d: %d unknown names, want %d", c.day, c.hour, c.minute, got, c.want)
		}
	}
}

// By itself, without a word from the owner: what people at home ask for in vain
// is normal, and goes again when nobody did for 90 days.
func TestNightLearnsRequests(t *testing.T) {
	v := nights(t)
	v.logged(t, v.now-86400, tripIP, event.Web, chat, "/api/ios/config")
	v.logged(t, v.now-86400, "203.0.113.99", event.Web, chat, "/api/other") // nobody we know
	v.night(t)
	if got := v.normals(t); !slices.Equal(got, []string{chat + " /api/ios/config"}) {
		t.Fatalf("normal here: %q", got)
	}
	if n := v.e.normal(); !n(detect.Asked{Host: chat, Page: "/api/ios/config"}) || n(detect.Asked{Host: chat, Page: "/api/other"}) {
		t.Fatal("not in force")
	}
	v.now += 88 * days
	v.night(t)
	if len(v.normals(t)) != 1 {
		t.Fatal("forgotten within 90 days")
	}
	v.now += 2 * days
	v.night(t)
	if len(v.normals(t)) != 0 || v.e.normal()(detect.Asked{Host: chat, Page: "/api/ios/config"}) {
		t.Fatal("still normal after 90 days without use")
	}
}

// A change that would have banned someone who comes here often is dropped,
// with room for one bot sign: they may be on a VPN the next time.
func TestNightDropsAChangeThatTripsARegular(t *testing.T) {
	for _, c := range []struct {
		names  int
		nights []int
	}{
		{16, []int{20, 20}},
		{9, []int{15, 15}}, // 15 leaves room, 12 doesn't
		{3, []int{15, 12, 9, 7, 6, 5, 5}},
	} {
		v := nights(t)
		v.e.Served = &Served{Now: func() int64 { return v.now }}
		for i := int64(1); i <= 5; i++ {
			v.e.Served.Saw("198.51.100.30", "/library", v.now-i*days)
		}
		for i := 0; i < c.names; i++ {
			v.logged(t, v.now-2*days+int64(i)*60, "198.51.100.30", event.NoHost, fmt.Sprintf("n%d.example.net", i), "/")
			v.logged(t, v.now-2*days+int64(i)*60, "198.51.100.31", event.NoHost, fmt.Sprintf("n%d.example.net", i), "/") // a stranger
		}
		for i, want := range c.nights {
			v.night(t)
			if got := v.inForce(t); got[0] != want || got[1] >= 15 {
				t.Fatalf("a regular did %d; night %d: %v, want %d", c.names, i+1, got, want)
			}
		}
	}
}

// People the engine knows now count too, on days it couldn't know them yet.
func TestNightSparesPeopleKnownNow(t *testing.T) {
	v := nights(t)
	v.st.MarkPerson("198.51.100.30/32", "you marked it as a person", v.now+days)
	for i := 0; i < 16; i++ {
		v.logged(t, v.now-20*days+int64(i)*60, "198.51.100.30", event.NoHost, fmt.Sprintf("n%d.example.net", i), "/")
	}
	v.night(t)
	if got := v.inForce(t); got[0] != 20 {
		t.Fatalf("in force %v", got)
	}
	if ns := v.normals(t); len(ns) != 0 {
		t.Fatalf("learned from days that prove nothing: %q", ns)
	}
}

// Each change is written down, with what people did.
func TestNightWritesItDown(t *testing.T) {
	v := nights(t)
	for i := 0; i < 2; i++ {
		v.logged(t, v.now-86400, tripIP, event.NoHost, fmt.Sprintf("n%d.example.net", i), "/")
	}
	v.night(t)
	cs, err := v.st.LimitChanges(0)
	if err != nil || len(cs) != 2 {
		t.Fatalf("%+v %v", cs, err)
	}
	c := cs[slices.IndexFunc(cs, func(c store.LimitChange) bool { return c.Rule == "nohost" })]
	if c.At != v.now || c.Was != 20 || c.Now != 15 || c.Most != 2 || c.Undone {
		t.Fatalf("%+v", c)
	}
	first := v.now
	for i := 0; i < 9; i++ {
		v.now += days
		v.night(t)
	}
	cs, _ = v.st.LimitChanges(0)
	if cs[0].At <= cs[len(cs)-1].At {
		t.Fatal("not the newest first")
	}
	v.now = first + 33*days
	v.e.step(v.ctx, 0) // it tidies up once a day
	if left, _ := v.st.LimitChanges(0); len(left) == 0 || len(left) == len(cs) || left[len(left)-1].At < v.now-31*days {
		t.Fatalf("after 33 days %+v", left)
	}
}

// Nothing learned lives in memory only.
func TestLearnedSurvivesARestart(t *testing.T) {
	v := nights(t)
	v.logged(t, v.now-86400, tripIP, event.Web, chat, "/api/ios/config")
	v.night(t)
	was := v.inForce(t)
	v.e = &Engine{St: v.st, Sources: []Source{v.src}, Table: &firewall.Table{R: v.fw}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() int64 { return v.now }}
	if got := v.inForce(t); got != was || got[0] != 15 {
		t.Fatalf("in force %v, was %v", got, was)
	}
	if n := v.e.normal(); n == nil || !n(detect.Asked{Host: chat, Page: "/api/ios/config"}) {
		t.Fatal("forgot what is normal")
	}
	v.e.MaybeNight(time.Unix(v.now, 0).UTC()) // Night was called by hand: this is its first
	was = v.inForce(t)
	v.e = &Engine{St: v.st, Sources: []Source{v.src}, Table: &firewall.Table{R: v.fw}, Log: v.e.Log, Now: v.e.Now}
	v.e.MaybeNight(time.Unix(v.now+60, 0).UTC())
	if got := v.inForce(t); got != was {
		t.Fatalf("a restart ran the night again: %v, was %v", got, was)
	}
}

// Unticked, no limit moves. The rest is still learned.
func TestUntickedChangesNothing(t *testing.T) {
	v := nights(t)
	s, _ := v.st.Settings()
	s.LearnLimits = false
	v.st.SaveSettings(s)
	v.logged(t, v.now-86400, tripIP, event.Web, chat, "/api/ios/config")
	v.night(t)
	cs, _ := v.st.LimitChanges(0)
	if got := v.inForce(t); got != [4]int{20, 15, 40, 15} || len(cs) != 0 {
		t.Fatalf("in force %v, changes %+v", got, cs)
	}
	if len(v.normals(t)) != 1 {
		t.Fatal("stopped learning what is normal")
	}
}

// Bans go on while it learns.
func TestNightDoesNotHoldTheLock(t *testing.T) {
	v := nights(t)
	v.e.mu.Lock() // a round of the engine
	defer v.e.mu.Unlock()
	done := make(chan error, 1)
	go func() { done <- v.e.Night(v.now) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("it waits for the engine")
	}
}
