package engine

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

// The summary's new and ended bans are those of a day or longer; the short ones
// are counted, and how many were of an address that came back.
func TestSummaryShortBans(t *testing.T) {
	v := nosign(t)
	since := v.now
	old := since + 100
	v.st.PutBan(&store.Ban{Network: "192.0.2.9/32", Source: "rule", Rule: "probe", Created: since - 30*days, Expires: &old, Active: true, Strikes: 1})
	for i := 1; i <= 10; i++ { // ten strangers, once
		for n := 0; n < 2; n++ {
			host := fmt.Sprintf("n%d.example.org", n)
			v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.NoHost, IP: fmt.Sprintf("198.51.100.%d", i), Detail: host, Host: host, Page: "/", Source: "traefik"})
		}
	}
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.Probe, IP: "198.51.100.99", Detail: "/.env", Host: "app.example.com", Page: "/.env", Source: "traefik"})
	for step, secs := range []int64{minute, 5 * minute, 10 * minute} {
		v.trip(t, step+1, secs)
		v.end(t)
		v.now += hour
	}
	v.waits(t) // ten minutes, until the owner decides
	s := v.e.Summary(since)
	if s.Short != 14 || s.ShortBack != 3 || len(s.Bans) != 1 || s.Bans[0].Network != "198.51.100.99/32" || s.Ended != 1 {
		t.Fatalf("%d short, %d came back, new %+v, %d ended", s.Short, s.ShortBack, s.Bans, s.Ended)
	}
	if s := v.e.Summary(v.now + 1); s.Short != 0 || s.ShortBack != 0 {
		t.Fatalf("from before: %+v", s)
	}
}

// What changed by itself since the last summary; not what the owner did.
func TestSummarySaysWhatWasLearned(t *testing.T) {
	v := nights(t)
	v.e.addPatterns([]Suggestion{{Pattern: "/config.js", Addresses: 3}}, v.now, true)
	for _, p := range []string{"/api/ios/config", "/api/ios/keys"} {
		v.logged(t, v.now-3600, tripIP, event.Web, chat, p)
	}
	v.logged(t, v.now-3600, tripIP, event.Probe, chat, "/config.json")
	v.st.AddPersonDays([]store.PersonDay{{Network: tripNet, Day: v.now / 86400, Why: "home"}})
	v.night(t)
	got := v.e.Summary(v.now - days).Learned
	want := []string{
		"unknown names 20 → 15 (no person did that)",
		"unknown names under your domains 15 → 12 (no person did that)",
		"chat.example.com/api/ios/config and 1 more are normal here",
		"dropped probe pattern /config.js (a person asked for /config.json)",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
	v.e.UndoLimit("nohost")
	v.e.PutBackPattern("/config.js")
	if got := v.e.Summary(v.now - days).Learned; !slices.Equal(got, want[1:3]) { // what the owner undid is no news
		t.Fatalf("after undoing: %q", got)
	}
	v.now += 2 * days
	if got := v.e.Summary(v.now - days).Learned; len(got) != 0 {
		t.Fatalf("two days later: %q", got)
	}
}

// How a changed limit reads.
func TestLearnedWords(t *testing.T) {
	for want, c := range map[string]store.LimitChange{
		"unknown names 6 → 5 (no person did more than 2)": change("nohost", 6, 5, 2),
		"error answers 40 → 44 (a person did 22)":         change("web", 40, 44, 22),
		"refused bursts 20 → 15 (no person did that)":     change("burst", 20, 15, 0),
	} {
		if got := limitWords(c); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func change(rule string, was, now, most int) (c store.LimitChange) {
	c.Rule, c.Was, c.Now, c.Most = rule, was, now, most
	return c
}

// Mondays the summary has last week's score and the week before.
func TestMondayScore(t *testing.T) {
	v := nosign(t)
	v.now = time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC).Unix()
	if w := v.e.Summary(v.now - days).Week; w != nil {
		t.Fatalf("two weeks of nothing: %+v", w)
	}
	add := func(ago int64, network, rule string, step int, secs int64, applied bool) {
		v.st.AddDecision(store.Decision{Decision: detect.Decision{Time: v.now - ago, Network: network, Rule: rule, Step: step, Secs: secs}, Applied: applied})
	}
	add(days, "203.0.113.1/32", "probe", 0, 30*days, true)
	add(days-100, "203.0.113.1/32", "web", 4, days, true) // once certain, always
	add(2*days, "203.0.113.2/32", "nohost", 1, minute, true)
	add(2*days-100, "203.0.113.2/32", "nohost", 2, 5*minute, true) // the same address: one of those banned
	add(3*days, "203.0.113.3/32", "nohost", 1, minute, true)
	add(3*days-100, "203.0.113.3/32", "probe", 0, 30*days, true) // certain after all
	add(3*days, "203.0.113.4/32", "nohost", 4, days, true)
	add(3*days, "203.0.113.5/32", "probe", 0, 30*days, false) // dry run, or protected
	add(3*days, "203.0.113.5/32", "nohost", 2, 5*minute, false)
	add(7*days+1, "203.0.113.6/32", "web", 0, 0, true) // before 0.28
	add(9*days, "203.0.113.7/32", "probe", 0, 0, true)
	add(14*days+1, "203.0.113.8/32", "probe", 0, 0, true)
	v.st.AddWrongBan("203.0.113.2/32", "nohost", v.now-days)
	v.st.AddWrongBan("203.0.113.6/32", "web", v.now-7*days-1)
	v.st.AddWrongBan("203.0.113.7/32", "probe", v.now-8*days)
	v.st.AddWrongBan("203.0.113.8/32", "web", v.now-15*days)
	want := alerts.Week{Now: alerts.Score{Wrong: 1, Banned: 4, Certain: 2, Short: 3, ShortBack: 1}, Before: alerts.Score{Wrong: 2, Banned: 2, Certain: 1}}
	if w := v.e.Summary(v.now - days).Week; w == nil || *w != want {
		t.Fatalf("%+v", w)
	}
	v.now += days
	if w := v.e.Summary(v.now - days).Week; w != nil {
		t.Fatalf("Tuesday: %+v", w)
	}
}
