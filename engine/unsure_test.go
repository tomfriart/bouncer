package engine

import (
	"fmt"
	"slices"
	"testing"

	"bouncer/event"
	"bouncer/readers"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

const (
	tripIP  = "203.0.113.5"
	tripNet = "203.0.113.5/32"
	minute  = 60
	hour    = 3600
)

// unsure is an engine for an address that trips a counting rule with a bot
// sign: at a hosting provider, or at home without ever sending a User-Agent.
func unsure(t *testing.T, hosting bool) *env {
	t.Helper()
	v := setup(t, false)
	v.src.name = "traefik"
	v.e.Hosting = func(string) bool { return hosting }
	v.e.Triage = triage.New()
	return v
}

// ask queues requests of tripIP for n different names this server doesn't have.
func (v *env) ask(n int) {
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("n%d.example.org", i)
		v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.NoHost, IP: tripIP, Detail: host, Host: host, Page: "/", Source: "traefik"})
		if v.e.Triage == nil { // no signs at all
			continue
		}
		v.e.Triage.Saw(readers.Request{IP: tripIP, Host: host, Path: "/", Status: 404, Time: v.now})
	}
}

// ban is tripIP's ban, running or not.
func (v *env) ban(t *testing.T) *store.Ban {
	t.Helper()
	b, err := v.st.BanByNetwork(tripNet)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// trip makes tripIP trip a counting rule now, and wants a ban on that step.
func (v *env) trip(t *testing.T, step int, secs int64) *store.Ban {
	t.Helper()
	v.ask(2)
	v.round(t)
	b := v.ban(t)
	if b == nil || !b.Active || b.Step != step || b.Created != v.now || b.Expires == nil || *b.Expires != v.now+secs {
		t.Fatalf("want step %d for %d s, got %+v", step, secs, b)
	}
	return b
}

// onStep gives a network its first n bans on uncertain evidence; the last ended
// an hour ago.
func (v *env) onStep(t *testing.T, network string, n int) {
	t.Helper()
	end := v.now - hour
	if err := v.st.PutUnsure(&store.Ban{Network: network, Source: "rule", Rule: "nohost", Created: end - 600, Expires: &end, Active: true, Step: n}, true); err != nil {
		t.Fatal(err)
	}
	v.st.Unban(network, end)
}

// end lets the running ban run out.
func (v *env) end(t *testing.T) {
	t.Helper()
	v.now = *v.ban(t).Expires
	v.round(t)
	if b := v.ban(t); b.Active {
		t.Fatalf("still banned: %+v", b)
	}
}

// Evidence that only adds up starts at a minute and climbs, at a hosting
// provider and at home alike, and never ends up for good.
func TestSixLengthsInOrder(t *testing.T) {
	for _, hosting := range []bool{true, false} {
		v := unsure(t, hosting)
		for i, secs := range []int64{minute, 5 * minute, 10 * minute, days, 3 * days, 30 * days, 30 * days} {
			b := v.trip(t, min(i+1, 6), secs)
			if b.Strikes != 0 {
				t.Fatalf("a strike without proof: %+v", b)
			}
			ds, _ := v.st.DecisionsFor(tripNet)
			if ds[0].Step != b.Step || ds[0].Secs != secs || !ds[0].Applied {
				t.Fatalf("decision %+v", ds[0])
			}
			v.end(t)
			v.now += hour
		}
	}
}

// What an address asks for while it is banned doesn't count: not for another
// ban when that one ends, nor for the length of the next.
func TestKnockingDuringABan(t *testing.T) {
	v := unsure(t, true)
	v.trip(t, 1, minute)
	v.now += 30
	v.ask(20)
	v.round(t)
	if b := v.ban(t); !b.Active || b.Step != 1 || *b.Expires != v.now+30 {
		t.Fatalf("during the ban: %+v", b)
	}
	v.end(t)
	v.now += 30
	v.round(t)
	if b := v.ban(t); b.Active {
		t.Fatalf("banned for what it asked during its ban: %+v", b)
	}
	v.trip(t, 2, 5*minute)
}

// Phone addresses change hands: 30 quiet days after a ban ended, the next
// starts at a minute again.
func TestQuietMonthStartsOver(t *testing.T) {
	v := unsure(t, true)
	v.trip(t, 1, minute)
	v.end(t)
	v.now += 30*days - 1
	v.trip(t, 2, 5*minute)
	v.end(t)
	v.now += 30 * days
	v.trip(t, 1, minute)
}

// Two short bans don't bring an address closer to a ban for good: hard proof
// has its own strikes, and leaves the steps alone.
func TestShortAndHardStepsApart(t *testing.T) {
	v := unsure(t, true)
	hard := func(strike int, secs int64) {
		t.Helper()
		v.probe(tripIP)
		v.round(t)
		b := v.ban(t)
		if b == nil || !b.Active || b.Step != 0 || b.Strikes != strike || b.Expires == nil || *b.Expires != v.now+secs {
			t.Fatalf("want strike %d for %d days, got %+v", strike, secs/days, b)
		}
		if ds, _ := v.st.DecisionsFor(tripNet); ds[0].Step != 0 || ds[0].Secs != secs {
			t.Fatalf("decision %+v", ds[0])
		}
	}
	v.trip(t, 1, minute)
	v.end(t)
	v.now += hour
	v.trip(t, 2, 5*minute)
	v.end(t)
	v.now += hour
	hard(1, 30*days)
	v.end(t)
	v.now += hour
	if b := v.trip(t, 1, minute); b.Strikes != 1 { // the last short ban was a month ago
		t.Fatalf("a short ban changed the strikes: %+v", b)
	}
	v.end(t)
	v.now += hour
	hard(2, 365*days)
}

// Before 0.28 every ban was a strike, also those that rested on counts. Those
// don't count as proof.
func TestOldUnsureStrikeIsNoProof(t *testing.T) {
	for _, c := range []struct {
		rule        string
		had, strike int
		secs        int64
	}{{"web", 2, 1, 30 * days}, {"multi", 2, 1, 30 * days}, {"probe", 1, 2, 365 * days}, {"agent", 1, 2, 365 * days}} {
		v := unsure(t, true)
		v.st.PutBan(&store.Ban{Network: tripNet, Source: "rule", Rule: c.rule, Created: v.now - 40*days, Active: true, Strikes: c.had})
		v.st.Unban(tripNet, v.now-10*days)
		v.probe(tripIP)
		v.round(t)
		if b := v.ban(t); b == nil || !b.Active || b.Strikes != c.strike || *b.Expires != v.now+c.secs {
			t.Errorf("after an old %s ban: %+v", c.rule, b)
		}
	}
}

// The owner's unban pardons the ban. It doesn't say who it was, so the next
// one is a step further, counted from the unban.
func TestPlainUnbanKeepsTheStep(t *testing.T) {
	v := unsure(t, true)
	for i, secs := range []int64{minute, 5 * minute, 10 * minute} {
		v.trip(t, i+1, secs)
		v.end(t)
		v.now += hour
	}
	v.trip(t, 4, days)
	v.now += hour
	v.st.Unban(tripNet, v.now)
	v.st.Pardon(tripNet, v.now, "unbanned")
	v.now += hour
	v.trip(t, 5, 3*days)
	v.now += hour
	v.st.LiftMany([]string{tripNet}, v.now, "unbanned")
	v.now += 30 * days // from the unban, not from when the three days would have been over
	v.trip(t, 1, minute)
}

// The lengths come from the settings; "these bans end" is about hard proof.
func TestLengthsFromSettings(t *testing.T) {
	v := unsure(t, true)
	s, _ := v.st.Settings()
	s.UnsureMinutes = []int{2, 7, 7, 1440, 1440, 2880}
	s.Escalate = false
	v.st.SaveSettings(s)
	for i, secs := range []int64{2 * minute, 7 * minute, 7 * minute, days, days, 2 * days, 2 * days} {
		v.trip(t, min(i+1, 6), secs)
		v.end(t)
		v.now += hour
	}
	v.probe(tripIP)
	v.round(t)
	if b := v.ban(t); !b.Active || b.Expires != nil {
		t.Fatalf("hard proof with ends switched off: %+v", b)
	}
}

// New lengths move the end of running bans, but not of those under a day, those
// the owner gave an end, or those from before 0.28 that rest on counts.
func TestNewLengthsAndRunningBans(t *testing.T) {
	v := unsure(t, true)
	at := v.now - hour
	end := func(d int64) *int64 { e := at + d; return &e }
	for _, b := range []*store.Ban{
		{Network: "198.51.100.1/32", Rule: "probe", Strikes: 1, Expires: end(30 * days)},
		{Network: "198.51.100.2/32", Rule: "nohost", Step: 4, Expires: end(days)},
		{Network: "198.51.100.3/32", Rule: "nohost", Step: 3, Expires: end(2 * hour)},
		{Network: "198.51.100.4/32", Rule: "nohost", Step: 4, Expires: end(9 * days), HandSet: true},
		{Network: "198.51.100.5/32", Rule: "web", Strikes: 1, Expires: end(30 * days)},
	} {
		b.Source, b.Created, b.Started, b.Active = "rule", at, at, true
		if err := v.st.PutUnsure(b, b.Step > 0); err != nil {
			t.Fatal(err)
		}
	}
	v.round(t) // nothing changed: nothing moves, and a short ban gets no strike
	ends := func(want ...int64) {
		t.Helper()
		for i, d := range want {
			n := fmt.Sprintf("198.51.100.%d/32", i+1)
			if b, _ := v.st.BanByNetwork(n); !b.Active || b.Expires == nil || *b.Expires != at+d || b.Step > 0 && b.Strikes != 0 {
				t.Errorf("%s: %+v, want %d s after its start", n, b, d)
			}
		}
	}
	ends(30*days, days, 2*hour, 9*days, 30*days)
	s, _ := v.st.Settings()
	s.FirstDays = 60
	s.UnsureMinutes = []int{1, 5, 20, 2880, 4320, 43200}
	v.st.SaveSettings(s)
	if err := v.e.ApplyBanLengths(); err != nil {
		t.Fatal(err)
	}
	ends(60*days, 2*days, 2*hour, 9*days, 30*days)
	if _, until, _ := v.st.Step("198.51.100.2/32"); until != at+2*days {
		t.Errorf("its quiet days would count from %d, not from the new end", until-at)
	}
}

// A ban is named after the evidence that made it, not after a rule that needs
// more than it saw.
func TestBanNamedAfterItsEvidence(t *testing.T) {
	v := unsure(t, true)
	s, _ := v.st.Settings()
	s.Probe.Count, s.NoHost.Count = 10, 10
	v.st.SaveSettings(s)
	for i := 0; i < 9; i++ {
		v.probe(tripIP)
	}
	v.ask(8) // × 1.5: 120
	v.round(t)
	if b := v.ban(t); b == nil || !b.Active || b.Rule != "nohost" || b.Step != 1 || b.Strikes != 0 {
		t.Fatalf("%+v", b)
	}
}

// at queues one event of tripIP.
func (v *env) at(at int64, kind event.Kind, detail string) {
	v.src.queue = append(v.src.queue, event.Event{Time: at, Kind: kind, IP: tripIP, Detail: detail, Source: "traefik"})
}

// A request for /.env that was on its way when a one-minute ban landed: proof
// replaces the short ban, also when it is read after the minute is over.
func TestProofDuringAShortBan(t *testing.T) {
	proof := map[string]func(v *env, at int64){
		"probe": func(v *env, at int64) { v.at(at, event.Probe, "/.env") },
		"stray": func(v *env, at int64) {
			v.at(at, event.NoHost, "192.0.2.1")
			v.e.Triage.Saw(readers.Request{IP: tripIP, Host: "192.0.2.1", Path: "/admin/index.html", Status: 404, Time: at})
		},
	}
	for rule, prove := range proof {
		for _, after := range []int64{1, 59, 60, 90} {
			v := unsure(t, true)
			v.trip(t, 1, minute)
			start := v.now
			v.now = start + after
			if after > 60 { // the minute is over, and the ban ended
				v.round(t)
				if v.ban(t).Active {
					t.Fatal("still banned")
				}
			}
			prove(v, start+1)
			v.round(t)
			b := v.ban(t)
			if !b.Active || b.Rule != rule || b.Step != 0 || b.Strikes != 1 || b.Created != v.now || b.Expires == nil || *b.Expires != v.now+30*days {
				t.Fatalf("%s read %d s after the ban: %+v", rule, after, b)
			}
			if !v.fw.drops(tripNet) {
				t.Fatalf("%s: not in the table", rule)
			}
		}
	}
}

// Counted evidence is another matter: what came in during the ban is gone.
func TestCountsDuringAShortBanAreGone(t *testing.T) {
	v := unsure(t, true)
	v.trip(t, 1, minute)
	start := v.now
	v.now = start + 90
	v.round(t)
	for i := 0; i < 20; i++ {
		v.at(start+1, event.NoHost, fmt.Sprintf("late%d.example.org", i))
	}
	v.round(t)
	if b := v.ban(t); b.Active {
		t.Fatalf("%+v", b)
	}
}

// The owner's unban is a pardon for everything before it, proof too.
func TestOwnersUnbanWipesProofToo(t *testing.T) {
	v := unsure(t, true)
	v.trip(t, 1, minute)
	v.at(v.now+1, event.Probe, "/.env")
	v.now += 10
	v.st.Unban(tripNet, v.now)
	v.st.Pardon(tripNet, v.now, "unbanned")
	v.now += 10
	v.round(t)
	if b := v.ban(t); b.Active {
		t.Fatalf("banned again for what was pardoned: %+v", b)
	}
}

// Short bans don't add up to a ban of the whole /24; bans of a day do.
func TestFiveMinutesMakeNoRange(t *testing.T) {
	for _, c := range []struct {
		step int
		secs int64
		want bool
	}{{1, minute, false}, {3, 10 * minute, false}, {4, days, true}} {
		v := unsure(t, true)
		for i := 1; i <= 5; i++ {
			end := v.now - hour + c.secs
			n := fmt.Sprintf("198.51.100.%d/32", i)
			v.st.PutUnsure(&store.Ban{Network: n, Source: "rule", Rule: "nohost", Created: v.now - hour, Started: v.now - hour, Expires: &end, Active: true, Step: c.step}, true)
		}
		v.round(t)
		b, _ := v.st.BanByNetwork("198.51.100.0/24")
		if got := b != nil && b.Active; got != c.want {
			t.Errorf("five bans of %d s: range banned %v", c.secs, got)
		}
	}
}

// Only a ban of a day or longer is worth a message.
func TestShortBansStayQuiet(t *testing.T) {
	v := unsure(t, true)
	sent := func(want int) {
		t.Helper()
		for i := 0; i < 10; i++ { // failed logins at an app: a rule that can hit a person
			v.at(v.now, event.Login, "Immich: wrong password")
		}
		v.round(t)
		if !v.ban(t).Active || len(*v.sent) != want {
			t.Fatalf("ban %+v, messages %+v", v.ban(t), *v.sent)
		}
		v.end(t)
		v.now += hour
	}
	sent(0)
	sent(0)
	sent(0)
	sent(1)
	if m := (*v.sent)[0]; m.title != "bouncer banned "+tripIP+" (could be a mistake)" {
		t.Fatalf("%+v", m)
	}
}

// Why an address was banned stays with its ban. The rules don't weigh it again
// while a short ban runs, proof is soon too old to count, and a restart forgets
// the last round.
func TestBanKeepsItsWeighing(t *testing.T) {
	v := unsure(t, true)
	s, _ := v.st.Settings()
	s.NoHost.Count = 4
	v.st.SaveSettings(s)
	weighed := func(result string, score int, rule string, count int) *Weighing {
		t.Helper()
		w := v.e.Judgement(tripNet, v.ban(t))
		if w == nil || w.Result != result || w.Score != score || !slices.Contains(w.Bot, "hosting network") ||
			!slices.ContainsFunc(w.Evidence, func(x verdict.Evidence) bool { return x.Rule == rule && x.Count == count }) {
			t.Fatalf("want %s, %d, %d × %s, got %+v", result, score, count, rule, w)
		}
		return w
	}
	restart := func() { v.e.lastJudged = nil }

	v.ask(4)
	v.round(t)
	for range 2 {
		if weighed("ban", 225, "nohost", 4).Certain {
			t.Fatal("counts are no proof")
		}
		v.now += 20
		v.round(t)
		restart()
	}
	v.end(t)
	restart()
	weighed("ban", 225, "nohost", 4) // over, and nothing new

	v.now += hour
	v.ask(1) // on its way again: what counts now
	v.round(t)
	weighed("watching", 56, "nohost", 1)

	v.now += days
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.Probe, IP: tripIP, Detail: "/.env", Page: "/.env", Source: "traefik"})
	v.round(t)
	v.now += 5 * hour
	v.round(t)
	if !weighed("ban", 100, "probe", 1).Certain {
		t.Fatal("proof is certain")
	}

	v.end(t) // you ban it while it is on its way again: what counted till then is not why
	v.now += days
	v.ask(1)
	v.round(t)
	weighed("watching", 56, "nohost", 1)
	v.st.PutBan(&store.Ban{Network: tripNet, Source: "manual", Note: "mine", Created: v.now, Active: true})
	if w := v.e.Judgement(tripNet, v.ban(t)); w != nil {
		t.Fatalf("by hand: %+v", w)
	}
}

// The short bans of an address that waits say why it waits, and your "ban"
// keeps that.
func TestWaitingBanKeepsItsWeighing(t *testing.T) {
	v := nosign(t)
	v.onStep(t, tripNet, 3)
	v.waits(t)
	v.now += 30
	v.round(t)
	why := func() {
		t.Helper()
		if w := v.e.Judgement(tripNet, v.ban(t)); w == nil || w.Result != "review" || !w.Wait || w.Score != 100 || w.Why != "Came back a 4th time, with no clear sign either way" {
			t.Fatalf("on step %d: %+v", v.ban(t).Step, w)
		}
	}
	why()
	v.end(t)
	v.now += hour
	v.ask(1) // on its way again
	v.round(t)
	if w := v.e.Judgement(tripNet, v.ban(t)); w == nil || w.Result != "watching" {
		t.Fatalf("between two tries: %+v", w)
	}
	v.e.DecideReview(tripNet, "ban")
	if b := v.ban(t); !b.Active || b.Step != 4 {
		t.Fatalf("%+v", b)
	}
	why()
}
