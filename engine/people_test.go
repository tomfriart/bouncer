package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/learn"
	"bouncer/readers"
	"bouncer/store"
)

const chat = "chat.example.com"

// taught is an engine that can learn: its log source is Traefik's, example.com
// is the owner's and chat.example.com one of their sites.
func taught(t *testing.T) *env {
	t.Helper()
	v := nosign(t)
	s, _ := v.st.Settings()
	s.OwnDomains = []string{"example.com"}
	s.Web, s.NoHostOwn = detect.Threshold{Count: 3, Minutes: 10}, detect.Threshold{Count: 3, Minutes: 10}
	v.st.SaveSettings(s)
	v.e.Sites = &Sites{Now: func() int64 { return v.now }}
	v.e.Sites.Saw(chat, v.now)
	return v
}

// refused queues refused pages of the chat site.
func (v *env) refused(ip string, pages ...string) {
	for _, p := range pages {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.Web, IP: ip, Detail: "404 " + p, Host: chat, Page: p, Source: "traefik"})
	}
}

// oldNames queues requests for names under example.com that have no site.
func (v *env) oldNames(ip string, names ...string) {
	for _, n := range names {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.NoHost, IP: ip, Detail: n + ".example.com", Host: n + ".example.com", Page: "/", Source: "traefik"})
	}
}

func (v *env) banned(t *testing.T, ip string) bool {
	t.Helper()
	b, err := v.st.BanByNetwork(detect.Key(netip.MustParseAddr(ip)).String())
	if err != nil {
		t.Fatal(err)
	}
	return b != nil && b.Active
}

func (v *env) normals(t *testing.T) []string {
	t.Helper()
	ns, err := v.st.Normals()
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, n := range ns {
		out = append(out, n.Host+" "+n.Page)
	}
	slices.Sort(out)
	return out
}

var apps = []string{"/api/ios/config", "/api/ios/widget", "/api/ios/keys"}

// "Yes, a person" works at once: the ban goes, the address is spared for 90
// days, and what it asked for counts against nobody.
func TestYesAPersonWorksAtOnce(t *testing.T) {
	v := taught(t)
	v.refused(tripIP, apps...)
	v.round(t)
	if !v.banned(t, tripIP) {
		t.Fatal("not banned for three refused pages")
	}
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	if v.banned(t, tripIP) {
		t.Fatal("still banned")
	}
	if _, ok := v.st.Marked(tripNet, v.now+89*days); !ok {
		t.Fatal("not marked as a person")
	}
	if got := v.normals(t); !slices.Equal(got, []string{chat + " /api/ios/config", chat + " /api/ios/keys", chat + " /api/ios/widget"}) {
		t.Fatalf("normal here: %q", got)
	}
	v.now += 60
	v.refused("203.0.113.77", apps...) // a neighbour with the same app
	v.oldNames("203.0.113.78", "a", "b", "c")
	v.round(t)
	if v.banned(t, "203.0.113.77") {
		t.Fatal("banned for what is normal here")
	}
	if !v.banned(t, "203.0.113.78") {
		t.Fatal("other requests no longer count")
	}
	if w, _ := v.st.WrongBans(0, v.now+1); w["web"] != 1 {
		t.Fatalf("wrong bans %v", w)
	}
}

// A ban of a minute is over before anyone can say it was wrong: the answer
// still counts, and teaches what led to that ban, days later too.
func TestYesAfterTheBanEnded(t *testing.T) {
	v := taught(t)
	v.refused(tripIP, apps...)
	v.round(t)
	v.end(t)
	v.now += 3 * days
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	if len(v.normals(t)) != 3 {
		t.Fatalf("normal here: %q", v.normals(t))
	}
	if step, _, _ := v.st.Step(tripNet); step != 0 {
		t.Fatalf("still on step %d", step)
	}
	if err := v.e.WrongBan(tripNet); err != nil { // pressed twice
		t.Fatal(err)
	}
	if w, _ := v.st.WrongBans(0, v.now+1); w["web"] != 1 {
		t.Fatalf("wrong bans %v", w)
	}
	if err := v.e.WrongBan("203.0.113.200/32"); err != ErrNotBanned {
		t.Fatalf("never banned: %v", err)
	}
	v.now += 31 * days
	if err := v.e.WrongBan(tripNet); err != ErrNotBanned {
		t.Fatalf("a month later: %v", err)
	}
}

// The same answer in a review teaches the same.
func TestYesInAReviewTeaches(t *testing.T) {
	v := taught(t)
	v.onStep(t, tripNet, 3)
	v.refused(tripIP, apps...)
	v.oldNames(tripIP, "photos")
	v.round(t)
	v.reviews(t, 1)
	v.now += 2 * hour
	if err := v.e.DecideReview(tripNet, "person"); err != nil {
		t.Fatal(err)
	}
	if got := v.normals(t); !slices.Equal(got, []string{chat + " /api/ios/config", chat + " /api/ios/keys", chat + " /api/ios/widget", "photos.example.com /"}) {
		t.Fatalf("normal here: %q", got)
	}
	v.onStep(t, "203.0.113.6/32", 3)
	v.refused("203.0.113.6", apps...)
	v.round(t)
	if err := v.e.DecideReview(tripNet, "ban"); err != ErrNoReview { // settled
		t.Fatal(err)
	}
	if v.banned(t, "203.0.113.6") {
		t.Fatal("banned for what is normal here")
	}
}

// "It's a bot" teaches nothing.
func TestBanItTeachesNothing(t *testing.T) {
	v := taught(t)
	v.onStep(t, tripNet, 3)
	v.refused(tripIP, apps...)
	v.oldNames(tripIP, "photos")
	v.round(t)
	if err := v.e.DecideReview(tripNet, "ban"); err != nil {
		t.Fatal(err)
	}
	if got, ds := v.normals(t), v.personDays(t); len(got)+len(ds) != 0 {
		t.Fatalf("learned %q from %+v", got, ds)
	}
}

func (v *env) personDays(t *testing.T) []store.PersonDay {
	t.Helper()
	ds, err := v.st.PersonDays(0)
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// Lifting bans, one or a whole page of them, says nothing about who it was.
func TestBulkUnbanTeachesNothing(t *testing.T) {
	v := taught(t)
	for i := 1; i <= 5; i++ {
		v.refused(fmt.Sprintf("203.0.113.%d", i), apps...)
	}
	v.round(t)
	var nets []string
	bans, _ := v.st.ActiveBans()
	for _, b := range bans {
		nets = append(nets, b.Network)
	}
	if len(nets) != 5 {
		t.Fatalf("%d bans", len(nets))
	}
	if _, err := v.st.LiftMany(nets, v.now, "unbanned"); err != nil {
		t.Fatal(err)
	}
	v.e.save()
	if got, ds := v.normals(t), v.personDays(t); len(got)+len(ds) != 0 {
		t.Fatalf("learned %q from %+v", got, ds)
	}
}

// Without "Your domains" nothing tells the owner's old names from anyone
// else's: none is learned. What their sites refuse still is.
func TestNoDomainsLearnNothing(t *testing.T) {
	v := taught(t)
	s, _ := v.st.Settings()
	s.OwnDomains = nil
	v.st.SaveSettings(s)
	v.oldNames(tripIP, "photos", "files", "old")
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.NoHost, IP: tripIP, Detail: "192.0.2.1", Host: "192.0.2.1", Page: "/", Source: "traefik"})
	v.refused(tripIP, "/api/ios/config")
	v.round(t)
	if !v.banned(t, tripIP) {
		t.Fatal("not banned")
	}
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	if got := v.normals(t); !slices.Equal(got, []string{chat + " /api/ios/config"}) {
		t.Fatalf("normal here: %q", got)
	}
}

// A yes for a whole range lifts and marks it, and teaches nothing: a range
// holds strangers too.
func TestYesToARangeTeachesNothing(t *testing.T) {
	v := taught(t)
	v.refused(tripIP, "/api/ios/config")
	v.round(t)
	v.st.PutBan(&store.Ban{Network: "203.0.113.0/24", Source: "rule", Rule: "range", Created: v.now, Active: true, Strikes: 1})
	if err := v.e.WrongBan("203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	if got, ds := v.normals(t), v.personDays(t); len(got)+len(ds) != 0 {
		t.Fatalf("learned %q from %+v", got, ds)
	}
}

// A found probe pattern that got a person banned goes at once, for good.
func TestYesDropsAWrongPattern(t *testing.T) {
	v := taught(t)
	if _, err := v.e.addPatterns([]Suggestion{{Pattern: "/config.js", Addresses: 3}, {Pattern: "/env.js", Addresses: 4}}, v.now, true); err != nil {
		t.Fatal(err)
	}
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.Probe, IP: tripIP, Detail: "/config.json", Host: chat, Page: "/config.json", Source: "traefik"})
	v.round(t)
	if b := v.ban(t); b == nil || b.Rule != "probe" {
		t.Fatalf("%+v", b)
	}
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	s, _ := v.st.Settings()
	if slices.Contains(s.ProbePaths, "/config.js") || !slices.Contains(s.ProbePaths, "/env.js") {
		t.Fatal("the wrong one is still on the probe list, or the other is off it")
	}
	ps, _ := v.st.WrongPatterns()
	if len(ps) != 1 || ps[0].Pattern != "/config.js" || ps[0].Page != "/config.json" || ps[0].Host != chat || ps[0].Who != "you" || ps[0].At != v.now || ps[0].Back {
		t.Fatalf("%+v", ps)
	}
	var never []string
	v.e.kvList(neverKey, &never)
	if !slices.Contains(never, "/config.js") {
		t.Fatalf("may be suggested again: %q", never)
	}
	if l := v.e.Learned(); len(l) != 1 || l[0].Pattern != "/env.js" {
		t.Fatalf("still shown as added: %+v", l)
	}
}

// Who is provably a person: at home, allowed as a single address, logged in, or
// said to be one by the owner. Not a range, and not a visitor who comes often.
func TestWhoIsProvable(t *testing.T) {
	v := unsure(t, false)
	v.e.Served = &Served{Now: func() int64 { return v.now }}
	for d := int64(0); d < 10; d++ {
		v.e.Served.Saw("203.0.113.30", "/library", v.now-d*days)
	}
	v.st.SetAllow("203.0.113.10/32", "", true)
	v.st.SetAllow("203.0.113.11/32", "", false) // switched off
	v.st.SetAllow("198.51.100.0/24", "", true)
	v.st.SetAllow("2001:db8:1:2::/64", "", true)
	v.st.SetAllow("2001:db8:9::/48", "", true)
	v.st.MarkPerson("203.0.113.20/32", "you marked it as a person", v.now+days)
	v.st.MarkPerson("2001:db8:a::/48", "you marked it as a person", v.now+days)
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.40", Site: true, Answered: true, Status: 200, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now})
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.41", Site: true, Answered: true, Status: 200, Path: "/", UA: "Jellyfin Android", Time: v.now})
	who, err := v.e.people(v.now)
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]string{
		"192.0.2.77": "home", "203.0.113.10": "allowed", "203.0.113.11": "", "198.51.100.7": "", "2001:db8:1:2::9": "allowed", "2001:db8:9:1::9": "",
		"203.0.113.20": "you", "2001:db8:a:1::5": "", "203.0.113.30": "", "203.0.113.40": "login", "203.0.113.41": "", "203.0.113.99": "",
	} {
		if got := who(detect.Key(netip.MustParseAddr(ip))); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
}

// The days people came are noted as they come, half a minute apart at most.
func TestPersonDaysNoted(t *testing.T) {
	v := unsure(t, false)
	saw := func(ip, login string) {
		v.e.Triage.Saw(readers.Request{IP: ip, Site: true, Answered: true, Status: 200, Path: "/", Login: login, Time: v.now})
	}
	saw("192.0.2.77", "")
	saw("203.0.113.40", "Immich")
	saw("203.0.113.99", "")
	v.e.step(v.ctx, 30)
	today := v.now / 86400
	want := []store.PersonDay{{Network: "192.0.2.77/32", Day: today, Why: "home"}, {Network: "203.0.113.40/32", Day: today, Why: "login"}}
	if got := v.personDays(t); !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	v.now += days
	saw("192.0.2.77", "")
	v.e.step(v.ctx, 60)
	v.e.step(v.ctx, 90) // nobody came
	if got := v.personDays(t); len(got) != 3 {
		t.Fatalf("%+v", got)
	}
}

// The list has room for two thousand; the longest unused go first. What the
// owner took off stays off, and doesn't take up room.
func TestNormalListHasAnEnd(t *testing.T) {
	v := taught(t)
	var ns []store.Normal
	for i := 0; i < maxNormal+5; i++ {
		ns = append(ns, store.Normal{Asked: detect.Asked{Host: chat, Page: fmt.Sprintf("/p%d", i)}, Who: "home", Added: 100, Used: int64(1000 + i)})
	}
	if err := v.st.LearnNormal(ns, maxNormal); err != nil {
		t.Fatal(err)
	}
	got, _ := v.st.Normals()
	if len(got) != maxNormal || got[0].Page != fmt.Sprintf("/p%d", maxNormal+4) || got[len(got)-1].Page != "/p5" {
		t.Fatalf("%d on the list, %+v to %+v", len(got), got[0], got[len(got)-1])
	}
	v.st.LearnNormal([]store.Normal{{Asked: got[0].Asked, Who: "login", Added: 9000, Used: 9000}}, maxNormal)
	if again, _ := v.st.Normals(); again[0].Used != 9000 || again[0].Who != "home" || again[0].Added != 100 {
		t.Fatalf("used again: %+v", again[0])
	}
}

// What is normal here is no probe pattern.
func TestSuggestSkipsNormal(t *testing.T) {
	var c learnCase
	for _, ip := range scanners {
		c.ban(ip+"/32", "probe")
	}
	c.scanners("404 /app.config")
	c.scanners("404 /env.local")
	got := patterns(Suggest(LearnInput{Events: c.evs, Bans: c.bans, Normal: []string{"/app.config.json", "/z"}}))
	if !slices.Equal(got, []string{"/env.local"}) {
		t.Fatalf("suggested %q", got)
	}
}

// A learned count is in force at once, and the owner's own number stays what it
// was. One they change by hand counts from that moment.
func TestLearnedLimitInForce(t *testing.T) {
	v := taught(t)
	s, _ := v.st.Settings()
	s.NoHostOwn = detect.Threshold{Count: 10, Minutes: 10}
	v.st.SaveSettings(s)
	if err := v.st.SaveLimits([]learn.Limit{{Rule: "nohostOwn", Base: 10, Win: 600, Value: 4, Most: 2, Days: 5}}, nil, v.now); err != nil {
		t.Fatal(err)
	}
	v.oldNames(tripIP, "a", "b", "c")
	v.round(t)
	if v.banned(t, tripIP) {
		t.Fatalf("banned at 3 of 4: %+v\n%+v", v.ban(t), v.e.Judgement(tripNet, v.ban(t)))
	}
	v.oldNames(tripIP, "d")
	v.round(t)
	b := v.ban(t)
	if b == nil || !b.Active || !strings.Contains(b.Reason, "4 different unknown names under your domains within 10 minutes; no person here ever did more than 2") {
		t.Fatalf("%+v", b)
	}
	if w := v.e.Judgement(tripNet, b); w == nil || len(w.Evidence) == 0 || w.Evidence[0].Need != 4 {
		t.Fatalf("the page shows %+v", w)
	}
	if s, _ := v.st.Settings(); s.NoHostOwn.Count != 10 {
		t.Fatalf("the owner's own number became %d", s.NoHostOwn.Count)
	}
	s.NoHostOwn.Count = 6
	v.st.SaveSettings(s)
	v.oldNames("203.0.113.6", "a", "b", "c", "d", "e")
	v.round(t)
	if v.banned(t, "203.0.113.6") {
		t.Fatal("banned at 5 of the owner's 6")
	}
	if ls, _ := v.st.Limits(); len(ls) != 1 || ls[0].Value != 4 || ls[0].Most != 2 || ls[0].Win != 600 || ls[0].Days != 5 || ls[0].Held {
		t.Fatalf("%+v", ls)
	}
}
