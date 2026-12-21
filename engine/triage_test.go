package engine

import (
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/readers"
	"bouncer/store"
	"bouncer/triage"
)

func triageSetup(t *testing.T, mode string) *env {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Triage = mode
	v.st.SaveSettings(s)
	v.e.Triage = triage.New()
	v.e.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	v.e.Owner = func(ip string) string {
		if strings.HasPrefix(ip, "198.51.100.") {
			return "Example Cloud"
		}
		return "Example Home"
	}
	v.e.PageURL = "http://bouncer.test/"
	return v
}

// unknownSite adds n requests for a site this server doesn't have (the nohost
// rule needs 2) and what Triage saw of them.
func unknownSite(v *env, ip string, n int, proto, scheme, ua string) {
	var evs []event.Event
	for i := 0; i < n; i++ {
		at := v.now - 30 + int64(i)
		evs = append(evs, event.Event{Time: at, Kind: event.NoHost, IP: ip, Detail: "old.example.org", Source: "traefik",
			Raw: `{"RequestHost":"old.example.org","RequestPath":"/","DownstreamStatus":404}`})
		v.e.Triage.Saw(readers.Request{IP: ip, Host: "old.example.org", Path: "/", Status: 404, Proto: proto, Scheme: scheme, UA: ua, Time: at})
	}
	v.st.AddEvents("traefik", "1", evs)
}

// A home browser that asks an old name twice: the old rules sent it to
// review; the engine bans it. Waits on a decision (review or ban).
func TestTriageOnUnsureGoesToReview(t *testing.T) {
	t.Skip("waits on a decision: uncertain evidence with no signs either way, review or ban")
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	if _, err := v.e.Evaluate(v.ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil && b.Active {
		t.Fatal("an unsure address was banned")
	}
	open, _ := v.st.OpenReviews()
	if len(open) != 1 || open[0].Rule != "nohost" || len(open[0].Evidence) != 2 {
		t.Fatalf("reviews %+v", open)
	}
	if len(*v.sent) != 1 || (*v.sent)[0].title != "bouncer: 203.0.113.5 needs a review" ||
		!strings.Contains((*v.sent)[0].text, "Example Home") || !strings.Contains((*v.sent)[0].text, "old.example.org /") ||
		!strings.Contains((*v.sent)[0].text, "http://bouncer.test/#review") {
		t.Fatalf("sent %+v", *v.sent)
	}
	if l, _ := v.st.TriageLog(0, triage.On); len(l) != 1 || l[0].Verdict != "unsure" {
		t.Fatalf("log %+v", l)
	}
	v.now += 60
	v.e.Evaluate(v.ctx) // still unsure: no second review, no second message
	if open, _ := v.st.OpenReviews(); len(open) != 1 || len(*v.sent) != 1 {
		t.Fatalf("again: %d reviews, %d messages", len(open), len(*v.sent))
	}
	// it keeps going: 3x the rule's count
	unknownSite(v, "203.0.113.5", 5, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	v.e.Evaluate(v.ctx)
	b, _ := v.st.BanByNetwork("203.0.113.5/32")
	if b == nil || !b.Active || !strings.Contains(b.Reason, "kept going") {
		t.Fatalf("ban %+v", b)
	}
	if open, _ := v.st.OpenReviews(); len(open) != 0 {
		t.Fatalf("review still open %+v", open)
	}
}

// One request (50) that bot signs on a hosting network take past 100: the short lengths.
func TestTriageOnBotShortBan(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "198.51.100.7", 1, "HTTP/1.1", "http", "")
	v.e.Evaluate(v.ctx)
	b, _ := v.st.BanByNetwork("198.51.100.7/32")
	if b == nil || !b.Active || !strings.Contains(b.Reason, "hosting network") {
		t.Fatalf("ban %+v", b)
	}
	s, _ := v.st.Settings()
	if b.Expires == nil || *b.Expires != v.now+int64(s.HomeFirstDays)*86400 {
		t.Fatalf("not the short length: %v", b.Expires)
	}
}

func TestTriageOnPersonSpared(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	ds, _ := v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned %+v", b)
	}
	if len(ds) != 1 || !strings.Contains(ds[0].Protected, "logged in at Jellyfin") {
		t.Fatalf("decisions %+v", ds)
	}
	if open, _ := v.st.OpenReviews(); len(open) != 0 {
		t.Fatal("a person went to review")
	}
}

func TestTriageStray(t *testing.T) {
	for _, mode := range []string{triage.Off, triage.Trial, triage.On} {
		v := triageSetup(t, mode)
		v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 10, Kind: event.NoHost, IP: "203.0.113.9", Detail: "192.0.2.1", Source: "traefik"}})
		v.e.Triage.Saw(readers.Request{IP: "203.0.113.9", Host: "192.0.2.1", Path: "/admin/index.html", Status: 404, Time: v.now - 10})
		v.e.Evaluate(v.ctx)
		b, _ := v.st.BanByNetwork("203.0.113.9/32")
		banned := b != nil && b.Active
		if !banned { // a stray page always counts, whatever the Triage setting
			t.Fatalf("%s: not banned", mode)
		}
		if banned && (b.Rule != "stray" || !strings.Contains(b.Reason, "192.0.2.1 /admin/index.html")) {
			t.Fatalf("ban %+v", b)
		}
	}
}

// A person mark protects in every position, from the uncertain rules only.
func TestPersonMarkProtectsWhenOff(t *testing.T) {
	v := triageSetup(t, triage.Off)
	v.st.MarkPerson("203.0.113.5/32", "you marked it as a person", v.now+86400)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 5, Kind: event.Probe, IP: "203.0.113.6", Detail: "/.env", Source: "traefik"}})
	ds, _ := v.e.Evaluate(v.ctx)
	got := map[string]string{}
	for _, d := range ds {
		got[d.Network] = d.Protected
	}
	if got["203.0.113.5/32"] != "you marked it as a person" {
		t.Fatalf("decisions %q", got)
	}
}

// toReview makes ip a review: a probe (certain) from an address that logged in.
func toReview(v *env, ip string) {
	v.e.Triage.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 4, Kind: event.Probe, IP: ip, Detail: "/.env", Source: "traefik"}})
}

// At most one review message every 10 minutes; the next one counts those held back.
func TestReviewAlertsHeldBack(t *testing.T) {
	v := triageSetup(t, triage.On)
	toReview(v, "203.0.113.5")
	v.e.Evaluate(v.ctx)
	v.now += 60
	toReview(v, "203.0.113.6")
	v.e.Evaluate(v.ctx)
	if len(*v.sent) != 1 {
		t.Fatalf("sent %d", len(*v.sent))
	}
	v.now += 600
	toReview(v, "203.0.113.7")
	v.e.Evaluate(v.ctx)
	if len(*v.sent) != 2 || !strings.Contains((*v.sent)[1].text, "1 more address needs a review") {
		t.Fatalf("sent %+v", *v.sent)
	}
	if open, _ := v.st.OpenReviews(); len(open) != 3 {
		t.Fatalf("reviews %d", len(open))
	}
}

var _ = store.Review{}

// Review findings: the stray rule spares marked people and addresses unbanned
// since; a person verdict closes an open review; a mark on a range covers its addresses.
func TestStraySparesMarkedAndUnbanned(t *testing.T) {
	v := triageSetup(t, triage.On)
	for _, ip := range []string{"203.0.113.9", "203.0.113.10"} {
		v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 10, Kind: event.NoHost, IP: ip, Detail: "192.0.2.1", Source: "traefik"}})
		v.e.Triage.Saw(readers.Request{IP: ip, Host: "192.0.2.1", Path: "/admin/index.html", Status: 404, Time: v.now - 10})
	}
	v.st.MarkPerson("203.0.113.0/24", "you said its ban was wrong", v.now+86400) // a range covers its addresses
	v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b != nil && b.Active {
		t.Fatal("a marked person banned by the stray rule")
	}
	v.st.UnmarkPerson("203.0.113.0/24")
	v.st.PutBan(&store.Ban{Network: "203.0.113.10/32", Source: "rule", Rule: "stray", Created: v.now - 5, Active: true, Strikes: 1})
	v.st.Unban("203.0.113.10/32", v.now-2) // the owner lifted it after those requests
	v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("203.0.113.10/32"); b == nil || b.Active {
		t.Fatalf("banned again after an unban: %+v", b)
	}
}

func TestPersonVerdictClosesReview(t *testing.T) {
	v := triageSetup(t, triage.On)
	for i := 0; i < 12; i++ { // answered pages: a weak person sign sends uncertain evidence to review
		v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Host: "www.example.com", Path: "/", Status: 200, Time: v.now - 100 + int64(i)})
	}
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Evaluate(v.ctx)
	if !v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("no review")
	}
	v.now += 60
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	unknownSite(v, "203.0.113.5", 1, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Evaluate(v.ctx)
	if v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("review left open for a person")
	}
}

// A person Triage spared is shown in the Review tab's log only, not again
// under the ban list's spared hits.
func TestTriagePersonNotInProtectedHits(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.e.Evaluate(v.ctx)
	if p := v.e.ProtectedHits(); len(p) != 0 {
		t.Fatalf("shown twice: %+v", p)
	}
	if l, _ := v.st.TriageLog(0, ""); len(l) != 1 {
		t.Fatalf("not in the Triage log: %+v", l)
	}
}

// The morning summary tells what the engine's Triage did, whatever the old
// Triage setting says (the engine always weighs people and bots).
func TestSummaryTriageLineAlways(t *testing.T) {
	for _, mode := range []string{triage.Off, triage.Trial, ""} {
		v := triageSetup(t, mode)
		toReview(v, "203.0.113.5")
		v.e.Evaluate(v.ctx)
		if l := v.e.Summary(v.now - 86400).Triage; !strings.Contains(l, "1 address waiting for review") {
			t.Errorf("%q: line %q", mode, l)
		}
	}
}
