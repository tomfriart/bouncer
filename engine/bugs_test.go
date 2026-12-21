package engine

import (
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
	"bouncer/triage"
)

// A home browser that asks an old name 6 times (nohost needs 2) is banned at
// first sight as "kept going while waiting for a review": no review ever opened.
func TestBugGoingOnFirstSight(t *testing.T) {
	t.Skip("waits on a decision: uncertain evidence with no signs either way, review or ban")
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 6, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	v.e.Evaluate(v.ctx)
	b, _ := v.st.BanByNetwork("203.0.113.5/32")
	if b != nil && b.Active {
		t.Fatalf("banned without ever being reviewed: %s", b.Reason)
	}
}

// Changing ban lengths recomputes a Triage short ban on a hosting network
// with the long lengths.
func TestBugApplyBanLengthsLosesShort(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "198.51.100.7", 2, "HTTP/1.1", "http", "")
	v.e.Evaluate(v.ctx)
	b, _ := v.st.BanByNetwork("198.51.100.7/32")
	before := *b.Expires
	if err := v.e.ApplyBanLengths(); err != nil {
		t.Fatal(err)
	}
	b, _ = v.st.BanByNetwork("198.51.100.7/32")
	if b.Expires == nil || *b.Expires != before {
		t.Fatalf("short ban changed: %d -> %v (days %d)", before, b.Expires, (*b.Expires-v.now)/86400)
	}
}

// With bouncer off for the web service, the stray rule still bans.
func TestBugStrayIgnoresServiceOff(t *testing.T) {
	v := triageSetup(t, triage.On)
	sv := services.Service{Name: "Web", Ports: []services.Port{{Proto: "tcp", From: 443, To: 443}}, Country: true, Lists: true}
	if err := v.st.PutService(&sv); err != nil {
		t.Fatal(err)
	}
	v.e.SourcePorts = map[string][]services.Port{"traefik": sv.Ports}
	v.st.SavePortOff(map[string]services.Off{"443/tcp": {Off: true, Since: v.now - 600}})
	v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 10, Kind: event.NoHost, IP: "203.0.113.9", Detail: "192.0.2.1", Source: "traefik"}})
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.9", Host: "192.0.2.1", Path: "/admin/index.html", Status: 404, Time: v.now - 10})
	v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b != nil && b.Active {
		t.Fatalf("banned while bouncer is off for the web: %+v", b)
	}
}

// A ban the owner called wrong still counts toward a range ban, which then
// covers the address marked as a person.
func TestBugWrongBanStillCountsForRange(t *testing.T) {
	v := triageSetup(t, triage.On)
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} {
		v.st.PutBan(&store.Ban{Network: ip + "/32", Source: "rule", Rule: "login", Reason: "x", Created: v.now - 100, Started: v.now - 100, Active: true, Strikes: 1})
	}
	// the range rule must not have run yet: the owner says .1 was a person
	if err := v.e.WrongBan("198.51.100.1/32"); err != nil {
		t.Fatal(err)
	}
	v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("198.51.100.0/24"); b != nil && b.Active {
		t.Fatalf("range ban counts the wrong ban and covers the marked person: %s", b.Reason)
	}
}

// The owner bans an address under review by hand, for good; the review stays
// open, and its "Ban" button turns the permanent ban into a 3-day rule ban.
func TestBugReviewBanOverwritesManual(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	v.e.Evaluate(v.ctx)
	v.st.PutBan(&store.Ban{Network: "203.0.113.5/32", Source: "manual", Reason: "added by hand", Created: v.now, Active: true})
	v.now += 60
	v.e.Evaluate(v.ctx)
	if v.st.Reviewing("203.0.113.5/32") {
		t.Errorf("review still open after a manual ban")
	}
	if err := v.e.DecideReview("203.0.113.5/32", "ban"); err != nil && err != ErrNoReview {
		t.Fatal(err)
	}
	b, _ := v.st.BanByNetwork("203.0.113.5/32")
	if b.Source != "manual" || b.Expires != nil {
		t.Fatalf("manual ban for good became source=%s expires in %d days", b.Source, (*b.Expires-v.now)/86400)
	}
}

// Allowlisting an address under review leaves the review open for good.
func TestBugReviewOpenAfterAllow(t *testing.T) {
	v := triageSetup(t, triage.On)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	v.e.Evaluate(v.ctx)
	v.st.SetAllow("203.0.113.5/32", "my phone", true)
	v.now += 60
	unknownSite(v, "203.0.113.5", 1, "HTTP/2.0", "https", "Mozilla/5.0 (iPhone)")
	v.e.Evaluate(v.ctx)
	if v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("review open for an allowlisted address")
	}
}

// A trial verdict logged today keeps the same verdict from being logged once
// Triage is On: the person it spared never shows in the On log.
func TestBugLoggedIgnoresMode(t *testing.T) {
	v := triageSetup(t, triage.Trial)
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.e.Evaluate(v.ctx)
	v.st.Unban("203.0.113.5/32", v.now) // trial: the rule banned it; the owner lifts it
	s, _ := v.st.Settings()
	s.Triage = triage.On
	v.st.SaveSettings(s)
	v.now += 120
	unknownSite(v, "203.0.113.5", 2, "HTTP/2.0", "https", "Mozilla/5.0")
	v.e.Evaluate(v.ctx)
	if l, _ := v.st.TriageLog(0, triage.On); len(l) == 0 {
		all, _ := v.st.TriageLog(0, "")
		t.Fatalf("On verdict not logged; log %+v", all)
	}
}

var _ = strings.Contains

func TestBugControlServiceOff(t *testing.T) {
	v := triageSetup(t, triage.Off)
	sv := services.Service{Name: "Web", Ports: []services.Port{{Proto: "tcp", From: 443, To: 443}}, Country: true, Lists: true}
	v.st.PutService(&sv)
	v.e.SourcePorts = map[string][]services.Port{"traefik": sv.Ports}
	v.st.SavePortOff(map[string]services.Off{"443/tcp": {Off: true, Since: v.now - 600}})
	unknownSite(v, "203.0.113.5", 3, "HTTP/2.0", "https", "")
	v.e.Evaluate(v.ctx)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil && b.Active {
		t.Fatal("control: service off not honoured")
	}
	if len(v.e.OffHits()) != 1 {
		t.Fatalf("control off hits %+v", v.e.OffHits())
	}
}

func TestBugRangeCountsOwnerUnban(t *testing.T) {
	v := setup(t, false)
	v.e.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} {
		v.st.PutBan(&store.Ban{Network: ip + "/32", Source: "rule", Rule: "login", Created: v.now - days, Started: v.now - days, Active: true, Strikes: 1})
	}
	if n, err := v.st.LiftMany([]string{"198.51.100.5/32"}, v.now-100); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("198.51.100.0/24"); b != nil && b.Active {
		t.Fatalf("range ban covers the unbanned address: %+v", b)
	}
}
