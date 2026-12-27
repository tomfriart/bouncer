package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/modes"
	"bouncer/readers"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// Plain http over HTTP/1.1 is one fact: one bot sign, not two (×1.5, not ×2.25).
func TestHTTPOneSign(t *testing.T) {
	v := triageSetup(t, "")
	for i := 0; i < 3; i++ {
		v.e.Triage.Saw(readers.Request{IP: "198.51.100.30", Host: "app.example.org", Path: "/", Status: 404, Scheme: "http", Proto: "HTTP/1.1", UA: iPhone, Site: true, Time: v.now - int64(10-i)})
	}
	st, _ := v.st.Settings()
	in := v.e.verdictInput(st, "198.51.100.30/32", []verdict.Evidence{{Rule: "web", Count: 1, Need: 1}}, v.now)
	n := 0
	for _, b := range in.Bot {
		if strings.Contains(b, "HTTP/2") || strings.Contains(b, "plain http") {
			n++
		}
	}
	if n != 1 || !slices.Contains(in.Bot, "never HTTP/2, plain http only") {
		t.Fatalf("bot signs %q", in.Bot)
	}
}

// A range rule in Watch only lists the range: the addresses inside it are
// still banned for what they did themselves.
func TestRangeInWatchStillBansAddress(t *testing.T) {
	v := setup(t, false)
	v.e.Hosting = func(string) bool { return true }
	if err := v.st.SetMode("rule:range", modes.Watch, v.now-600); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		n := fmt.Sprintf("203.0.113.%d/32", i)
		v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "ssh", Reason: "ssh", Created: v.now - 100, Started: v.now - 100, Active: true, Strikes: 1})
	}
	v.ssh("203.0.113.9", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.0/24"); b != nil && b.Active {
		t.Fatal("the range was banned while its rule is in Watch")
	}
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b == nil || !b.Active {
		t.Fatal("the address that tried SSH 5 times wasn't banned")
	}
}

// "more" bot signs make up to ×3.5: uncertain evidence at 3 of 10 can reach 100, so it is judged every round.
func TestReachableMore(t *testing.T) {
	if !reachable([]verdict.Evidence{{Rule: "web", Count: 3, Need: 10}}, 100) {
		t.Fatal("3 of 10 not judged")
	}
	if reachable([]verdict.Evidence{{Rule: "web", Count: 2, Need: 10}}, 100) {
		t.Fatal("2 of 10 judged")
	}
}

// A range isn't banned over a regular visitor or a logged-in person inside it:
// it goes to review, and the attackers keep their own bans.
func TestRangeSparesPersonInside(t *testing.T) {
	for _, who := range []string{"regular", "login"} {
		t.Run(who, func(t *testing.T) {
			v := setup(t, false)
			v.e.Hosting = func(string) bool { return true }
			v.e.Served = &Served{Now: func() int64 { return v.now }}
			v.e.Triage = triage.New()
			if who == "regular" {
				for d := int64(1); d <= 3; d++ {
					v.e.Served.Saw("203.0.113.200", "/library", v.now-d*86400)
				}
			} else {
				v.e.Triage.Saw(readers.Request{IP: "203.0.113.200", Host: "app.example.org", Path: "/", Status: 200, Login: "app", Time: v.now - 60})
			}
			for i := 1; i <= 5; i++ {
				n := fmt.Sprintf("203.0.113.%d/32", i)
				v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "ssh", Reason: "ssh", Created: v.now - 100, Started: v.now - 100, Active: true, Strikes: 1})
			}
			v.round(t)
			if b, _ := v.st.BanByNetwork("203.0.113.0/24"); b != nil && b.Active {
				t.Fatalf("the range was banned over a person inside it: %+v", b)
			}
		})
	}
}

// "Not banned until you decide": hard proof from someone who logged in stays
// open, also when bouncer spares them for something small later.
func TestProofReviewWaitsForYou(t *testing.T) {
	v := unsure(t, true)
	v.e.Triage = triage.New()
	login := func() {
		v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Status: 200, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	}
	login()
	v.at(v.now, event.Probe, "/.env")
	v.round(t)
	v.reviews(t, 1)
	v.now += 2 * hour
	login()
	v.ask(2)
	v.round(t)
	v.reviews(t, 1)
}

// An end date you chose for a short ban stays, whatever comes in after it.
func TestYourEndDateOutlastsProof(t *testing.T) {
	v := unsure(t, true)
	v.trip(t, 1, minute)
	b := v.ban(t)
	b.Expires, b.HandSet = nil, true // for good
	if err := v.st.PutBan(b); err != nil {
		t.Fatal(err)
	}
	v.at(v.now, event.Probe, "/.env")
	v.round(t)
	if b := v.ban(t); b == nil || !b.Active || b.Expires != nil || !b.HandSet {
		t.Fatalf("your ban for good became %+v", b)
	}
}

// Learning looks up every 404 among all bans there ever were, inside the loop
// that reads the logs: after a year that must still be quick.
func TestSuggestWithManyBans(t *testing.T) {
	var in LearnInput
	for i := 0; i < 60000; i++ {
		in.Bans = append(in.Bans, store.Ban{Network: fmt.Sprintf("10.%d.%d.%d/32", i>>16, i>>8&255, i&255), Source: "rule", Rule: "nohost"})
	}
	for i := 0; i < 50000; i++ {
		in.Events = append(in.Events, detect.Stored{ID: int64(i + 1), Event: event.Event{Time: 1, Kind: event.Web, IP: fmt.Sprintf("198.51.100.%d", i%250), Detail: fmt.Sprintf("404 /x%d", i)}})
	}
	start := time.Now()
	Suggest(in)
	if d := time.Since(start); d > 3*time.Second { // it was 9 seconds, now 0.05
		t.Fatalf("took %v", d)
	}
}
