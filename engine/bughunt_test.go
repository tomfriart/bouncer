package engine

import (
	"fmt"
	"slices"
	"strings"
	"testing"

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
		v.e.Triage.Saw(readers.Request{IP: "198.51.100.30", Host: "app.example.org", Path: "/", Status: 404, Scheme: "http", Proto: "HTTP/1.1", UA: "Mozilla/5.0", Time: v.now - int64(10-i)})
	}
	st, _ := v.st.Settings()
	in := v.e.verdictInput(st, "198.51.100.30/32", []verdict.Evidence{{Rule: "web", Count: 1, Need: 1}}, nil, v.now)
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
					v.e.Served.Saw("203.0.113.200", v.now-d*86400)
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
