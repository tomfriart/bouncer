package engine

import (
	"fmt"

	"bouncer/event"
	"bouncer/store"
	"testing"

	"bouncer/modes"
	"bouncer/readers"
	"bouncer/triage"
)

func useEngine(t *testing.T, v *env, which string) {
	t.Helper()
	s, _ := v.st.Settings()
	s.Engine = which
	if err := v.st.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
}

// The new engine decides by default: a plain SSH guesser is banned at the count.
func TestNewEngineBans(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.ssh("203.0.113.5", 4)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatal("banned under the count")
	}
	v.ssh("203.0.113.5", 1)
	v.round(t)
	b, _ := v.st.BanByNetwork("203.0.113.5/32")
	if b == nil || !b.Active || b.Rule != "ssh" || b.Reason != "5 failed SSH logins within 10 minutes" {
		t.Fatalf("ban %+v", b)
	}
}

// Bot signs ban before the count, with the short ban lengths.
func TestNewEngineHostingEarlier(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.e.Hosting = func(string) bool { return true }
	v.ssh("203.0.113.9", 4) // 80 × 1.5
	v.round(t)
	b, _ := v.st.BanByNetwork("203.0.113.9/32")
	if b == nil || !b.Active || !v.st.Short("203.0.113.9/32") || b.Reason != "4 failed SSH logins within 10 minutes; ×1.5 for hosting network: score 120" {
		t.Fatalf("ban %+v short %v", b, v.st.Short("203.0.113.9/32"))
	}
}

// Certain evidence from an address you marked as a person: a review, no ban.
func TestNewEngineReviewsMarkedPerson(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.st.MarkPerson("203.0.113.7/32", "you marked it as a person", v.now+86400)
	v.probe("203.0.113.7")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.7/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
	if !v.st.Reviewing("203.0.113.7/32") {
		t.Fatal("no review")
	}
}

// SSH tries from an address that logged in at your app: spared.
func TestNewEngineSparesLogin(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.e.Triage = triage.New()
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/login", Login: "an app", Time: v.now - 5})
	v.ssh("203.0.113.5", 6)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
	if v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("sent to review")
	}
}

// Your home address is never banned.
func TestNewEngineNeverBan(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.probe("192.0.2.77")
	v.round(t)
	if b, _ := v.st.BanByNetwork("192.0.2.77/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
}

// A rule in Watch lists what the new engine would ban with it.
func TestNewEngineRuleWatch(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.st.SetMode("rule:ssh", modes.Watch, v.now)
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
	if p := v.e.Pending(); len(p) != 1 || p[0].Network != "203.0.113.5/32" {
		t.Fatalf("pending %+v", p)
	}
}

// The rules can decide again: one setting, and the marked person with a
// probe is banned as before.
func TestEngineBackToRules(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "rules")
	v.st.MarkPerson("203.0.113.7/32", "you marked it as a person", v.now+86400)
	v.probe("203.0.113.7")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.7/32"); b == nil || !b.Active {
		t.Fatal("the rules didn't ban")
	}
	if d := shadowDiffs(t, v); d["203.0.113.7/32"] != [2]string{"ban", "review"} {
		t.Fatalf("disagreements %v", d)
	}
}

// SSH tries from an address your sites answered 10 times: a review, where
// the rules banned.
func TestNewEngineWeakSignReviews(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.e.Triage = triage.New()
	for i := 0; i < 10; i++ {
		v.e.Triage.Saw(readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/", Time: v.now - 50 + int64(i)})
	}
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
	if !v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("no review")
	}
	// no "kept going" ban: three times the count still waits for you
	v.now += 30
	v.ssh("203.0.113.5", 15)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned while waiting for a review: %+v", b)
	}
	// certain evidence doesn't wait
	v.probe("203.0.113.5")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil || !b.Active || v.st.Reviewing("203.0.113.5/32") {
		t.Fatalf("not banned for a probe: %+v", b)
	}
}

// An address at 60 gets a watching record with its score.
func TestNewEngineRecordsScore(t *testing.T) {
	v := setup(t, false)
	v.ssh("203.0.113.5", 3)
	v.round(t)
	if c, _ := v.st.Case("203.0.113.5/32"); c == nil || c.State != "watching" || c.Score != 60 {
		t.Fatalf("record %+v", c)
	}
}

// Review finding 1: a never-ban address under any threshold isn't listed as spared.
func TestNewEngineNeverOnlyAt100(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.ssh("192.0.2.77", 3) // home, 60
	v.round(t)
	if p := v.e.ProtectedHits(); len(p) != 0 {
		t.Fatalf("listed as spared: %+v", p)
	}
	if c, _ := v.st.Case("192.0.2.77/32"); c != nil {
		t.Fatalf("a record for a never-ban address: %+v", c)
	}
}

// Review finding 2: after you decide "person", the same evidence doesn't
// open the review again; new certain evidence does.
func TestNewEngineDecidedPersonStays(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.st.MarkPerson("203.0.113.7/32", "you marked it as a person", v.now+86400)
	v.probe("203.0.113.7")
	v.round(t)
	if !v.st.Reviewing("203.0.113.7/32") {
		t.Fatal("no review")
	}
	v.now += 10
	if err := v.e.DecideReview("203.0.113.7/32", "person"); err != nil {
		t.Fatal(err)
	}
	v.now += 10
	v.round(t)
	if v.st.Reviewing("203.0.113.7/32") {
		t.Fatal("the review came back for the same evidence")
	}
	v.now += 10
	v.probe("203.0.113.7")
	v.round(t)
	if !v.st.Reviewing("203.0.113.7/32") {
		t.Fatal("new certain evidence: no review")
	}
}

// Review finding 3: in dry run, a listed address gets one decision row,
// however its count goes on.
func TestNewEngineListedOnce(t *testing.T) {
	v := setup(t, true)
	useEngine(t, v, "new")
	v.ssh("203.0.113.5", 5)
	v.round(t)
	v.now += 5
	v.ssh("203.0.113.5", 2)
	v.round(t)
	var n int
	v.st.DB().QueryRow(`SELECT count(*) FROM decisions WHERE network=?`, "203.0.113.5/32").Scan(&n)
	if n != 1 {
		t.Fatalf("%d decision rows", n)
	}
}

// Review finding 4: a range ban covers its addresses: no extra ban inside it.
func TestNewEngineRangeCovers(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.e.Hosting = func(string) bool { return true } // ranges are for hosting networks
	for i := 1; i <= 5; i++ {
		n := fmt.Sprintf("203.0.113.%d/32", i)
		v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "ssh", Reason: "ssh", Created: v.now - 100, Started: v.now - 100, Active: true, Strikes: 1})
	}
	v.ssh("203.0.113.9", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.0/24"); b == nil || !b.Active {
		t.Fatal("no range ban")
	}
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b != nil {
		t.Fatalf("an extra ban inside the range: %+v", b)
	}
}

// Review finding 5: a burst from before a restart, older than its window
// but still in the events, is banned, as the rules did.
func TestNewEngineOlderBurst(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	for i := 0; i < 5; i++ {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now - 1200 + int64(i)*10, Kind: event.SSH, IP: "203.0.113.5", Detail: "root", Source: "sshd"})
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil || !b.Active {
		t.Fatal("not banned")
	}
}

// A probe ban reads as the rule's sentence, with the real count.
func TestNewEngineProbeReason(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.probe("203.0.113.8")
	v.probe("203.0.113.8")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.8/32"); b == nil || b.Reason != "2 probes for known weak spots within 60 minutes" {
		t.Fatalf("ban %+v", b)
	}
}

// One request for a site this server doesn't have, from a hosting network with
// a tool User-Agent: not a ban. (Its own rule needs 20, as many set it.)
func TestNewEngineOneRequestNoBan(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	s, _ := v.st.Settings()
	s.NoHost.Count = 20
	if err := v.st.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	v.e.Hosting = func(string) bool { return true }
	v.e.Triage = triage.New()
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.9", Host: "192.0.2.1", Path: "/", Method: "GET", Status: 404, Proto: "HTTP/1.1", UA: "python-requests/2.34.2", Time: v.now - 5})
	v.src.queue = append(v.src.queue, event.Event{Time: v.now - 5, Kind: event.NoHost, IP: "203.0.113.9", Detail: "192.0.2.1", Source: "traefik"})
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b != nil {
		t.Fatalf("banned: %+v", b)
	}
}

// The bot signs weight reaches the engine's decision.
func TestNewEngineBotSignsWeight(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	s, _ := v.st.Settings()
	s.BotSigns = "less"
	if err := v.st.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	v.e.Hosting = func(string) bool { return true }
	v.ssh("203.0.113.9", 4) // 80 × 1.25
	v.round(t)
	b, _ := v.st.BanByNetwork("203.0.113.9/32")
	if b == nil || b.Reason != "4 failed SSH logins within 10 minutes; ×1.25 for hosting network: score 100" {
		t.Fatalf("ban %+v", b)
	}
}

// The last round's judgement of an address stays readable for its page.
func TestNewEngineJudgementKept(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.ssh("203.0.113.9", 3) // 60: watching
	v.round(t)
	in, out, ok := v.e.Judgement("203.0.113.9/32")
	if !ok || out.Score != 60 || out.Result != "watching" || len(in.Evidence) != 1 || in.Evidence[0].Reason != "3 failed SSH logins within 10 minutes" {
		t.Fatalf("judgement %v %+v %+v", ok, out, in)
	}
	if _, _, ok := v.e.Judgement("198.51.100.1/32"); ok {
		t.Error("judged an address with no evidence")
	}
}
