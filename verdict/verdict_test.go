package verdict

import (
	"strings"
	"testing"
)

func ev(rule string, certain bool, count, need int) Evidence {
	return Evidence{Rule: rule, Certain: certain, Count: count, Need: need, Reason: rule}
}

func TestDecide(t *testing.T) {
	for _, c := range []struct {
		name  string
		in    Input
		want  string
		score int
		short bool
	}{
		{"nothing yet", Input{Evidence: []Evidence{ev("ssh", false, 1, 3)}}, Watching, 33, false},
		{"certain, no signs", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}}, Ban, 100, false},
		{"certain, weak signs", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}, Weak: []string{"a known client: Immich"}}, Ban, 100, false},
		{"certain, strong sign", Input{Evidence: []Evidence{ev("stray", true, 1, 1)}, Strong: []string{"logged in at Immich"}}, Review, 100, false},
		// no sign either way: a person with an old bookmark, or a quiet bot: you decide
		{"uncertain, no signs", Input{Evidence: []Evidence{ev("nohost", false, 2, 2)}}, Review, 100, false},
		// first seen at 3 times the count: still a review
		{"uncertain, no signs, first sight", Input{Evidence: []Evidence{ev("nohost", false, 6, 2)}}, Review, 300, false},
		// it kept going while waiting for a review: 3 times the count bans
		{"uncertain, no signs, kept going", Input{Evidence: []Evidence{ev("nohost", false, 6, 2)}, Reviewing: true}, Ban, 300, false},
		{"uncertain, no signs, waiting", Input{Evidence: []Evidence{ev("nohost", false, 5, 2)}, Reviewing: true}, Review, 250, false},
		// SSH guessing, port scans and scanner tools aren't a person's mistake: banned
		{"ssh, no signs", Input{Evidence: []Evidence{ev("ssh", false, 5, 5)}}, Ban, 100, false},
		{"scan, no signs", Input{Evidence: []Evidence{ev("scan", false, 20, 20)}}, Ban, 100, false},
		{"agent, no signs", Input{Evidence: []Evidence{ev("agent", false, 1, 1)}}, Ban, 100, false},
		{"failed logins, no signs", Input{Evidence: []Evidence{ev("login", false, 5, 5)}}, Review, 100, false},
		{"uncertain, weak", Input{Evidence: []Evidence{ev("nohost", false, 2, 2)}, Weak: []string{"got 12 answers"}}, Review, 100, false},
		// the owner's phone: 20 bare-IP requests and a login: spared
		{"uncertain, strong", Input{Evidence: []Evidence{ev("nohost", false, 20, 20)}, Strong: []string{"logged in at Vaultwarden"}}, Spared, 100, false},
		// a hosting scanner: 6 of 20 unknown names, plain http, no User-Agent: 30 × 3 = 90
		{"signs short of 100", Input{Evidence: []Evidence{ev("nohost", false, 6, 20)}, Hosting: true,
			Bot: []string{"hosting network", "plain http only", "no User-Agent"}}, Watching, 90, false},
		// the 7th name: 35 × 3 = 105, banned short
		{"signs make 100", Input{Evidence: []Evidence{ev("nohost", false, 7, 20)}, Hosting: true,
			Bot: []string{"hosting network", "plain http only", "no User-Agent"}}, Ban, 105, true},
		{"signs at home: not short", Input{Evidence: []Evidence{ev("nohost", false, 14, 20)},
			Bot: []string{"plain http only"}}, Ban, 105, false},
		{"signs never ban alone", Input{Bot: []string{"hosting network", "no User-Agent"}}, Watching, 0, false},
		{"signs only multiply uncertain", Input{Evidence: []Evidence{ev("probe", true, 0, 1)}, Bot: []string{"a", "b", "c"}}, Watching, 0, false},
		{"research, weak", Input{Evidence: []Evidence{ev("nohost", false, 2, 2)}, Research: true, Weak: []string{"got 12 answers"}}, Ban, 100, false},
		{"research, strong", Input{Evidence: []Evidence{ev("nohost", false, 2, 2)}, Research: true, Strong: []string{"a regular visitor"}}, Review, 100, false},
		{"never-ban list", Input{Evidence: []Evidence{ev("exploit", true, 1, 1)}, Never: "home connection"}, Never, 100, false},
		{"the highest rule counts", Input{Evidence: []Evidence{ev("ssh", false, 2, 3), ev("web", false, 20, 40)}}, Watching, 66, false},
	} {
		got := Decide(c.in)
		if got.Result != c.want || got.Score != c.score || got.Short != c.short {
			t.Errorf("%s: %+v, want %s score %d short %v", c.name, got, c.want, c.score, c.short)
		}
		if got.Why == "" {
			t.Errorf("%s: no why", c.name)
		}
	}
}

func TestMultiplierCapped(t *testing.T) {
	got := Decide(Input{Evidence: []Evidence{ev("web", false, 10, 40)}, Bot: []string{"1", "2", "3", "4", "5"}})
	if got.Score != 75 { // 25 × 3, not × 7.6
		t.Fatalf("score %d", got.Score)
	}
}

// The why reads as the rule's own sentence; bot signs add one clause.
func TestWhy(t *testing.T) {
	say := func(rule string, certain bool, count, need int, reason string) Evidence {
		e := ev(rule, certain, count, need)
		e.Reason = reason
		return e
	}
	for _, c := range []struct {
		in   Input
		want string
	}{
		{Input{Evidence: []Evidence{say("probe", true, 17, 1, "17 probes for known weak spots within 60 minutes")}},
			"17 probes for known weak spots within 60 minutes"},
		{Input{Evidence: []Evidence{say("ssh", false, 5, 5, "5 failed SSH logins within 10 minutes")}},
			"5 failed SSH logins within 10 minutes"},
		{Input{Evidence: []Evidence{say("nohost", false, 7, 20, "7 requests for sites this server doesn't have within 60 minutes")}, Hosting: true, Bot: []string{"hosting network", "plain http only", "no User-Agent"}},
			"7 requests for sites this server doesn't have within 60 minutes; ×3 for hosting network, plain http only, no User-Agent: score 105"},
		{Input{Evidence: []Evidence{say("multi", false, 1, 2, "1 different kind of attack within 60 minutes")}, Hosting: true, Research: true, Bot: []string{"hosting network", "research network"}},
			"a research scanner network; 1 different kind of attack within 60 minutes; ×2.25 for hosting network, research network: score 112"},
		{Input{Evidence: []Evidence{say("ssh", false, 3, 5, "3 failed SSH logins within 10 minutes")}},
			"3 failed SSH logins within 10 minutes: score 60"},
	} {
		if got := Decide(c.in).Why; got != c.want {
			t.Errorf("why\n got %q\nwant %q", got, c.want)
		}
	}
}

// The bot signs weight: less, normal (the default) or more.
func TestBotSignsWeight(t *testing.T) {
	two := []string{"hosting network", "no User-Agent"}
	five := []string{"1", "2", "3", "4", "5"}
	for _, c := range []struct {
		weight    string
		bot       []string
		score     int
		factorTxt string
	}{
		{"less", two, 31, "×1.56"},   // 20 × 1.25²
		{"", two, 45, "×2.25"},       // 20 × 1.5²
		{"normal", two, 45, "×2.25"}, // the same
		{"more", two, 61, "×3.06"},   // 20 × 1.75²
		{"less", five, 40, "×2"},     // cap 2
		{"normal", five, 60, "×3"},   // cap 3
		{"more", five, 70, "×3.5"},   // cap 3.5
	} {
		got := Decide(Input{Evidence: []Evidence{ev("web", false, 8, 40)}, Bot: c.bot, Weight: c.weight})
		if got.Score != c.score || !strings.Contains(got.Why, c.factorTxt+" for") {
			t.Errorf("%q %d signs: score %d why %q", c.weight, len(c.bot), got.Score, got.Why)
		}
	}
}

// With two kinds of certain evidence, the why names the strongest, as the
// engine names the ban (its rule) after it.
func TestWhyNamesStrongestCertain(t *testing.T) {
	for _, in := range [][]Evidence{{ev("sshuser", true, 2, 1), ev("probe", true, 3, 1)}, {ev("probe", true, 3, 1), ev("sshuser", true, 2, 1)}} {
		if got := Decide(Input{Evidence: in}); got.Result != Ban || got.Why != "probe" {
			t.Errorf("%v: %+v", in, got)
		}
	}
}
