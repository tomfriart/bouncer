package verdict

import (
	"strings"
	"testing"
)

func ev(rule string, certain bool, count, need int) Evidence {
	return Evidence{Rule: rule, Certain: certain, Count: count, Need: need, Reason: rule}
}

func TestDecide(t *testing.T) {
	weak, strong := []string{"got 12 answers"}, []string{"logged in at Vaultwarden"}
	names := []Evidence{ev("nohost", false, 2, 2)}
	for _, c := range []struct {
		name  string
		in    Input
		want  string
		score int
	}{
		{"nothing yet", Input{Evidence: []Evidence{ev("ssh", false, 1, 3)}}, Watching, 33},
		{"certain, no signs", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}}, Ban, 100},
		{"certain, weak signs", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}, Weak: []string{"a known client: Immich"}}, Ban, 100},
		{"certain, strong sign", Input{Evidence: []Evidence{ev("stray", true, 1, 1)}, Strong: []string{"logged in at Immich"}}, Review, 100},
		// the owner's phone: 20 bare-IP requests and a login: spared
		{"uncertain, strong", Input{Evidence: []Evidence{ev("nohost", false, 20, 20)}, Strong: strong}, Spared, 100},
		// counts, and nothing that says who: a minute costs a person little
		{"names, no signs", Input{Evidence: names}, Ban, 100},
		{"failed logins, no signs", Input{Evidence: []Evidence{ev("login", false, 5, 5)}}, Ban, 100},
		{"names, weak", Input{Evidence: names, Weak: weak}, Ban, 100},
		{"ssh, no signs", Input{Evidence: []Evidence{ev("ssh", false, 5, 5)}}, Ban, 100},
		{"scan, no signs", Input{Evidence: []Evidence{ev("scan", false, 20, 20)}}, Ban, 100},
		// a hosting scanner: 6 of 20 unknown names, plain http, no User-Agent: 30 × 3 = 90
		{"signs short of 100", Input{Evidence: []Evidence{ev("nohost", false, 6, 20)}, Bot: []string{"hosting network", "plain http only", "no User-Agent"}}, Watching, 90},
		// the 7th name: 35 × 3 = 105, banned
		{"signs make 100", Input{Evidence: []Evidence{ev("nohost", false, 7, 20)}, Bot: []string{"hosting network", "plain http only", "no User-Agent"}}, Ban, 105},
		{"one sign at home", Input{Evidence: []Evidence{ev("nohost", false, 14, 20)}, Bot: []string{"plain http only"}}, Ban, 105},
		{"signs never ban alone", Input{Bot: []string{"hosting network", "no User-Agent"}}, Watching, 0},
		{"signs only multiply uncertain", Input{Evidence: []Evidence{ev("probe", true, 0, 1)}, Bot: []string{"a", "b", "c"}}, Watching, 0},
		{"research, weak", Input{Evidence: names, Research: true, Weak: weak}, Ban, 100},
		{"research, strong", Input{Evidence: names, Research: true, Strong: []string{"a regular visitor"}}, Review, 100},
		{"never-ban list", Input{Evidence: []Evidence{ev("exploit", true, 1, 1)}, Never: "home connection"}, Never, 100},
		{"the highest rule counts", Input{Evidence: []Evidence{ev("ssh", false, 2, 3), ev("web", false, 20, 40)}}, Watching, 66},
	} {
		got := Decide(c.in)
		if got.Result != c.want || got.Score != c.score || got.Wait {
			t.Errorf("%s: %+v, want %s score %d", c.name, got, c.want, c.score)
		}
		if got.Why == "" {
			t.Errorf("%s: no why", c.name)
		}
	}
}

// When the next ban would last a day or longer, counts without a clear sign
// wait for the owner, with a short ban meanwhile.
func TestDecideBeforeADay(t *testing.T) {
	weak, strong, bot := []string{"got 12 answers"}, []string{"logged in at Vaultwarden"}, []string{"hosting network"}
	names := []Evidence{ev("nohost", false, 2, 2)}
	for _, c := range []struct {
		name string
		in   Input
		want string
		wait bool
		why  string
	}{
		{"names, no signs", Input{Evidence: names, Step: 4}, Review, true, "Came back a 4th time, with no clear sign either way"},
		{"three times the count is no answer", Input{Evidence: []Evidence{ev("nohost", false, 6, 2)}, Step: 5}, Review, true, "Came back a 5th time, with no clear sign either way"},
		{"the last length", Input{Evidence: names, Step: 6}, Review, true, "Came back a 6th time or later, with no clear sign either way"},
		{"all lengths a day or more", Input{Evidence: names, Step: 1}, Review, true, "No clear sign either way"},
		{"failed logins, no signs", Input{Evidence: []Evidence{ev("login", false, 5, 5)}, Step: 4}, Review, true, "Came back a 4th time, with no clear sign either way"},
		{"weak person signs", Input{Evidence: names, Step: 4, Weak: weak}, Review, true, "Came back a 4th time, but it has person signs: got 12 answers"},
		{"weak person and bot signs", Input{Evidence: names, Step: 1, Weak: weak, Bot: bot}, Review, true, "It has person signs: got 12 answers"},
		{"bot signs", Input{Evidence: names, Step: 4, Bot: bot}, Ban, false, ""},
		{"ssh, no signs", Input{Evidence: []Evidence{ev("ssh", false, 5, 5)}, Step: 4}, Ban, false, ""},
		{"scan, no signs", Input{Evidence: []Evidence{ev("scan", false, 20, 20)}, Step: 4}, Ban, false, ""},
		{"strong person signs", Input{Evidence: names, Step: 4, Strong: strong}, Spared, false, ""},
		{"research", Input{Evidence: names, Step: 4, Research: true, Weak: weak}, Ban, false, ""},
		{"certain", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}, Step: 4}, Ban, false, ""},
		{"certain, strong sign", Input{Evidence: []Evidence{ev("probe", true, 1, 1)}, Step: 4, Strong: strong}, Review, false, ""},
		{"under 100", Input{Evidence: []Evidence{ev("nohost", false, 1, 2)}, Step: 4}, Watching, false, ""},
	} {
		c.in.Long = true
		if got := Decide(c.in); got.Result != c.want || got.Wait != c.wait || c.why != "" && got.Why != c.why {
			t.Errorf("%s: %+v, want %s wait %v %q", c.name, got, c.want, c.wait, c.why)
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
		{Input{Evidence: []Evidence{say("nohost", false, 7, 20, "7 different unknown names within 60 minutes")}, Bot: []string{"hosting network", "plain http only", "no User-Agent"}},
			"7 different unknown names within 60 minutes; ×3 for hosting network, plain http only, no User-Agent: score 105"},
		{Input{Evidence: []Evidence{say("web", false, 20, 40, "20 different refused pages within 10 minutes")}, Research: true, Bot: []string{"hosting network", "research network"}},
			"a research scanner network; 20 different refused pages within 10 minutes; ×2.25 for hosting network, research network: score 112"},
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
