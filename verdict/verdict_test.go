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
		{"uncertain, no signs", Input{Evidence: []Evidence{ev("nohost", false, 2, 2)}}, Ban, 100, false},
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

func TestWhy(t *testing.T) {
	got := Decide(Input{Evidence: []Evidence{ev("nohost", false, 7, 20)}, Hosting: true, Bot: []string{"hosting network", "plain http only", "no User-Agent"}})
	for _, w := range []string{"nohost", "×3", "hosting network"} {
		if !strings.Contains(got.Why, w) {
			t.Errorf("why %q lacks %q", got.Why, w)
		}
	}
}
