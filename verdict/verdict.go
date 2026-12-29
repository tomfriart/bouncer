// Package verdict is the new engine's decision about one address group: its
// bot evidence as a score, weighed against its person signs. Pure: the engine
// gathers the input.
package verdict

import (
	"fmt"
	"math"
	"strings"
)

const (
	Ban      = "ban"
	Review   = "review"
	Spared   = "spared"   // uncertain evidence and a strong person sign
	Watching = "watching" // under 100
	Never    = "never"    // on the never-ban list (allowed, home, mail provider, reserved)
)

// Evidence is what one rule saw in its window: count of need.
type Evidence struct {
	Rule    string `json:"rule"`
	Certain bool   `json:"certain"`
	Count   int    `json:"count"`
	Need    int    `json:"need"`
	Reason  string `json:"reason"`
}

// Input is everything known about one address group.
type Input struct {
	Evidence []Evidence
	Bot      []string // bot signs: ×1.5 each on uncertain evidence, ×3 at most (Weight normal)
	Weight   string   // how much bot signs weigh: less, normal ("") or more
	Strong   []string // strong person signs: a mark, a login, a regular visitor
	Weak     []string // weak person signs: a known client, answered pages
	Research bool     // a research scanner's network
	Never    string   // why it is on the never-ban list; "": it isn't
	Step     int      // which of the lengths for uncertain evidence its next ban gets, from 1
	Long     bool     // that one lasts a day or longer: without a clear sign you decide
}

// MistakeRules can be set off by a real person by mistake: refused requests,
// failed logins at your apps, unknown names. With no sign either way you are
// asked before a ban of a day; the others show a scanner.
var MistakeRules = map[string]bool{"web": true, "burst": true, "login": true, "nohost": true, "owndomain": true, "waf": true}

// Out is the decision.
type Out struct {
	Result  string `json:"result"`
	Score   int    `json:"score"`
	Certain bool   `json:"certain"`
	Wait    bool   `json:"wait"` // a review, and a short ban for each try until you decide
	Why     string `json:"why"`
}

// weights are each bot sign's factor and the most they make together, by Weight.
var weights = map[string][2]float64{"less": {1.25, 2}, "": {1.5, 3}, "normal": {1.5, 3}, "more": {1.75, 3.5}}

// Decide applies the design's table.
func Decide(in Input) Out {
	var certain, base, strongest float64 // strongest: the certain evidence that names the ban, uncapped
	var cWhy, uWhy, uRule string
	for _, e := range in.Evidence {
		if e.Need <= 0 || e.Count <= 0 {
			continue
		}
		s := 100 * float64(e.Count) / float64(e.Need)
		if e.Certain {
			if s > strongest {
				strongest, certain, cWhy = s, math.Min(s, 100), e.Reason
			}
		} else if s > base {
			base, uWhy, uRule = s, e.Reason, e.Rule
		}
	}
	wt, ok := weights[in.Weight]
	if !ok {
		wt = weights[""]
	}
	factor := math.Min(math.Pow(wt[0], float64(len(in.Bot))), wt[1])
	uncertain := base * factor
	o := Out{}
	why := ""
	// the rule's own sentence; the score only when it isn't plain from it
	switch {
	case certain >= 100:
		o.Score, o.Certain, why = 100, true, cWhy
	default:
		o.Score = int(math.Floor(math.Max(certain, uncertain) + 1e-9))
		switch {
		case certain >= uncertain && certain > 0:
			why = fmt.Sprintf("%s: score %d", cWhy, o.Score)
		case uncertain > 0 && len(in.Bot) > 0:
			why = fmt.Sprintf("%s; ×%s for %s: score %d", uWhy, strings.TrimSuffix(strings.TrimRight(fmt.Sprintf("%.2f", factor), "0"), "."), strings.Join(in.Bot, ", "), o.Score)
		case uncertain >= 100:
			why = uWhy
		case uncertain > 0:
			why = fmt.Sprintf("%s: score %d", uWhy, o.Score)
		default:
			why = "no evidence"
		}
	}
	signs := func() string {
		var s []string
		if len(in.Strong) > 0 {
			s = append(s, "strong: "+strings.Join(in.Strong, ", "))
		}
		if len(in.Weak) > 0 {
			s = append(s, "weak: "+strings.Join(in.Weak, ", "))
		}
		return strings.Join(s, "; ")
	}
	switch {
	case in.Never != "":
		o.Result, o.Why = Never, "never banned: "+in.Never+"; "+why
	case o.Score < 100:
		o.Result, o.Why = Watching, why
	case in.Research:
		o.Result, o.Why = Ban, "a research scanner network; "+why
		if len(in.Strong) > 0 {
			o.Result, o.Why = Review, "a research scanner network, but person signs ("+signs()+"); "+why
		}
	case o.Certain:
		o.Result, o.Why = Ban, why
		if len(in.Strong) > 0 {
			o.Result, o.Why = Review, why+"; but person signs ("+signs()+")"
		}
	case len(in.Strong) > 0:
		o.Result, o.Why = Spared, why+"; spared: "+signs()
	case in.Long && len(in.Weak) > 0:
		o.Result, o.Wait, o.Why = Review, true, cameBack(in.Step, ", but it has", "It has")+" person signs: "+strings.Join(in.Weak, ", ")
	case in.Long && len(in.Bot) == 0 && MistakeRules[uRule]: // no sign either way
		o.Result, o.Wait, o.Why = Review, true, cameBack(in.Step, ", with no", "No")+" clear sign either way"
	default:
		o.Result, o.Why = Ban, why
	}
	return o
}

// cameBack starts the sentence that says why you are asked: "Came back a 4th
// time" and what follows it, or first when it is the first time.
func cameBack(step int, then, first string) string {
	switch {
	case step <= 1:
		return first
	case step == 2:
		return "Came back a 2nd time" + then
	case step == 3:
		return "Came back a 3rd time" + then
	case step == 6: // the last of the lengths, for every time after too
		return "Came back a 6th time or later" + then
	}
	return fmt.Sprintf("Came back a %dth time", step) + then
}
