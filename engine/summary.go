package engine

import (
	"fmt"
	"slices"
	"time"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/store"
)

// What the morning summary says about the engine itself: the short bans, what
// it learned, and on Mondays how well it judged.

const weekSecs = 7 * 86400

// shortBans counts the bans of less than a day among decisions, and those of an
// address that came back after one.
func shortBans(ds []store.Decision) (n, back int) {
	for _, d := range ds {
		if d.Applied && d.Secs > 0 && d.Secs < 86400 {
			n++
			if d.Step > 1 {
				back++
			}
		}
	}
	return n, back
}

// limitNames are the rules that learn, as the page names them.
var limitNames = map[string]string{"nohost": "unknown names", "nohostOwn": "unknown names under your domains", "web": "error answers", "burst": "refused bursts"}

// limitWords says how a limit changed, and why.
func limitWords(c store.LimitChange) string {
	why := fmt.Sprintf("no person did more than %d", c.Most)
	switch {
	case c.Now > c.Was:
		why = fmt.Sprintf("a person did %d", c.Most)
	case c.Most == 0:
		why = "no person did that"
	}
	return fmt.Sprintf("%s %d → %d (%s)", limitNames[c.Rule], c.Was, c.Now, why)
}

// learnedSince says what changed by itself since a time, and was not undone.
func (e *Engine) learnedSince(since int64) []string {
	var out []string
	cs, _ := e.St.LimitChanges(since)
	undone := map[string]bool{}
	for _, c := range cs { // newest first
		if c.Undone {
			undone[c.Rule] = true
		} else if !undone[c.Rule] {
			out = append(out, limitWords(c))
		}
	}
	slices.Reverse(out)
	ns, _ := e.St.Normals()
	ns = slices.DeleteFunc(ns, func(n store.Normal) bool { return n.Added < since })
	switch {
	case len(ns) == 1:
		out = append(out, ns[0].Host+ns[0].Page+" is normal here")
	case len(ns) > 1:
		out = append(out, fmt.Sprintf("%s%s and %d more are normal here", ns[0].Host, ns[0].Page, len(ns)-1))
	}
	ps, _ := e.St.WrongPatterns()
	for _, p := range slices.Backward(ps) {
		switch {
		case p.At < since || p.Back:
		case p.Who == "everyone":
			out = append(out, "dropped probe pattern "+p.Pattern+" (browsers and search engines ask any site for it)")
		default:
			out = append(out, fmt.Sprintf("dropped probe pattern %s (a person asked for %s)", p.Pattern, p.Page))
		}
	}
	return out
}

// week is Monday's score: the last seven days and the seven before; nil on
// other days, and when nothing was banned in either.
func (e *Engine) week(now int64) *alerts.Week {
	if time.Unix(now, 0).Weekday() != time.Monday {
		return nil
	}
	ds, _ := e.St.DecisionsSince(now - 2*weekSecs)
	i, _ := slices.BinarySearchFunc(ds, now-weekSecs, func(d store.Decision, t int64) int {
		if d.Time < t {
			return -1
		}
		return 1
	})
	w := alerts.Week{Now: e.score(ds[i:], now-weekSecs, now+1), Before: e.score(ds[:i], now-2*weekSecs, now-weekSecs)}
	if w == (alerts.Week{}) {
		return nil
	}
	return &w
}

// score counts addresses for the certain share, not bans: one address can get
// several short ones.
func (e *Engine) score(ds []store.Decision, from, to int64) alerts.Score {
	var s alerts.Score
	wrong, _ := e.St.WrongBans(from, to)
	for _, n := range wrong {
		s.Wrong += n
	}
	certain := map[string]bool{}
	for _, d := range ds {
		if d.Applied {
			certain[d.Network] = certain[d.Network] || detect.CertainRules[d.Rule]
		}
	}
	for _, c := range certain {
		s.Banned++
		if c {
			s.Certain++
		}
	}
	s.Short, s.ShortBack = shortBans(ds)
	return s
}
