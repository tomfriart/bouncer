package detect

import (
	"cmp"
	"net/netip"
	"slices"
)

// Score is what one rule counts for an address group in its window now.
type Score struct {
	Network     string  `json:"network"`
	Rule        string  `json:"rule"`
	Setting     string  `json:"setting"`
	Count       int     `json:"count"`
	Need        int     `json:"need"`
	Reason      string  `json:"reason"`
	EvidenceIDs []int64 `json:"-"`
}

// CertainRules: one hit is proof (the new engine's certain evidence).
var CertainRules = map[string]bool{"probe": true, "exploit": true, "trap": true, "trapname": true, "sshuser": true, "range": true, "stray": true}

// score counts a rule's events in its busiest window among the events kept
// (the latest of equals), as the rules did: a burst from before a restart
// still counts. A stretch its accept turns down doesn't count.
// reason says it in the rule's own sentence, from the window and its count.
func (e *evaluator) score(k netip.Prefix, rule, setting string, evs []Stored, win int64, need int, key func(Stored) string, accept func([]Stored) bool, reason func([]Stored, int) string) {
	if covers(e.active, k) {
		return
	}
	var sorted []Stored
	for _, ev := range evs {
		if ev.Time <= e.in.Now {
			sorted = append(sorted, ev)
		}
	}
	slices.SortStableFunc(sorted, func(a, b Stored) int { return cmp.Compare(a.Time, b.Time) })
	keys := map[string]int{}
	n, from, to := 0, 0, -1
	for i, j := 0, 0; j < len(sorted); j++ {
		if key != nil {
			keys[key(sorted[j])]++
		}
		for sorted[i].Time < sorted[j].Time-win {
			if key != nil {
				if kk := key(sorted[i]); keys[kk] == 1 {
					delete(keys, kk)
				} else {
					keys[kk]--
				}
			}
			i++
		}
		c := j - i + 1
		if key != nil {
			c = len(keys)
		}
		if c >= n {
			n, from, to = c, i, j
		}
	}
	w := sorted[from : to+1]
	if rule == "multi" && n < 2 { // one kind is no mix of kinds: its own rule counts it
		return
	}
	if n == 0 || accept != nil && n >= need && !accept(w) {
		return
	}
	ids := make([]int64, len(w))
	for i, x := range w {
		ids[i] = x.ID
	}
	*e.scores = append(*e.scores, Score{Network: k.String(), Rule: rule, Setting: setting, Count: n, Need: need, Reason: reason(w, n), EvidenceIDs: ids})
}
