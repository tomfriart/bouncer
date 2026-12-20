package detect

import "net/netip"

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

// score counts a rule's events in the window ending now; a stretch its accept
// turns down doesn't count.
func (e *evaluator) score(k netip.Prefix, rule, setting string, evs []Stored, win int64, need int, key func(Stored) string, accept func([]Stored) bool) {
	if covers(e.active, k) {
		return
	}
	since := e.in.Now - win
	var w []Stored
	seen := map[string]bool{}
	for _, ev := range evs {
		if ev.Time < since || ev.Time > e.in.Now {
			continue
		}
		w = append(w, ev)
		if key != nil {
			seen[key(ev)] = true
		}
	}
	n := len(w)
	if key != nil {
		n = len(seen)
	}
	if n == 0 || accept != nil && n >= need && !accept(w) {
		return
	}
	ids := make([]int64, len(w))
	for i, x := range w {
		ids[i] = x.ID
	}
	*e.scores = append(*e.scores, Score{Network: k.String(), Rule: rule, Setting: setting, Count: n, Need: need, Reason: rule, EvidenceIDs: ids})
}
