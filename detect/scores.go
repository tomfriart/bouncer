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
var CertainRules = map[string]bool{"probe": true, "exploit": true, "agent": true, "trap": true, "trapname": true, "sshuser": true, "range": true, "stray": true}

// count is what one rule counts of an address's events.
type count struct {
	rule, setting string
	evs           []Stored
	win           int64                          // seconds
	need          int                            // the count that is enough
	key           func(Stored) string            // nil: every event counts; else the different keys do
	accept        func(served, n int) bool       // must also hold, for the answers in the same stretch; nil: none
	reason        func(w []Stored, n int) string // says it in the rule's own sentence
}

// Unknown names under your domains count over a day too, at dayTimes the count
// of their own window: someone who tries one every few minutes.
const (
	DayWindow = 86400
	dayTimes  = 2
)

// DayCount is how many of them in a day are enough (Input.Day); 0: a day of them
// doesn't count with these settings.
func DayCount(st Settings) int {
	if len(st.OwnDomains) == 0 || st.Off("nohostOwn") || st.NoHostOwn.Minutes <= 0 || st.NoHostOwn.Minutes*60 >= DayWindow {
		return 0
	}
	return dayTimes * max(st.NoHostOwn.Count, 0)
}

// score notes what a rule counts, counted in one way or in several: the one
// nearest to its limit.
func (e *evaluator) score(k netip.Prefix, ended int64, ways ...count) {
	var best Score
	for _, c := range ways {
		if s, ok := e.busiest(k, ended, c); ok && (best.Need == 0 || s.Count*best.Need > best.Count*s.Need) {
			best = s
		}
	}
	if best.Need != 0 {
		*e.scores = append(*e.scores, best)
	}
}

// busiest counts a rule's events in its busiest window among the events kept
// (the latest of equals), as the rules did: a burst from before a restart
// still counts. A stretch its accept turns down doesn't count. With a key the
// evidence is the first event of each. What adds up starts over when a ban
// ended, at the time ended.
func (e *evaluator) busiest(k netip.Prefix, ended int64, c count) (s Score, ok bool) {
	if CertainRules[c.rule] {
		ended = 0
	} else if covers(e.active, k) {
		return s, false
	}
	var sorted []Stored
	for _, ev := range c.evs {
		if ev.Time <= e.in.Now && ev.Time > ended {
			sorted = append(sorted, ev)
		}
	}
	slices.SortStableFunc(sorted, func(a, b Stored) int { return cmp.Compare(a.Time, b.Time) })
	var keys []string
	if c.key != nil {
		for _, ev := range sorted {
			keys = append(keys, c.key(ev))
		}
	}
	have := map[string]int{}
	n, from, to := 0, 0, -1
	for i, j := 0, 0; j < len(sorted); j++ {
		if keys != nil {
			have[keys[j]]++
		}
		for ; sorted[i].Time < sorted[j].Time-c.win; i++ {
			if keys == nil {
				continue
			}
			if have[keys[i]]--; have[keys[i]] == 0 {
				delete(have, keys[i])
			}
		}
		now := j - i + 1
		if keys != nil {
			now = len(have)
		}
		if now >= n {
			n, from, to = now, i, j
		}
	}
	if n == 0 {
		return s, false
	}
	w := sorted[from : to+1]
	if c.accept != nil && e.in.Served != nil && n >= c.need {
		if last := w[len(w)-1].Time; !c.accept(e.in.Served(k, last-c.win+1, last), n) {
			return s, false
		}
	}
	var ids []int64
	noted := map[string]bool{}
	for i, ev := range w {
		if keys != nil {
			if noted[keys[from+i]] {
				continue
			}
			noted[keys[from+i]] = true
		}
		ids = append(ids, ev.ID)
	}
	return Score{Network: k.String(), Rule: c.rule, Setting: c.setting, Count: n, Need: c.need, Reason: c.reason(w, n), EvidenceIDs: ids}, true
}
