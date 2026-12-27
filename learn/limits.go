package learn

import (
	"maps"
	"slices"

	"bouncer/detect"
)

// The counts of the rules that add up follow what people here do: twice the
// most any of them did. Failed logins, SSH guesses and closed ports never do,
// and neither does hard proof.

const (
	lowest = 5 // no count is learned below this, or below the owner's own when that is lower
	enough = 3 // person-days before a count may come down, or a reason says what people do
	// oneSign is what one bot sign makes of a count: a visitor may be on a VPN
	// the next time
	oneSign = 1.5
)

// Limit is one rule's learned count.
type Limit struct {
	Rule  string `json:"rule"`    // its setting name
	Base  int    `json:"yours"`   // the owner's count
	Win   int    `json:"seconds"` // and window
	Value int    `json:"now"`     // the count in force
	Most  int    `json:"most"`    // the most a person did in that time
	Days  int    `json:"days"`    // the person-days that shows
	Held  bool   `json:"held"`    // the owner undid it: it stays theirs until it may learn again
}

// counted are the rules that learn. Pages and bursts, about the owner's own
// sites, only ever loosen: a visitor with a busy app looks like a scanner there.
var counted = []struct {
	rule string
	get  func(*detect.Settings) (count *int, win int)
}{
	{"nohost", func(s *detect.Settings) (*int, int) { return &s.NoHost.Count, s.NoHost.Minutes * 60 }},
	{"nohostOwn", func(s *detect.Settings) (*int, int) { return &s.NoHostOwn.Count, s.NoHostOwn.Minutes * 60 }},
	{"web", func(s *detect.Settings) (*int, int) { return &s.Web.Count, s.Web.Minutes * 60 }},
	{"burst", func(s *detect.Settings) (*int, int) { return &s.Burst.Count, s.Burst.Seconds }},
}

// Next is tomorrow's count: up at once, down at most a quarter a night and only
// when enough person-days show it. Never above three times the owner's (base).
func Next(base, value, most, days int, tight bool) int {
	least := base
	if tight {
		least = min(lowest, base)
	}
	want := min(max(2*most, least), 3*base)
	if want >= value {
		return want
	}
	if days < enough {
		return value
	}
	return max(want, (3*value+3)/4)
}

// Most is what the busiest person did in one window, per rule, on these days.
// What is normal here counts too, and so does what a site answered in between:
// a limit must leave room for it. Where a day counts as well, at a multiple of
// the window's count, the day is worth that much less.
func Most(in Input, days map[Day]string) map[string]int {
	d := in.In
	d.Bans, d.Events, d.Served, d.Normal = nil, nil, nil, nil
	d.Now += detect.RoutingPause + 1 // an outage going on now hides nothing
	for _, ev := range in.In.Events {
		if day, ok := dayOf(ev); ok && days[day] != "" {
			d.Events = append(d.Events, ev)
		}
	}
	d.Day = d.Events
	out, own := map[string]int{}, map[string]int{}
	for _, c := range counted {
		n, _ := c.get(&d.Settings)
		out[c.rule], own[c.rule] = 0, *n
	}
	for _, s := range detect.Scores(d) {
		if n, ok := out[s.Setting]; ok {
			out[s.Setting] = max(n, (s.Count*own[s.Setting]+s.Need-1)/s.Need)
		}
	}
	return out
}

// Current are the limits of the rules that are on, as they are in force. A count
// learned from another number or window than the owner's now is left aside.
func Current(st detect.Settings, ls []Limit) []Limit {
	out := []Limit{}
	for _, c := range counted {
		count, win := c.get(&st)
		if st.Off(c.rule) || *count <= 0 || win <= 0 {
			continue
		}
		l := Limit{Rule: c.rule, Base: *count, Win: win, Value: *count}
		if i := slices.IndexFunc(ls, func(o Limit) bool { return o.Rule == c.rule }); i >= 0 {
			o := ls[i]
			if o.Win == l.Win {
				l.Most, l.Days = o.Most, o.Days
				if o.Base == l.Base {
					l.Value = o.Value
				}
			}
			l.Held = o.Held
		}
		out = append(out, l)
	}
	return out
}

// withOff adds what was learned for rules that are off now: it stays as it was.
func withOff(ls, old []Limit) []Limit {
	for _, o := range old {
		if !slices.ContainsFunc(ls, func(l Limit) bool { return l.Rule == o.Rule }) {
			ls = append(ls, o)
		}
	}
	return ls
}

// Limits are the counts for tomorrow. One that would have banned someone who
// comes here doesn't come down. With learning off, or held, it stays.
func Limits(in Input, old []Limit) []Limit {
	clean := Clean(in)
	most := Most(in, clean)
	known := in
	known.People = maps.Clone(in.People)
	for d := range in.Spared {
		if known.People[d] == "" {
			known.People[d] = "spared"
		}
	}
	near := Most(in, Clean(known))
	out := Current(in.In.Settings, old)
	for i := range out {
		l := &out[i]
		l.Most, l.Days = most[l.Rule], len(clean)
		if l.Held || !in.In.Settings.LearnLimits {
			continue
		}
		v := Next(l.Base, l.Value, l.Most, l.Days, l.Rule == "nohost" || l.Rule == "nohostOwn")
		if v > l.Value || oneSign*float64(near[l.Rule]) < float64(v) {
			l.Value = v
		}
	}
	return withOff(out, old)
}

// Hold gives a limit back to the owner, or (not held) lets it learn again from
// tonight on. ok is false for a rule that doesn't learn, or is off.
func Hold(st detect.Settings, old []Limit, rule string, held bool) (ls []Limit, ok bool) {
	ls = Current(st, old)
	for i := range ls {
		if l := &ls[i]; l.Rule == rule {
			if ok, l.Held = true, held; held {
				l.Value = l.Base
			}
		}
	}
	return withOff(ls, old), ok
}

// Apply puts the learned counts in force, and says what people here did at most
// (per setting name, once enough days show it).
func Apply(st detect.Settings, ls []Limit) (detect.Settings, map[string]int) {
	most := map[string]int{}
	for _, l := range Current(st, ls) {
		for _, c := range counted {
			if c.rule == l.Rule {
				count, _ := c.get(&st)
				*count = l.Value
			}
		}
		if l.Days >= enough {
			most[l.Rule] = l.Most
		}
	}
	return st, most
}

// Change is a count that moved, and the most a person did.
type Change struct {
	Rule   string `json:"rule"`
	Was    int    `json:"was"`
	Now    int    `json:"now"`
	Most   int    `json:"most"`
	Undone bool   `json:"undone"` // the owner did it
}

// Moved are the counts in force that differ from the old ones.
func Moved(old, now []Limit) []Change {
	var out []Change
	for _, l := range now {
		was := l.Base
		for _, o := range old {
			if o.Rule == l.Rule && o.Base == l.Base && o.Win == l.Win {
				was = o.Value
			}
		}
		if was != l.Value {
			out = append(out, Change{Rule: l.Rule, Was: was, Now: l.Value, Most: l.Most, Undone: l.Held})
		}
	}
	return out
}
