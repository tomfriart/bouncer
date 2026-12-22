// Package learn works out what people's days teach: which requests are normal
// here, and which probe patterns were wrong. Pure: the engine gathers the input
// and applies the answers.
package learn

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/readers"
	"bouncer/triage"
)

// maxNew: a person's day with more new requests than this teaches nothing:
// somebody is testing.
const maxNew = 50

// Day is one address group's day (unix/86400).
type Day struct {
	Net netip.Prefix
	Day int64
}

// Input is what the lessons are drawn from.
type Input struct {
	// In: the events, the settings, and the "Normal here" list as it is now
	In detect.Input
	// People: the days an address was provably a person, and by what
	People map[Day]string
	// Spared: more days of visitors that no lower limit may ban, though they
	// teach nothing: regular visitors, and people before they were known
	Spared map[Day]bool
	// Learned: the probe patterns that came from the pattern finder
	Learned []string
	// Never: what the owner took off the list; nil: nothing
	Never func(detect.Asked) bool
}

// Found is a request a person made, by what they are known, and when last.
type Found struct {
	detect.Asked
	Who  string
	Last int64
}

// Wrong is a probe pattern that matched a person's request.
type Wrong struct {
	Pattern string
	Found
}

// Clean are the person-days that teach: without hard proof (then the owner was
// testing), and without a heap of new requests.
func Clean(in Input) map[Day]string {
	theirs := map[Day][]detect.Stored{}
	for _, ev := range in.In.Events {
		if d, ok := dayOf(ev); ok && in.People[d] != "" {
			theirs[d] = append(theirs[d], ev)
		}
	}
	out := map[Day]string{}
	for d, who := range in.People {
		if len(in.proven(theirs[d])) > 0 {
			continue
		}
		fresh := map[detect.Asked]bool{}
		for _, ev := range theirs[d] {
			if in.In.Odd(ev) {
				fresh[detect.AskedFor(ev.Event)] = true
			}
		}
		if len(fresh) <= maxNew {
			out[d] = who
		}
	}
	return out
}

// Requests are what people asked for on the owner's sites and domains that would
// count against them: fresh is new, used is on the list already. wrong are the
// found patterns that took one of them for a probe. By name and page.
func Requests(in Input) (fresh, used []Found, wrong []Wrong) {
	clean := Clean(in)
	scanned := in.scanned()
	open := in.In // what counts when nothing is on the list
	open.Normal = nil
	found := func(m map[string]*Found, key string, f Found) {
		if old := m[key]; old == nil || f.Last > old.Last {
			m[key] = &f
		}
	}
	news, uses, bad := map[string]*Found{}, map[string]*Found{}, map[string]*Found{}
	for _, ev := range in.In.Events {
		d, ok := dayOf(ev)
		who := clean[d]
		a := detect.AskedFor(ev.Event)
		if !ok || who == "" || !in.ours(a.Host) {
			continue
		}
		f := Found{a, who, ev.Time}
		if ev.Kind == event.Probe { // on a clean day only found patterns match it
			for _, p := range in.Learned {
				if slices.Contains(in.In.Settings.ProbePaths, p) && readers.IsProbe(ev.Detail, []string{p}) {
					found(bad, p, f)
				}
			}
			ev.Kind = event.Web // without them it is a refused page
		}
		key := a.Host + " " + a.Page
		switch {
		case !open.Odd(ev):
		case in.In.Normal != nil && in.In.Normal(a):
			found(uses, key, f)
		case !detect.HiddenFile(a.Page) && !scanned[a] && (in.Never == nil || !in.Never(a)):
			found(news, key, f)
		}
	}
	for p, f := range bad {
		wrong = append(wrong, Wrong{p, *f})
	}
	slices.SortFunc(wrong, func(a, b Wrong) int { return strings.Compare(a.Pattern, b.Pattern) })
	return sorted(news), sorted(uses), wrong
}

func sorted(m map[string]*Found) []Found {
	var out []Found
	for _, f := range m {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(a, b Found) int {
		return cmp.Or(strings.Compare(a.Host, b.Host), strings.Compare(a.Page, b.Page))
	})
	return out
}

func dayOf(ev detect.Stored) (Day, bool) {
	a, err := netip.ParseAddr(ev.IP)
	if err != nil {
		return Day{}, false
	}
	return Day{detect.Key(a), ev.Time / 86400}, true
}

// ours: a site of the owner's, or a name under their domains.
func (in Input) ours(host string) bool {
	return host != "" && (detect.Seen(in.In.Seen, host) > 0 || detect.OwnDomain(host, in.In.Settings.OwnDomains))
}

// scanned is what proven scanners asked for.
func (in Input) scanned() map[detect.Asked]bool {
	var theirs []detect.Stored
	for _, ev := range in.In.Events {
		if d, ok := dayOf(ev); ok && in.People[d] == "" { // the owner's own tests make nobody a scanner
			theirs = append(theirs, ev)
		}
	}
	bad := in.proven(theirs)
	out := map[detect.Asked]bool{}
	for _, ev := range theirs {
		if d, _ := dayOf(ev); bad[d.Net] {
			out[detect.AskedFor(ev.Event)] = true
		}
	}
	return out
}

// proven are the addresses with hard proof among these events, probes that only
// a found pattern matches left aside.
func (in Input) proven(evs []detect.Stored) map[netip.Prefix]bool {
	out := map[netip.Prefix]bool{}
	st := in.In.Settings
	theirs := slices.DeleteFunc(slices.Clone(st.ProbePaths), func(p string) bool { return slices.Contains(in.Learned, p) })
	d := in.In
	d.Bans, d.Events = nil, nil
	for _, ev := range evs {
		if ev.Kind == event.Probe && !strings.HasPrefix(ev.Detail, "method ") && !readers.IsProbe(ev.Detail, theirs) {
			continue
		}
		d.Events = append(d.Events, ev)
		if ev.Kind == event.NoHost && !st.Off("stray") && detect.Seen(in.In.Seen, ev.Host) == 0 && triage.IsStray(ev.Host, ev.Page, st.OwnDomains) {
			k, _ := dayOf(ev)
			out[k.Net] = true
		}
	}
	for _, s := range detect.Scores(d) {
		if p, err := detect.ParsePrefix(s.Network); err == nil && detect.CertainRules[s.Rule] {
			out[p] = true
		}
	}
	return out
}
