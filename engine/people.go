package engine

import (
	"net/netip"
	"strings"
	"sync"

	"bouncer/detect"
	"bouncer/learn"
	"bouncer/store"
	"bouncer/triage"
)

// Only people teach what is normal here. Who is one must be beyond doubt: the
// home connection, a single address the owner allowed, one that logged in to an
// app, or one the owner said is a person. A visitor who comes every day isn't:
// a patient bot does that too.

// people says by what an address group is provably a person now: "home", "you"
// (the owner said so), "allowed" or "login"; "" when it isn't. A range the owner
// allowed or marked proves nothing about one address in it.
func (e *Engine) people(now int64) (func(netip.Prefix) string, error) {
	single := map[netip.Prefix]string{}
	add := func(p netip.Prefix, why string) {
		if k := detect.Key(p.Addr()); p.Bits() >= k.Bits() {
			single[k] = why
		}
	}
	for _, p := range detect.Protect() {
		add(p, "allowed")
	}
	allow, err := e.St.Allowlist()
	if err != nil {
		return nil, err
	}
	for _, a := range allow {
		if p, err := detect.ParsePrefix(a); err == nil {
			add(p, "allowed")
		}
	}
	marks, err := e.St.People(now)
	if err != nil {
		return nil, err
	}
	for _, m := range marks {
		if p, err := detect.ParsePrefix(m.Network); err == nil {
			add(p, "you")
		}
	}
	return func(k netip.Prefix) string {
		if why, _ := detect.Protected(k.String(), nil); strings.HasPrefix(why, "home connection") {
			return "home"
		}
		if why := single[k]; why != "" {
			return why
		}
		if e.Triage != nil && len(e.Triage.Get(k, now).Logins) > 0 {
			return "login"
		}
		return ""
	}, nil
}

// usedPath says whether a probe path is a page people use (detect.Input). Who is
// known is looked up once, when it matters; when it can't be, a page someone got
// counts as one.
func (e *Engine) usedPath(now int64) func(path, ip string) bool {
	who := sync.OnceValue(func() func(netip.Prefix) string {
		who, err := e.people(now)
		if err != nil {
			e.Log.Warn("reading who is known here", "err", err)
			return func(netip.Prefix) string { return "maybe" }
		}
		return who
	})
	return func(path, ip string) bool {
		return e.Paths.UsedByOthers(path, ip, func(k netip.Prefix) bool { return who()(k) != "" })
	}
}

// spared are the days of everyone who is known now, people and regular visitors
// alike: no lower limit may ban them for what they did.
func (e *Engine) spared(evs []detect.Stored, now int64) (map[learn.Day]bool, error) {
	who, err := e.people(now)
	if err != nil {
		return nil, err
	}
	known := map[netip.Prefix]bool{}
	out := map[learn.Day]bool{}
	for _, ev := range evs {
		a, err := netip.ParseAddr(ev.IP)
		if err != nil {
			continue
		}
		k := detect.Key(a)
		is, asked := known[k]
		if !asked {
			_, regular := e.Served.Regular(k)
			is = regular || who(k) != ""
			known[k] = is
		}
		if is {
			out[learn.Day{Net: k, Day: ev.Time / 86400}] = true
		}
	}
	return out, nil
}

// notePeople keeps which of the addresses just seen were people, by day.
func (e *Engine) notePeople(seen []triage.Saved, now int64) error {
	if len(seen) == 0 {
		return nil
	}
	who, err := e.people(now)
	if err != nil {
		return err
	}
	var days []store.PersonDay
	for _, s := range seen {
		if why := who(s.Network); why != "" {
			days = append(days, store.PersonDay{Network: s.Network.String(), Day: s.Last / 86400, Why: why})
		}
	}
	return e.St.AddPersonDays(days)
}
