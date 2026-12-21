package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// The engine that doesn't decide watches beside the one that does: every
// address where the old rules and the new engine disagree is kept
// (store.ShadowDiff) for the daily report.

const (
	shadowWrite = 60   // a disagreement already noted is written again after this
	shadowKeep  = 30   // days
	shadowMax   = 5000 // remembered disagreements; more and the memory starts over
)

type shadowMem struct {
	old, new string
	at       int64
}

// shadowState is the new engine's memory between rounds.
type shadowState struct {
	day    string
	pruned string
	seen   map[string]shadowMem
}

// oldOutcome reduces the old engine's decisions about one network to ban,
// review or leave.
func oldOutcome(ds []detect.Decision) map[string][2]string {
	rank := map[string]int{"leave": 0, "review": 1, "ban": 2}
	out := map[string][2]string{}
	for _, d := range ds {
		o, why := "ban", d.Reason
		switch {
		case d.Protected != "":
			o, why = "leave", "spared: "+d.Protected
		case d.Review != "":
			o, why = "review", d.Review
		}
		if cur, ok := out[d.Network]; !ok || rank[o] > rank[cur[0]] {
			out[d.Network] = [2]string{o, why}
		}
	}
	return out
}

// newOutcome is the new engine's result in the old one's terms.
func newOutcome(r string) string {
	switch r {
	case verdict.Ban, verdict.Review:
		return r
	}
	return "leave"
}

// shadow notes where the old rules' decisions ds and the new engine's
// verdicts js disagree, whichever of them decides.
func (e *Engine) shadow(ds []detect.Decision, js map[string]*judged, now int64) {
	day := time.Unix(now, 0).Format("2006-01-02")
	if day != e.shadowSt.day || len(e.shadowSt.seen) > shadowMax {
		e.shadowSt.day, e.shadowSt.seen = day, map[string]shadowMem{}
	}
	if e.shadowSt.pruned != day {
		e.shadowSt.pruned = day
		e.St.PruneShadow(now - shadowKeep*86400)
	}
	old := oldOutcome(ds)
	nets := make([]string, 0, len(js)+len(old))
	for n := range js {
		nets = append(nets, n)
	}
	for n := range old {
		if _, ok := js[n]; !ok {
			nets = append(nets, n)
		}
	}
	slices.Sort(nets)
	var diffs []store.ShadowDiff
	for _, n := range nets {
		o, ok := old[n]
		if !ok {
			o = [2]string{"leave", ""}
		}
		j, ok := js[n]
		if !ok {
			continue
		}
		v := j.out
		nw := newOutcome(v.Result)
		mem, seen := e.shadowSt.seen[n]
		if nw == o[0] {
			if seen {
				delete(e.shadowSt.seen, n) // they agree again; the day's row stays
			}
			continue
		}
		if seen && mem.old == o[0] && mem.new == v.Result && now-mem.at < shadowWrite {
			continue
		}
		e.shadowSt.seen[n] = shadowMem{o[0], v.Result, now}
		diffs = append(diffs, store.ShadowDiff{Day: day, Network: n, Old: o[0], New: v.Result, OldWhy: o[1], NewWhy: v.Why, Score: v.Score, First: now, Last: now})
	}
	if err := e.St.SaveShadow(diffs); err != nil {
		e.Log.Warn("saving where the engines disagree", "err", err)
	}
}

// verdictInput gathers the signs the new engine weighs about a network.
func (e *Engine) verdictInput(st store.Settings, network string, ev []verdict.Evidence, evs []detect.Stored, now int64) verdict.Input {
	in := verdict.Input{Evidence: ev, Weight: st.BotSigns}
	p, err := detect.ParsePrefix(network)
	if err != nil {
		return in
	}
	if hit, ok := e.NeverBan(network, now); ok {
		switch hit.Kind {
		case "person", "regular":
			in.Strong = append(in.Strong, hit.Why)
		default:
			in.Never = hit.Why
		}
	}
	addr := p.Addr().String()
	owner := ""
	if e.Owner != nil {
		owner = e.Owner(addr)
	}
	in.Hosting = e.hosting(addr)
	in.Research = triage.Research(owner)
	if in.Hosting {
		in.Bot = append(in.Bot, "hosting network")
	}
	if in.Research {
		in.Bot = append(in.Bot, "research network")
	}
	if e.Triage != nil && p == detect.Key(p.Addr()) {
		pr := e.Triage.Get(p, now)
		for _, a := range pr.Logins {
			in.Strong = append(in.Strong, "logged in at "+a)
		}
		for _, c := range pr.Clients {
			in.Weak = append(in.Weak, "a known client: "+c)
		}
		switch {
		case pr.Answered >= 10:
			in.Weak = append(in.Weak, fmt.Sprintf("got %d answers from your sites", pr.Answered))
		case pr.Answered >= 3 && pr.Assets > 0:
			in.Weak = append(in.Weak, fmt.Sprintf("got %d answers from your sites, page assets too", pr.Answered))
		}
		if pr.Requests >= 3 && pr.H2 == 0 {
			in.Bot = append(in.Bot, "never HTTP/2")
		}
		if pr.Requests >= 3 && pr.Plain == pr.Requests {
			in.Bot = append(in.Bot, "plain http only")
		}
		if pr.BotUA > 0 {
			in.Bot = append(in.Bot, "a crawler or tool User-Agent")
		}
		if pr.Requests > 0 && pr.NoUA == pr.Requests {
			in.Bot = append(in.Bot, "no User-Agent")
		}
	}
	names := map[string]bool{}
	for _, x := range evs {
		if x.Kind != event.NoHost || x.Time < now-3600 || !triage.Own(x.Detail, st.OwnDomains) {
			continue
		}
		if a, err := netip.ParseAddr(x.IP); err == nil && p.Contains(a.Unmap()) {
			names[x.Detail] = true
		}
	}
	if len(names) >= 3 {
		in.Bot = append(in.Bot, fmt.Sprintf("asked for %d unknown names under your domains", len(names)))
	}
	return in
}

const shadowLines = 8

// shadowReport sums up the disagreements since a time for the daily summary.
func (e *Engine) shadowReport(since int64) *alerts.ShadowReport {
	ds, err := e.St.ShadowDiffs(since)
	if err != nil {
		return nil
	}
	r := &alerts.ShadowReport{}
	if st, err := e.St.Settings(); err == nil && !st.RulesDecide() {
		r.Watching = "rules"
	}
	seen := map[string]bool{}
	for _, d := range ds {
		if seen[d.Network] {
			continue
		}
		seen[d.Network] = true
		r.Total++
		if len(r.Lines) < shadowLines {
			r.Lines = append(r.Lines, fmt.Sprintf("%s: old %s, new %s (%s)", alerts.ShowNet(d.Network), d.Old, d.New, d.NewWhy))
		}
	}
	return r
}
