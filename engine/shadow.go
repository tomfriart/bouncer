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

// The new engine runs in Watch beside the old one: each round it decides
// about the same addresses from the same events, bans nothing, and every
// address where the two disagree is kept (store.ShadowDiff) for the daily
// report. Its decision is verdict.Decide; its evidence detect.Scores.

const (
	shadowEvery = 5    // seconds between rounds without old decisions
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
	at     int64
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

// shadow runs the new engine on the round's input and notes where it
// disagrees with the old engine's decisions ds.
func (e *Engine) shadow(st store.Settings, in detect.Input, ds []detect.Decision, now int64) {
	defer func() { // watching only: a fault in it never stops the old engine
		if r := recover(); r != nil {
			e.Log.Error("new engine failed; the old one goes on", "panic", fmt.Sprint(r))
		}
	}()
	if len(ds) == 0 && now-e.shadowSt.at < shadowEvery {
		return
	}
	e.shadowSt.at = now
	day := time.Unix(now, 0).Format("2006-01-02")
	if day != e.shadowSt.day || len(e.shadowSt.seen) > shadowMax {
		e.shadowSt.day, e.shadowSt.seen = day, map[string]shadowMem{}
	}
	if e.shadowSt.pruned != day {
		e.shadowSt.pruned = day
		e.St.PruneShadow(now - shadowKeep*86400)
	}
	in.Judge = nil
	evidence := map[string][]verdict.Evidence{}
	for _, s := range detect.Scores(in) {
		evidence[s.Network] = append(evidence[s.Network], verdict.Evidence{Rule: s.Rule, Certain: detect.CertainRules[s.Rule],
			Count: s.Count, Need: s.Need, Reason: fmt.Sprintf("%s %d of %d", s.Setting, s.Count, s.Need)})
	}
	for _, d := range ds { // Triage's stray pages: certain, found outside the rules
		if d.Rule == "stray" {
			evidence[d.Network] = append(evidence[d.Network], verdict.Evidence{Rule: "stray", Certain: true, Count: 1, Need: 1, Reason: "stray page"})
		}
	}
	old := oldOutcome(ds)
	nets := make([]string, 0, len(evidence)+len(old))
	for n := range evidence {
		nets = append(nets, n)
	}
	for n := range old {
		if _, ok := evidence[n]; !ok {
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
		if o[0] == "leave" && !reachable(evidence[n]) {
			continue // under 100 whatever its signs: watching, as the old engine leaves it
		}
		v := verdict.Decide(e.shadowInput(st, n, evidence[n], in.Events, now))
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
		e.Log.Warn("new engine: saving its disagreements", "err", err)
	}
}

// reachable: the evidence could reach 100 with the most bot signs.
func reachable(ev []verdict.Evidence) bool {
	for _, x := range ev {
		if x.Need > 0 && (x.Certain && x.Count >= x.Need || 3*100*x.Count >= 100*x.Need) {
			return true
		}
	}
	return false
}

// shadowInput gathers the signs the new engine weighs about a network.
func (e *Engine) shadowInput(st store.Settings, network string, ev []verdict.Evidence, evs []detect.Stored, now int64) verdict.Input {
	in := verdict.Input{Evidence: ev}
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
