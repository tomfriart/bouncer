package engine

import (
	"fmt"
	"net/netip"
	"strings"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// verdictInput gathers the signs the new engine weighs about a network.
func (e *Engine) verdictInput(st store.Settings, network string, ev []verdict.Evidence, evs []detect.Stored, now int64) verdict.Input {
	in := verdict.Input{Evidence: ev, Weight: st.BotSigns, Reviewing: e.St.Reviewing(network)}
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
	if p != detect.Key(p.Addr()) { // a range: the people inside it count against banning it all
		if why, ok := e.Served.RegularIn(p); ok {
			in.Strong = append(in.Strong, why)
		}
		if e.Triage != nil {
			for _, l := range e.Triage.LoginsIn(p, now) {
				in.Strong = append(in.Strong, "logged in at "+l)
			}
		}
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
		var proto []string // one fact, one sign (plain http is never HTTP/2), as Triage had it
		if pr.Requests >= 3 && pr.H2 == 0 {
			proto = append(proto, "never HTTP/2")
		}
		if pr.Requests >= 3 && pr.Plain == pr.Requests {
			proto = append(proto, "plain http only")
		}
		if len(proto) > 0 {
			in.Bot = append(in.Bot, strings.Join(proto, ", "))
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
