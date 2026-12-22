package engine

import (
	"fmt"
	"strings"

	"bouncer/detect"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// verdictInput gathers the signs the engine weighs about a network. What a rule
// counts is no sign as well: it would count twice.
func (e *Engine) verdictInput(st store.Settings, network string, ev []verdict.Evidence, now int64) verdict.Input {
	in := verdict.Input{Evidence: ev, Weight: st.BotSigns}
	step, secs := e.nextStep(network, st, now)
	in.Step, in.Long = step, secs >= 86400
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
	in.Research = triage.Research(owner)
	if e.hosting(addr) {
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
		// on the owner's sites only, and one fact is one sign: plain http is never HTTP/2
		var proto []string
		if pr.Own >= 3 && pr.OwnH2 == 0 {
			proto = append(proto, "never HTTP/2")
		}
		if pr.Own >= 3 && pr.OwnPlain == pr.Own {
			proto = append(proto, "plain http only")
		}
		if len(proto) > 0 {
			in.Bot = append(in.Bot, strings.Join(proto, ", "))
		}
		if pr.BotUA > 0 && pr.BrowserUA == 0 { // a phone fetches link previews under a crawler's name
			in.Bot = append(in.Bot, "a crawler or tool User-Agent")
		}
		if pr.FakeUA > 0 && pr.FakeUA == pr.Requests-pr.NoUA { // every name it sent
			in.Bot = append(in.Bot, "a fake browser name")
		}
		if pr.Requests > 0 && pr.NoUA == pr.Requests {
			in.Bot = append(in.Bot, "no User-Agent")
		}
	}
	return in
}
