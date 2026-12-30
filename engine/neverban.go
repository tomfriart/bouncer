package engine

import (
	"net/netip"
	"strings"

	"bouncer/detect"
)

// NeverBanHit is why a network is on the never-ban list.
type NeverBanHit struct {
	Kind string `json:"kind"` // reserved, mail provider, home, allowed, person, regular
	Why  string `json:"why"`
}

// NeverBan is the one place that says whether a network is on the never-ban
// list, and why. Reserved, mail provider, home and allowed are never banned
// or reviewed; a person or a regular visitor is spared by the uncertain rules
// and sent to review by the certain ones.
func (e *Engine) NeverBan(network string, now int64) (NeverBanHit, bool) {
	p, err := detect.ParsePrefix(network)
	if err != nil {
		return NeverBanHit{}, false
	}
	if e.Mail != nil && e.mailPort.Load() {
		for _, m := range e.Mail.Networks() {
			if m.Overlaps(p) {
				return NeverBanHit{"mail provider", "a mail provider's network (" + m.String() + ")"}, true
			}
		}
	}
	if e.Cloudflare != nil {
		for _, m := range e.Cloudflare.Networks() {
			if m.Overlaps(p) {
				return NeverBanHit{"allowed", "Cloudflare's network (" + m.String() + ")"}, true
			}
		}
	}
	allow, err := e.St.Allowlist()
	if err != nil {
		return NeverBanHit{}, false
	}
	if why, ok := detect.Protected(network, allow); ok {
		kind := "reserved"
		switch {
		case strings.HasPrefix(why, "home connection"):
			kind = "home"
		case strings.HasPrefix(why, "protected by the PROTECT setting"), strings.HasPrefix(why, "protected on the page"), strings.HasPrefix(why, "on the allowlist"):
			kind = "allowed"
		}
		return NeverBanHit{kind, why}, true
	}
	if p.Addr().Is6() && p.Bits() > 64 || p.Addr().Is4() && p.Bits() == 32 {
		p = detect.Key(p.Addr()) // an address: its group, as the rules see it
	}
	return e.personOrRegularHit(p, now)
}

// personOrRegularHit: the kinds Triage weighs as strong person signs.
func (e *Engine) personOrRegularHit(k netip.Prefix, now int64) (NeverBanHit, bool) {
	if why, ok := e.St.Marked(k.String(), now); ok {
		return NeverBanHit{"person", why}, true
	}
	if e.Served != nil {
		if why, ok := e.Served.Regular(k); ok {
			return NeverBanHit{"regular", why}, true
		}
	}
	return NeverBanHit{}, false
}
