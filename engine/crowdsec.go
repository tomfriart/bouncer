package engine

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"bouncer/detect"
	"bouncer/readers"
)

// OwnBlock is one of the owner's own addresses that CrowdSec blocks: the home
// connection, or something on the never-ban list.
type OwnBlock struct {
	readers.CrowdSecBlock
	Kind string `json:"kind"` // home, allowed
}

// WatchCrowdSec looks whether CrowdSec blocks the owner's own addresses, its
// community blocklist included. bouncer's never-ban list doesn't hold there. The
// home connection sends an alert: from home the sites, and often this page, are
// out of reach then.
func (e *Engine) WatchCrowdSec(ctx context.Context) {
	if e.CrowdSec == nil {
		return
	}
	blocks, err := e.CrowdSec.Blocks(ctx, time.Unix(e.now(), 0), true)
	if err != nil {
		return // the reader's own health tells
	}
	allow, err := e.St.Allowlist()
	if err != nil {
		return
	}
	var mine []netip.Prefix
	for _, a := range allow {
		if p, err := detect.ParsePrefix(a); err == nil {
			mine = append(mine, p)
		}
	}
	names := map[string]bool{} // host names on the never-ban list, looked up like the home's
	for _, n := range e.AllowNames() {
		names[n] = true
	}
	out := []OwnBlock{}
	var home []string
	for _, b := range blocks {
		p, ok := b.Prefix()
		if !ok {
			continue
		}
		kind := ""
		for _, m := range mine {
			if m.Overlaps(p) {
				kind = "allowed"
			}
		}
		if e.Home != nil {
			if n, ok := e.Home.Covers(p); ok && !names[n] {
				kind = "home"
			} else if ok {
				kind = "allowed"
			}
		}
		if kind == "" {
			continue
		}
		out = append(out, OwnBlock{b, kind})
		if kind == "home" {
			home = append(home, fmt.Sprintf("%s: %s until %s (%s)", b.Network, b.Type, time.Unix(b.Until, 0).Format("2 Jan 15:04"), strings.TrimPrefix(b.Scenario, "crowdsecurity/")))
		}
	}
	e.hmu.Lock()
	e.ownBlocks = out
	e.hmu.Unlock()
	const key = "crowdsec blocks your home"
	if len(home) == 0 {
		e.clear(ctx, key, "CrowdSec no longer blocks your home connection.")
		return
	}
	text := strings.Join(home, "\n") + "\nYour sites don't open from there, or ask for a captcha first."
	if e.PageURL != "" {
		text += " Unblock it: " + e.PageURL + "#/logs/crowdsec"
	}
	e.problem(ctx, key, "CrowdSec blocks your home connection", text)
}

// OwnBlocks are the owner's own addresses CrowdSec blocked at the last look.
func (e *Engine) OwnBlocks() []OwnBlock {
	e.hmu.Lock()
	defer e.hmu.Unlock()
	return append([]OwnBlock{}, e.ownBlocks...)
}
