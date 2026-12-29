package web

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/readers"
	"bouncer/store"
)

// crowdsecEvery: CrowdSec's figures are read again after this long
const crowdsecEvery = 10 * time.Second

// crowdsecState is what the Overview says about CrowdSec. Its figures stay
// apart from bouncer's own: both read the same Traefik log.
type crowdsecState struct {
	readers.CrowdSecNow
	Own     []engine.OwnBlock `json:"own"`     // the owner's own addresses it blocks, community blocklist included
	CanLift bool              `json:"canLift"` // bouncer has a login to lift its blocks with
	Both    int               `json:"both"`    // of what CrowdSec blocks now, how many bouncer bans too
	Error   string            `json:"error,omitempty"`
}

type crowdsecCache struct {
	mu  sync.Mutex
	at  time.Time
	now readers.CrowdSecNow
	err error
}

// crowdsec is nil when bouncer doesn't read CrowdSec.
func (s *Server) crowdsec() *crowdsecState {
	if s.x.CrowdSec == nil {
		return nil
	}
	c := &s.csec
	c.mu.Lock()
	if time.Since(c.at) >= crowdsecEvery {
		c.now, c.err = s.x.CrowdSec.Now(time.Now())
		c.at = time.Now()
	}
	out, err := crowdsecState{CrowdSecNow: c.now}, c.err
	c.mu.Unlock()
	if err != nil {
		return &crowdsecState{Error: err.Error()}
	}
	act, err := s.st.ActiveBans()
	if err != nil {
		return &crowdsecState{Error: err.Error()}
	}
	out.Own, out.CanLift = s.eng.OwnBlocks(), s.x.CrowdSec.CanLift()
	banned := bannedIn(act)
	for _, v := range out.Blocked {
		if p, err := detect.ParsePrefix(v); err == nil && banned(p) {
			out.Both++
		}
	}
	return &out
}

// bannedIn says whether one of the bans covers a network.
func bannedIn(bans []store.Ban) func(netip.Prefix) bool {
	single, ranges := map[netip.Addr]bool{}, []netip.Prefix{}
	for _, b := range bans {
		if p, err := detect.ParsePrefix(b.Network); err != nil {
			continue
		} else if p.IsSingleIP() {
			single[p.Addr()] = true
		} else {
			ranges = append(ranges, p)
		}
	}
	return func(p netip.Prefix) bool {
		if p.IsSingleIP() && single[p.Addr()] {
			return true
		}
		for _, r := range ranges {
			if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
}

type blockRow struct {
	readers.CrowdSecBlock
	Both    bool   `json:"both"` // bouncer bans it too
	Country string `json:"country"`
}

// crowdsecBlocks: what CrowdSec blocks now by its own findings, newest first.
func (s *Server) crowdsecBlocks(w http.ResponseWriter, r *http.Request) {
	if s.x.CrowdSec == nil {
		writeErr(w, 404, "bouncer doesn't read CrowdSec: CROWDSEC is off")
		return
	}
	bs, err := s.x.CrowdSec.Blocks(r.Context(), time.Now(), false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	banned, items := bannedIn(act), []blockRow{}
	for _, b := range bs {
		if p, ok := b.Prefix(); ok {
			items = append(items, blockRow{b, banned(p), s.geo.Country(p.String())})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "canLift": s.x.CrowdSec.CanLift()})
}

// crowdsecOn is what CrowdSec has on a network: the blocks on it, on a range
// around it, or inside it; nil when bouncer doesn't read CrowdSec.
func (s *Server) crowdsecOn(ctx context.Context, network string) any {
	n, err := detect.ParsePrefix(network)
	if s.x.CrowdSec == nil || err != nil {
		return nil
	}
	bs, err := s.x.CrowdSec.Blocks(ctx, time.Now(), true)
	if err != nil {
		return nil // Logs says why
	}
	on := []readers.CrowdSecBlock{}
	for _, b := range bs {
		if p, ok := b.Prefix(); ok && p.Overlaps(n) && len(on) < 50 {
			on = append(on, b)
		}
	}
	return map[string]any{"blocks": on, "canLift": s.x.CrowdSec.CanLift()}
}

// notAnswered: another program bouncer asked didn't answer or refused. Not 502:
// a proxy in front of bouncer puts a page of its own in the place of that, and
// the reason is lost.
const notAnswered = http.StatusFailedDependency // 424

// crowdsecLift ends CrowdSec's block on one address or range.
func (s *Server) crowdsecLift(w http.ResponseWriter, r *http.Request) {
	if s.x.CrowdSec == nil {
		writeErr(w, 404, "bouncer doesn't read CrowdSec: CROWDSEC is off")
		return
	}
	n := r.URL.Query().Get("network")
	if _, ok := (readers.CrowdSecBlock{Network: n}).Prefix(); !ok {
		writeErr(w, 400, "network: give an address or a range")
		return
	}
	ok, err := s.x.CrowdSec.Lift(r.Context(), n, time.Now())
	switch {
	case errors.Is(err, readers.ErrNoLogin):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, notAnswered, err.Error())
		return
	case !ok:
		writeErr(w, 404, n+" is not blocked by CrowdSec")
		return
	}
	s.csec.mu.Lock()
	s.csec.at = time.Time{}
	s.csec.mu.Unlock()
	s.eng.WatchCrowdSec(r.Context())
	writeJSON(w, 200, map[string]any{"ok": true})
}
