package engine

import (
	"encoding/json"
	"net/netip"
	"sync"

	"bouncer/detect"
	"bouncer/firewall"
)

const hitsKey = "banHits"

// Hit is what a ban blocked: packets, and when it last did.
type Hit struct {
	Packets uint64 `json:"packets"`
	Last    int64  `json:"last"`
}

// banHits sums the ban sets' element counters per ban. The kernel's counters
// restart when the table is rewritten; prev holds the last reading.
type banHits struct {
	mu     sync.Mutex
	loaded bool
	prev   map[[2]netip.Addr]uint64
	hits   map[string]*Hit // ban network -> what it blocked
}

func (e *Engine) hitsLoad() { // hold e.hits.mu
	h := &e.hits
	if h.loaded {
		return
	}
	h.loaded, h.hits, h.prev = true, map[string]*Hit{}, map[[2]netip.Addr]uint64{}
	if raw, _ := e.St.Get(hitsKey); raw != "" {
		json.Unmarshal([]byte(raw), &h.hits)
	}
}

// observe adds what the counters show since the last reading to the bans
// inside each element (neighbours merged into one element share it). With
// reset, the table is about to be rewritten: the next reading starts at 0.
func (e *Engine) observeHits(elems []firewall.BanHit, reset bool) {
	act, err := e.St.ActiveBans()
	if err != nil {
		return
	}
	now := e.now()
	h := &e.hits
	h.mu.Lock()
	defer h.mu.Unlock()
	e.hitsLoad()
	next := map[[2]netip.Addr]uint64{}
	for _, x := range elems {
		k := [2]netip.Addr{x.From, x.To}
		next[k] = x.Packets
		d := x.Packets
		if p := h.prev[k]; p <= x.Packets {
			d -= p
		}
		if d == 0 {
			continue
		}
		for _, b := range act {
			p, err := detect.ParsePrefix(b.Network)
			if err != nil {
				continue
			}
			if a := p.Masked().Addr(); x.From.Compare(a) <= 0 && a.Compare(x.To) <= 0 || p.Contains(x.From) {
				hit := h.hits[b.Network]
				if hit == nil {
					hit = &Hit{}
					h.hits[b.Network] = hit
				}
				hit.Packets += d
				hit.Last = now
			}
		}
	}
	if reset {
		next = map[[2]netip.Addr]uint64{}
	}
	h.prev = next
}

// ReadBanHits reads the live counters of the ban sets.
func (e *Engine) ReadBanHits() {
	if e.Table == nil {
		return
	}
	if elems, err := e.Table.BanHits(); err == nil {
		e.observeHits(elems, false)
	}
}

// SaveBanHits takes the counters of a table about to be replaced
// (Table.OnResetHits).
func (e *Engine) SaveBanHits(elems []firewall.BanHit) { e.observeHits(elems, true) }

// BanHit is what a ban blocked so far.
func (e *Engine) BanHit(network string) Hit {
	h := &e.hits
	h.mu.Lock()
	defer h.mu.Unlock()
	e.hitsLoad()
	if x := h.hits[network]; x != nil {
		return *x
	}
	return Hit{}
}

// BlockingSince counts the bans that blocked something since a time.
func (e *Engine) BlockingSince(since int64) int {
	h := &e.hits
	h.mu.Lock()
	defer h.mu.Unlock()
	e.hitsLoad()
	n := 0
	for _, x := range h.hits {
		if x.Last >= since {
			n++
		}
	}
	return n
}

// FlushBanHits saves the counts of the active bans and forgets the others.
func (e *Engine) FlushBanHits() error {
	act, err := e.St.ActiveBans()
	if err != nil {
		return err
	}
	h := &e.hits
	h.mu.Lock()
	e.hitsLoad()
	keep := map[string]*Hit{}
	for _, b := range act {
		if x := h.hits[b.Network]; x != nil {
			keep[b.Network] = x
		}
	}
	h.hits = keep
	raw, err := json.Marshal(keep)
	h.mu.Unlock()
	if err != nil {
		return err
	}
	return e.St.Put(hitsKey, string(raw))
}
