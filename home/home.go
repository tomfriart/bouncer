// Package home keeps the home connection protected by its host name (a dynamic
// DNS name): bouncer looks it up every few minutes and never bans what it
// points at, nor, for a day, what it pointed at before.
package home

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// KV stores small values; *store.Store satisfies it.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Grace is how long an address stays protected after the name moved away from it.
const Grace = 24 * 3600

type Resolver struct {
	Names  []string
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error) // default: system resolver
	KV     KV
	Now    func() int64

	mu    sync.Mutex
	state map[string]*nameState
}

type nameState struct {
	Addrs         []string         `json:"addrs"`
	Previous      []string         `json:"previous"`
	PreviousUntil int64            `json:"previousUntil"`   // for the last of them
	Until         map[string]int64 `json:"until,omitempty"` // for each, when it isn't that
	LastOK        int64            `json:"lastOK"`
	err           string
	failingSince  int64
}

// previous are the addresses the name left, each until its day is over.
func (s *nameState) previous(now int64) []string {
	var out []string
	for _, a := range s.Previous {
		if now < s.until(a) {
			out = append(out, a)
		}
	}
	return out
}

func (s *nameState) until(a string) int64 {
	if t, ok := s.Until[a]; ok {
		return t
	}
	return s.PreviousUntil
}

// moved notes that the name points at got now.
func (s *nameState) moved(got []string, now int64) {
	until := map[string]int64{}
	for _, a := range s.previous(now) { // it moved before, less than a day ago
		until[a] = s.until(a)
	}
	for _, a := range s.Addrs {
		until[a] = now + Grace
	}
	s.Previous = nil
	for _, a := range slices.Sorted(maps.Keys(until)) {
		if !slices.Contains(got, a) {
			s.Previous = append(s.Previous, a)
		}
	}
	s.Until, s.PreviousUntil = until, now+Grace
}

// NameStatus is one name, for the page.
type NameStatus struct {
	Name          string   `json:"name"`
	Addrs         []string `json:"addrs"`
	Previous      []string `json:"previous"`
	PreviousUntil int64    `json:"previousUntil"`
	LastOK        int64    `json:"lastOK"`
	Error         string   `json:"error"`
	FailingSince  int64    `json:"failingSince"`
}

func (r *Resolver) now() int64 {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now().Unix()
}

// load reads the stored state once, so a restart with DNS down keeps protecting.
func (r *Resolver) load() {
	if r.state != nil {
		return
	}
	r.state = map[string]*nameState{}
	for _, n := range r.Names {
		s := &nameState{}
		if r.KV != nil {
			if raw, _ := r.KV.Get("home:" + n); raw != "" {
				json.Unmarshal([]byte(raw), s)
			}
		}
		r.state[n] = s
	}
}

// Refresh looks every name up. A failed or empty answer keeps the known addresses.
func (r *Resolver) Refresh(ctx context.Context) {
	lookup := r.Lookup
	if lookup == nil {
		lookup = func(ctx context.Context, h string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		}
	}
	r.mu.Lock()
	names := append([]string(nil), r.Names...)
	r.mu.Unlock()
	for _, n := range names {
		lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		addrs, err := lookup(lctx, n)
		cancel()
		now := r.now()
		r.mu.Lock()
		r.load()
		s := r.state[n]
		if s == nil { // the name was removed meanwhile
			r.mu.Unlock()
			continue
		}
		if err == nil && len(addrs) == 0 {
			err = errEmpty
		}
		if err != nil {
			if s.failingSince == 0 {
				s.failingSince = now
			}
			s.err = err.Error()
			r.mu.Unlock()
			continue
		}
		var got []string
		for _, a := range addrs {
			got = append(got, a.Unmap().String())
		}
		slices.Sort(got)
		got = slices.Compact(got)
		if len(s.Addrs) > 0 && !slices.Equal(got, s.Addrs) {
			s.moved(got, now)
		}
		s.Addrs, s.LastOK, s.err, s.failingSince = got, now, "", 0
		raw, _ := json.Marshal(s)
		r.mu.Unlock()
		if r.KV != nil {
			r.KV.Put("home:"+n, string(raw))
		}
	}
}

type emptyErr struct{}

func (emptyErr) Error() string { return "the name has no address" }

var errEmpty = emptyErr{}

func prefixOf(s string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.PrefixFrom(a, 64).Masked(), true
}

// Prefixes returns what must not be banned: the current addresses, and the previous
// ones until their grace ends. IPv4 as /32, IPv6 as its /64.
func (r *Resolver) Prefixes() []netip.Prefix {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load()
	now := r.now()
	var out []netip.Prefix
	for _, n := range r.Names {
		s := r.state[n]
		all := append(slices.Clone(s.Addrs), s.previous(now)...)
		for _, a := range all {
			if p, ok := prefixOf(a); ok && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// Covers returns the name whose addresses cover p, if any.
func (r *Resolver) Covers(p netip.Prefix) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load()
	now := r.now()
	for _, n := range r.Names {
		s := r.state[n]
		all := append(slices.Clone(s.Addrs), s.previous(now)...)
		for _, a := range all {
			if hp, ok := prefixOf(a); ok && hp.Overlaps(p) {
				return n, true
			}
		}
	}
	return "", false
}

// Status returns every name's state, for the page and the alerts.
func (r *Resolver) Status() []NameStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load()
	now := r.now()
	out := []NameStatus{}
	for _, n := range r.Names {
		s := r.state[n]
		ns := NameStatus{Name: n, Addrs: s.Addrs, LastOK: s.LastOK, Error: s.err, FailingSince: s.failingSince}
		if ns.Previous = s.previous(now); len(ns.Previous) > 0 {
			ns.PreviousUntil = s.PreviousUntil
		}
		out = append(out, ns)
	}
	return out
}

// SetNames replaces the names to protect. Names that stay keep their state.
func (r *Resolver) SetNames(names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.load()
	r.Names = append([]string(nil), names...)
	keep := map[string]*nameState{}
	for _, n := range r.Names {
		s := r.state[n]
		if s == nil {
			s = &nameState{}
			if r.KV != nil {
				if raw, _ := r.KV.Get("home:" + n); raw != "" {
					json.Unmarshal([]byte(raw), s)
				}
			}
		}
		keep[n] = s
	}
	r.state = keep
}
