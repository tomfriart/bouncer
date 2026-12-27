package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"bouncer/store"
)

const (
	RegularKeep = 30 // days of use kept per address group
	RegularDays = 3  // days of use that make a regular visitor
	regularKey  = "visitDays"
	oldDaysKey  = "regularDays" // before 0.28.3, when a front page made a day too
)

// sawDay notes a day of use. Hold s.mu.
func (s *Served) sawDay(k netip.Prefix, day int64) {
	if s.days == nil {
		s.days = map[netip.Prefix][]int64{}
	}
	ds := s.days[k]
	if slices.Contains(ds, day) {
		return
	}
	if ds == nil && len(s.days) >= maxServed {
		return
	}
	ds = append(ds, day)
	slices.Sort(ds)
	cut := s.now()/86400 - RegularKeep
	for len(ds) > 0 && ds[0] < cut {
		ds = ds[1:]
	}
	s.days[k] = ds
}

// Regular says whether an address group used a site on RegularDays different
// days within RegularKeep days.
func (s *Served) Regular(k netip.Prefix) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := s.now()/86400 - RegularKeep
	n := 0
	for _, d := range s.days[k] {
		if d >= cut {
			n++
		}
	}
	if n < RegularDays {
		return "", false
	}
	return fmt.Sprintf("regular visitor (answered on %d days)", n), true
}

// RegularIn names a regular visitor inside a range, if there is one.
func (s *Served) RegularIn(r netip.Prefix) (string, bool) {
	if s == nil {
		return "", false
	}
	s.mu.Lock()
	var ks []netip.Prefix
	for k := range s.days {
		if k.Bits() >= r.Bits() && r.Overlaps(k) {
			ks = append(ks, k)
		}
	}
	s.mu.Unlock()
	for _, k := range ks {
		if why, ok := s.Regular(k); ok {
			return why + " at " + k.Addr().String(), true
		}
	}
	return "", false
}

// KV stores small values; *store.Store satisfies it.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// FlushDays saves the days of use and forgets old ones.
func (s *Served) FlushDays(kv KV) error {
	s.mu.Lock()
	cut := s.now()/86400 - RegularKeep
	out := map[string][]int64{}
	for k, ds := range s.days {
		for len(ds) > 0 && ds[0] < cut {
			ds = ds[1:]
		}
		if len(ds) == 0 {
			delete(s.days, k)
			continue
		}
		s.days[k] = ds
		out[k.String()] = ds
	}
	s.mu.Unlock()
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return kv.Put(regularKey, string(b))
}

// LoadDays reads the days saved before.
func (s *Served) LoadDays(kv KV) error {
	days, err := readDays(kv, regularKey)
	if err != nil {
		return err
	}
	old, err := readDays(kv, oldDaysKey)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, ds := range days {
		for _, d := range ds {
			s.sawDay(k, d)
		}
	}
	cut := s.now()/86400 - RegularKeep
	maps.DeleteFunc(old, func(_ netip.Prefix, ds []int64) bool {
		return !slices.ContainsFunc(ds, func(d int64) bool { return d >= cut })
	})
	if s.old = old; old != nil && len(old) == 0 { // all too long ago
		return kv.Put(oldDaysKey, "")
	}
	return nil
}

func readDays(kv KV, key string) (map[netip.Prefix][]int64, error) {
	raw, err := kv.Get(key)
	if err != nil || raw == "" {
		return nil, err
	}
	var in map[string][]int64
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return nil, err
	}
	out := map[netip.Prefix][]int64{}
	for k, ds := range in {
		if p, err := netip.ParsePrefix(k); err == nil {
			out[p] = ds
		}
	}
	return out, nil
}

// regularAlert says that a regular visitor set off a rule and wasn't banned.
func (e *Engine) regularAlert(ctx context.Context, d store.Decision) {
	if e.Alerts == nil {
		return
	}
	n := strings.SplitN(d.Network, "/", 2)[0]
	text := "Why it would be banned: " + d.Reason + ".\nNot banned: " + d.Protected + ", so maybe a real person."
	if e.Country != nil {
		if c := e.Country(n); c != "" && c != "??" {
			text += "\nCountry: " + c + "."
		}
	}
	if e.Owner != nil {
		if o := e.Owner(n); o != "" {
			text += "\nNetwork: " + o + "."
		}
	}
	text += "\nIf you don't know it, ban it on the Ban list."
	e.Alerts.Notify(ctx, "bouncer: "+n+" not banned, regular visitor", text)
}

// RegularVisitor is an address group that used a site on RegularDays days or more.
type RegularVisitor struct {
	Network string `json:"network"`
	Days    int    `json:"days"`
}

// Regulars lists the regular visitors now, most days first.
func (s *Served) Regulars() []RegularVisitor {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cut := s.now()/86400 - RegularKeep
	var out []RegularVisitor
	for k, ds := range s.days {
		n := 0
		for _, d := range ds {
			if d >= cut {
				n++
			}
		}
		if n >= RegularDays {
			out = append(out, RegularVisitor{k.String(), n})
		}
	}
	slices.SortFunc(out, func(a, b RegularVisitor) int {
		if a.Days != b.Days {
			return b.Days - a.Days
		}
		return strings.Compare(a.Network, b.Network)
	})
	return out
}
