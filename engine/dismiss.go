package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"bouncer/detect"
	"bouncer/store"
)

// dismissedKey holds the protected hits the owner dismissed: network → the
// newest event id at that moment. A hit stays hidden until its network logs a
// newer event.
const dismissedKey = "dismissed"

// ErrNotListed: the network is not in the protected list.
var ErrNotListed = errors.New("not in the list")

func (e *Engine) dismissed() (map[string]int64, error) {
	m := map[string]int64{}
	s, err := e.St.Get(dismissedKey)
	if err != nil || s == "" {
		return m, err
	}
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		return map[string]int64{}, fmt.Errorf("saved dismissals: %w", err)
	}
	return m, nil
}

func (e *Engine) saveDismissed(m map[string]int64) error {
	b, _ := json.Marshal(m)
	return e.St.Put(dismissedKey, string(b))
}

// DismissProtected hides a protected hit until its network does something new.
func (e *Engine) DismissProtected(network string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	keep, found := e.protected[:0:0], false
	for _, d := range e.protected {
		if d.Network == network {
			found = true
			continue
		}
		keep = append(keep, d)
	}
	if !found {
		return fmt.Errorf("%s is %w", network, ErrNotListed)
	}
	m, err := e.dismissed()
	if err != nil {
		return err // never overwrite what could not be read
	}
	m[network] = e.newestEvent
	if err := e.saveDismissed(m); err != nil {
		return err
	}
	e.protected = keep
	e.show()
	return nil
}

// undismissed drops the dismissed hits whose network logged nothing newer,
// and forgets dismissals of hits the rules no longer find. Hold e.mu.
func (e *Engine) undismissed(hits []store.Decision, evs []detect.Stored) []store.Decision {
	m, err := e.dismissed()
	if err != nil || len(m) == 0 {
		return hits
	}
	newest := map[string]int64{} // network → newest event id in it
	for _, d := range hits {
		if _, ok := m[d.Network]; !ok {
			continue
		}
		p, err := netip.ParsePrefix(d.Network)
		if err != nil {
			continue
		}
		for _, ev := range evs {
			if a, err := netip.ParseAddr(ev.IP); err == nil && p.Contains(a.Unmap()) && ev.ID > newest[d.Network] {
				newest[d.Network] = ev.ID
			}
		}
	}
	var out []store.Decision
	keep := map[string]int64{}
	for _, d := range hits {
		at, ok := m[d.Network]
		if ok && newest[d.Network] <= at {
			keep[d.Network] = at
			continue
		}
		out = append(out, d)
	}
	if len(keep) != len(m) {
		e.saveDismissed(keep)
	}
	return out
}

// ErrNotSuggested: the pattern is not among the suggestions.
var ErrNotSuggested = errors.New("not suggested")
