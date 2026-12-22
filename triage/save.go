package triage

import (
	"encoding/json"
	"net/netip"
)

// Saved is a profile as the store keeps it, so a restart forgets nothing.
type Saved struct {
	Network netip.Prefix
	Last    int64
	Data    []byte
}

type savedData struct {
	Profile
	Seen map[string]int64 `json:"seen,omitempty"`
}

// Flush hands over the profiles that changed since the last time. When they
// can't be saved the next one has them again.
func (p *Profiles) Flush(save func([]Saved) error) error {
	p.mu.Lock()
	var out []Saved
	for k, pr := range p.m {
		if !pr.dirty {
			continue
		}
		data, err := json.Marshal(savedData{*pr, pr.seen})
		if err != nil {
			p.mu.Unlock()
			return err
		}
		pr.dirty = false
		out = append(out, Saved{k, pr.Last, data})
	}
	p.mu.Unlock()
	err := save(out) // the store is slow: not under the lock
	if err != nil {
		p.mu.Lock()
		for _, s := range out {
			if pr := p.m[s.Network]; pr != nil {
				pr.dirty = true
			}
		}
		p.mu.Unlock()
	}
	return err
}

// Load puts back a saved profile, at start.
func (p *Profiles) Load(s Saved) error {
	var d savedData
	if err := json.Unmarshal(s.Data, &d); err != nil {
		return err
	}
	pr := d.Profile
	pr.seen = d.Seen
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.m) < MaxProfiles {
		p.m[s.Network] = &pr
	}
	return nil
}
