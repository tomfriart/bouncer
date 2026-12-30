package engine

import (
	"sort"
	"sync"
	"time"

	"bouncer/readers"
	"bouncer/store"
)

// SiteDays: a name Traefik hasn't served for this long is forgotten
const SiteDays = 30

// maxSites caps the names kept (only names with a route of their own get in)
const maxSites = 20000

// Sites remembers the names Traefik served with a route of their own: the
// owner's sites. A request for one that finds no route is a visitor while
// routing is down (Pangolin restarting), never someone guessing names.
type Sites struct {
	Now func() int64 // nil: the clock

	mu    sync.Mutex
	seen  map[string]int64
	fresh map[string]int64 // not saved yet
}

func (s *Sites) Saw(host string, at int64) {
	host = readers.SiteName(host)
	if host == "" || at < s.now()-SiteDays*86400 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen == nil {
		s.seen, s.fresh = map[string]int64{}, map[string]int64{}
	}
	if old, ok := s.seen[host]; ok && old >= at {
		return
	}
	if _, ok := s.seen[host]; !ok && len(s.seen) >= maxSites {
		return
	}
	s.seen[host], s.fresh[host] = at, at
}

func (s *Sites) now() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now()
}

// Seen is when a name was last served, 0 when not within SiteDays.
func (s *Sites) Seen(host string) int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.seen[readers.SiteName(host)]; ok && t >= s.now()-SiteDays*86400 {
		return t
	}
	return 0
}

// Known says whether a name was served within SiteDays.
func (s *Sites) Known(host string) bool { return s.Seen(host) != 0 }

// Forget drops the names whose last time is one of these: a catch-all router
// answered then, not a site.
func (s *Sites) Forget(st *store.Store, caught map[string]map[int64]bool) error {
	var gone []string
	s.mu.Lock()
	for h, at := range caught {
		if t, ok := s.seen[h]; ok && at[t] {
			delete(s.seen, h)
			delete(s.fresh, h)
			gone = append(gone, h)
		}
	}
	s.mu.Unlock()
	return st.DropSites(gone)
}

// Load reads the names saved before.
func (s *Sites) Load(st *store.Store) error {
	got, err := st.Sites(s.Now() - SiteDays*86400)
	if err != nil {
		return err
	}
	for h, t := range got {
		s.Saw(h, t)
	}
	s.mu.Lock()
	s.fresh = map[string]int64{}
	s.mu.Unlock()
	return nil
}

// Flush saves the names seen since the last flush and forgets old ones.
func (s *Sites) Flush(st *store.Store) error {
	s.mu.Lock()
	fresh := s.fresh
	s.fresh = map[string]int64{}
	cut := s.Now() - SiteDays*86400
	for h, t := range s.seen {
		if t < cut {
			delete(s.seen, h)
		}
	}
	s.mu.Unlock()
	if err := st.SaveSites(fresh); err != nil {
		s.mu.Lock()
		for h, t := range fresh { // try again next time
			if s.fresh[h] < t {
				s.fresh[h] = t
			}
		}
		s.mu.Unlock()
		return err
	}
	return st.PruneSites(cut)
}

// Names lists the names served within SiteDays.
func (s *Sites) Names() []string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for h, t := range s.seen {
		if t >= s.now()-SiteDays*86400 {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}
