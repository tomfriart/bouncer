package engine

import (
	"net/netip"
	"sync"
	"time"

	"bouncer/detect"
)

// ServedDays: answered requests are kept this long, the longest window a rule
// can have
const ServedDays = 7

// maxServed caps the address groups kept; past it new groups aren't counted
// (their refusals then count as before)
const maxServed = 50000

// Served counts, per address group and minute, the web requests a site
// answered: the refused-request rule bans only addresses that are mostly
// refused. Kept in memory and filled again from the log at start.
type Served struct {
	Now func() int64 // nil: the clock

	mu     sync.Mutex
	m      map[netip.Prefix]map[int64]int32 // group -> minute -> answers
	days   map[netip.Prefix][]int64         // group -> days (unix/86400) it used a site, RegularKeep at most
	old    map[netip.Prefix][]int64         // days saved before 0.28.3: they count once the group uses a site again
	pruned int64
}

func (s *Served) now() int64 {
	if s.Now == nil {
		return time.Now().Unix()
	}
	return s.Now()
}

// Saw records a request a site answered for ip at the given time. The front page
// and its files, which anyone gets, don't make it a day of use.
func (s *Served) Saw(ip, page string, at int64) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	now := s.now()
	if at < now-RegularKeep*86400 {
		return
	}
	k := detect.Key(a)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !detect.Harmless(page) && !detect.PageFile(page) {
		s.sawDay(k, at/86400)
		old := s.old[k]
		delete(s.old, k)
		for _, d := range old {
			s.sawDay(k, d)
		}
	}
	if at < now-ServedDays*86400 {
		return
	}
	if s.m == nil {
		s.m = map[netip.Prefix]map[int64]int32{}
	}
	if now-s.pruned >= 600 {
		s.prune(now)
	}
	b := s.m[k]
	if b == nil {
		if len(s.m) >= maxServed {
			return
		}
		b = map[int64]int32{}
		s.m[k] = b
	}
	b[at/60]++
}

// prune drops minutes older than ServedDays and groups with none left.
func (s *Served) prune(now int64) {
	s.pruned = now
	oldest := (now - ServedDays*86400) / 60
	for k, b := range s.m {
		for m := range b {
			if m < oldest {
				delete(b, m)
			}
		}
		if len(b) == 0 {
			delete(s.m, k)
		}
	}
}

// Count is how many requests were answered for group k from from to to; whole
// minutes count, so the edges may count a little more.
func (s *Served) Count(k netip.Prefix, from, to int64) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for m, c := range s.m[k] {
		if m >= from/60 && m <= to/60 {
			n += int(c)
		}
	}
	return n
}
