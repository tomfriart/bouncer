package engine

import (
	"net/netip"
	"slices"
	"strings"
	"sync"

	"bouncer/detect"
)

// maxPaths bounds the answered paths kept; past it the oldest go.
const maxPaths = 200000

// Paths are the paths the owner's sites answered (status below 400), kept in
// memory and filled again from the end of Traefik's log at start. A learned
// probe pattern never covers one of them.
type Paths struct {
	mu sync.Mutex
	m  map[string]*pathUse // path → when and for whom it was answered
}

// pathUse: when a path was last answered, for up to three address groups, and
// by which sites.
type pathUse struct {
	at    int64
	who   []netip.Prefix
	hosts []string
}

// maxPathHosts bounds the sites kept for one path; past it a further site's
// refusals of it count as before.
const maxPathHosts = 64

// group is an address's group (IPv4 alone, IPv6 by its /64).
func group(ip string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Prefix{}, false
	}
	return detect.Key(a), true
}

// keepParts: a deeper path is kept as its first parts, as a folder; one
// asked for inside it counts as answered.
const keepParts = 4

func shorten(path string) string {
	n := 0
	for i := 1; i < len(path); i++ {
		if path[i] == '/' {
			if n++; n == keepParts {
				return path[:i+1]
			}
		}
	}
	return path
}

// Saw notes a path a site answered for an address. Safe on nil.
func (p *Paths) Saw(host, path, ip string, at int64) {
	if p == nil {
		return
	}
	path = shorten(path)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]*pathUse{}
	}
	u := p.m[path]
	if u == nil {
		u = &pathUse{}
		p.m[path] = u
	}
	u.at = max(u.at, at)
	if g, ok := group(ip); ok && len(u.who) < 3 && !slices.Contains(u.who, g) {
		u.who = append(u.who, g)
	}
	if len(u.hosts) < maxPathHosts && !slices.Contains(u.hosts, host) {
		u.hosts = append(u.hosts, host)
	}
	if len(p.m) > maxPaths {
		p.dropOldest()
	}
}

// dropOldest removes the oldest tenth. Hold p.mu.
func (p *Paths) dropOldest() {
	times := make([]int64, 0, len(p.m))
	for _, u := range p.m {
		times = append(times, u.at)
	}
	slices.Sort(times)
	cut := times[len(times)/10]
	for k, u := range p.m {
		if u.at < cut {
			delete(p.m, k)
		}
	}
	for k := range p.m { // many of the same age: any of them
		if len(p.m) <= maxPaths*9/10 {
			break
		}
		delete(p.m, k)
	}
}

// Snapshot returns the answered paths, sorted, to look up many at once
// without holding the lock.
func (p *Paths) Snapshot() PathIndex {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	keys := make([]string, 0, len(p.m))
	for k := range p.m {
		keys = append(keys, k)
	}
	p.mu.Unlock()
	slices.Sort(keys)
	return keys
}

// PathIndex is a sorted snapshot of answered paths.
type PathIndex []string

// Covers says whether a probe pattern p (matching every path that starts with
// it) would match an answered path, or lies in a shortened answered folder.
func (ix PathIndex) Covers(p string) bool {
	if i, _ := slices.BinarySearch(ix, p); i < len(ix) && strings.HasPrefix(ix[i], p) {
		return true
	}
	for i := 1; i < len(p); i++ {
		if p[i] == '/' {
			if _, ok := slices.BinarySearch(ix, p[:i+1]); ok {
				return true
			}
		}
	}
	return false
}

// Len is the number of paths kept.
func (p *Paths) Len() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m)
}

// Answered says whether this site answered a path before. Safe on nil.
func (p *Paths) Answered(host, path string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.m[shorten(strings.ToLower(path))]
	return u != nil && slices.Contains(u.hosts, host)
}

// UsedByOthers says whether sites answered a path (as Saw keeps it) for at
// least two address groups other than ip's. Safe on nil.
func (p *Paths) UsedByOthers(path, ip string) bool {
	if p == nil {
		return false
	}
	me, _ := group(ip)
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.m[shorten(strings.ToLower(path))]
	if u == nil {
		return false
	}
	n := 0
	for _, g := range u.who {
		if g != me {
			n++
		}
	}
	return n >= 2
}
