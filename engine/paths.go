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
	mu     sync.Mutex
	m      map[string]*pathUse // path → when and for whom it was answered
	blanks map[string]bool     // sites that redirect hidden files too: they send every path on
}

// pathUse: when a path was last answered, for up to three address groups, and
// by which sites. moved: for whom it was a redirect, where that says something.
type pathUse struct {
	at    int64
	who   []netip.Prefix
	moved []redirect
	hosts []string
}

type redirect struct {
	who  netip.Prefix
	host string
}

const (
	maxMoved  = 8    // redirects kept per path: one address can ask several sites
	maxBlanks = 1000 // sites known to redirect everything
)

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

// Saw notes a path a site answered for an address; moved: with a redirect. Safe
// on nil.
func (p *Paths) Saw(host, path, ip string, moved bool, at int64) {
	if p == nil {
		return
	}
	hidden := moved && detect.HiddenFile(path)
	path = shorten(path)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m, p.blanks = map[string]*pathUse{}, map[string]bool{}
	}
	if hidden && len(p.blanks) < maxBlanks {
		p.blanks[host] = true
	}
	u := p.m[path]
	if u == nil {
		u = &pathUse{}
		p.m[path] = u
	}
	u.at = max(u.at, at)
	if g, ok := group(ip); ok && !moved && len(u.who) < 3 && !slices.Contains(u.who, g) {
		u.who = append(u.who, g)
	} else if r := (redirect{g, host}); ok && moved && !p.blanks[host] && !slices.Contains(u.moved, r) {
		if len(u.moved) == maxMoved { // full: of a site that sent everything on, it turned out
			u.moved = slices.DeleteFunc(u.moved, func(r redirect) bool { return p.blanks[r.host] })
		}
		if len(u.moved) < maxMoved {
			u.moved = append(u.moved, r)
		}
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
// least two address groups other than ip's. A site that redirects every path,
// to its login page, doesn't say it has this one. Safe on nil.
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
	others := map[netip.Prefix]bool{}
	for _, g := range u.who {
		others[g] = true
	}
	for _, r := range u.moved {
		if !p.blanks[r.host] {
			others[r.who] = true
		}
	}
	delete(others, me)
	return len(others) >= 2
}
