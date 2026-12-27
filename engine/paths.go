package engine

import (
	"encoding/json"
	"maps"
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
	pages  map[string]int64    // sites that answer hidden files with a page, and when they last did: they have one for any path
	saved  string              // pages as Flush last wrote them
}

// pathUse: when a path was last answered, for whom, and by which sites. moved:
// for whom it was a redirect, where that says something.
type pathUse struct {
	at    int64
	who   []asker
	moved []asker
	hosts []string
}

// asker is an address group and the site that answered it.
type asker struct {
	who  netip.Prefix
	host string
}

const (
	maxAskers = 8    // kept per path, of each kind
	maxBlanks = 1000 // sites known to redirect everything, or to have a page for everything
	pagesKept = 30   // days a site is known to have a page for everything after it last showed one
	pagesKey  = "answersAnything"
)

// note adds an asker, once for all the sites whose answer says something (says).
// A full list makes room by losing one that says nothing.
func note(l []asker, a asker, says func(host string) bool) []asker {
	if slices.ContainsFunc(l, func(o asker) bool { return o.who == a.who && (o.host == a.host || says(o.host)) }) {
		return l
	}
	if len(l) == maxAskers {
		i := slices.IndexFunc(l, func(o asker) bool { return !says(o.host) })
		if i < 0 {
			return l
		}
		l = slices.Delete(l, i, i+1)
	}
	return append(l, a)
}

// hasPage: this site's page for a path says that it has it. Hold p.mu.
func (p *Paths) hasPage(host string) bool { return p.pages[host] == 0 }

// sendsOn: this site's redirect of a path says that it has it. Hold p.mu.
func (p *Paths) sendsOn(host string) bool { return !p.blanks[host] && p.hasPage(host) }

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
	hidden := detect.HiddenFile(path)
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	path = shorten(path)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m, p.blanks = map[string]*pathUse{}, map[string]bool{}
	}
	if p.pages == nil {
		p.pages = map[string]int64{}
	}
	switch { // deeper hidden parts can be real pages, of a code site say
	case hidden && moved && len(p.blanks) < maxBlanks:
		p.blanks[host] = true
	case detect.HiddenFile(first) && !moved && (p.pages[host] != 0 || len(p.pages) < maxBlanks):
		p.pages[host] = max(p.pages[host], at)
	}
	u := p.m[path]
	if u == nil {
		u = &pathUse{}
		p.m[path] = u
	}
	u.at = max(u.at, at)
	if g, ok := group(ip); ok && !moved {
		u.who = note(u.who, asker{g, host}, p.hasPage)
	} else if ok && p.sendsOn(host) {
		u.moved = note(u.moved, asker{g, host}, p.sendsOn)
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
// to its login page, or has a page for every path doesn't say it has this one:
// there it takes someone known. Safe on nil.
func (p *Paths) UsedByOthers(path, ip string, known func(netip.Prefix) bool) bool {
	if p == nil {
		return false
	}
	me, _ := group(ip)
	others, there := p.askers(path)
	delete(others, me)
	return len(others) >= 2 || known != nil && slices.ContainsFunc(there, func(g netip.Prefix) bool { return g != me && known(g) })
}

// askers are the address groups a site that has the path answered, and those
// that got a page where there is one for every path (there).
func (p *Paths) askers(path string) (others map[netip.Prefix]bool, there []netip.Prefix) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.m[shorten(strings.ToLower(path))]
	if u == nil {
		return nil, nil
	}
	others = map[netip.Prefix]bool{}
	for _, a := range u.who {
		if p.hasPage(a.host) {
			others[a.who] = true
		} else {
			there = append(there, a.who)
		}
	}
	for _, a := range u.moved {
		if p.sendsOn(a.host) {
			others[a.who] = true
		}
	}
	return others, there
}

// Load reads which sites have a page for every path, as Flush saved them.
func (p *Paths) Load(kv KV, now int64) error {
	raw, err := kv.Get(pagesKey)
	if err != nil || raw == "" {
		return err
	}
	var in map[string]int64
	if err := json.Unmarshal([]byte(raw), &in); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.saved = raw
	if p.pages == nil {
		p.pages = map[string]int64{}
	}
	for host, at := range in {
		if at >= now-pagesKept*86400 {
			p.pages[host] = max(p.pages[host], at)
		}
	}
	return nil
}

// Flush saves which sites have a page for every path, and forgets those that
// didn't show one for long.
func (p *Paths) Flush(kv KV, now int64) error {
	p.mu.Lock()
	maps.DeleteFunc(p.pages, func(_ string, at int64) bool { return at < now-pagesKept*86400 })
	b, err := json.Marshal(p.pages)
	same := string(b) == p.saved || len(p.pages) == 0 && p.saved == ""
	p.mu.Unlock()
	if err != nil || same {
		return err
	}
	if err := kv.Put(pagesKey, string(b)); err != nil {
		return err
	}
	p.mu.Lock()
	p.saved = string(b)
	p.mu.Unlock()
	return nil
}
