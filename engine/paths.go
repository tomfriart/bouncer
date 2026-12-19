package engine

import (
	"slices"
	"strings"
	"sync"
)

// maxPaths bounds the answered paths kept; past it the oldest go.
const maxPaths = 200000

// Paths are the paths the owner's sites answered (status below 400), kept in
// memory and filled again from the end of Traefik's log at start. A learned
// probe pattern never covers one of them.
type Paths struct {
	mu sync.Mutex
	m  map[string]int64 // path → last answered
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

// Saw notes an answered path. Safe on nil.
func (p *Paths) Saw(path string, at int64) {
	if p == nil {
		return
	}
	path = shorten(path)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]int64{}
	}
	p.m[path] = max(p.m[path], at)
	if len(p.m) > maxPaths {
		p.dropOldest()
	}
}

// dropOldest removes the oldest tenth. Hold p.mu.
func (p *Paths) dropOldest() {
	times := make([]int64, 0, len(p.m))
	for _, t := range p.m {
		times = append(times, t)
	}
	slices.Sort(times)
	cut := times[len(times)/10]
	for k, t := range p.m {
		if t < cut {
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
