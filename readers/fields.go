package readers

import (
	"strings"
	"sync"
)

// Fields remembers whether Traefik's access log says which site a request was
// for. Traefik writes RouterName only for a request that found a site, so a
// line without one means "no such site", unless the owner's log settings leave
// the field out (Pangolin's CrowdSec setup drops RouterName and RequestHost).
// Requests a site's service handled tell the two apart: they always have a
// router and a name. Until one has shown both, a missing field counts against
// nobody.
type Fields struct {
	mu           sync.Mutex
	seen         bool // a request that found a site
	router, host bool // the last one had its router, its name
}

// saw takes a line's fields, and says whether a line without a router means a
// site this server doesn't have.
func (f *Fields) saw(router, service, host string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if router != "" || service != "" {
		f.seen, f.router, f.host = true, router != "", host != ""
	}
	return f.router && (f.host || host != "")
}

// Missing: the log leaves out the router or the site's name.
func (f *Fields) Missing() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen && !(f.router && f.host)
}

// View is a copy as it is now, for reading older lines (the Logs tab): they
// teach the reader nothing.
func (f *Fields) View() *Fields {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &Fields{seen: f.seen, router: f.router, host: f.host}
}

func internalName(s string) bool { return strings.HasSuffix(s, "@internal") }
