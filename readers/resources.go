package readers

import (
	"encoding/json"
	"maps"
	"regexp"
	"strings"
	"sync"
)

// pangolinCatchAll: newer versions of Pangolin have routers of its own for every
// name that isn't a resource's: one sends http to https, one shows an error page.
const pangolinCatchAll = "pangolin-catch-all-"

// catchAll: a router that takes any name, so its request found no site.
func (r WebRules) catchAll(router string) bool {
	if strings.HasPrefix(router, pangolinCatchAll) {
		return true
	}
	for _, c := range r.CatchAll {
		if c == router {
			return true
		}
	}
	return false
}

// toHTTPS: Pangolin's router of a resource that only sends http to https, for
// any path: it says nothing about which paths the site has.
func toHTTPS(router string) bool {
	name, _, _ := strings.Cut(router, "@")
	return strings.HasSuffix(name, "-router-redirect")
}

// pangolinRouter: Pangolin names a resource's routers after its number and name,
// as 34-My-Wiki-router@http.
var pangolinRouter = regexp.MustCompile(`^(\d+)-(.+?)-(?:ws-|api-)?router(?:-redirect)?@`)

// pathPart: what it puts in front of the name for a resource's path rule, the
// path in hexadecimal ("2f" is "/").
var pathPart = regexp.MustCompile(`^2f[^-]*-(?:prefix|exact|regex)-`)

// Resources remembers the names of Pangolin's resources, as Traefik's log has
// them: Pangolin's own log only says their number.
type Resources struct {
	KV interface { // where they are kept; nil: in memory only
		Get(key string) (string, error)
		Put(key, value string) error
	}
	mu    sync.Mutex
	names map[string]string // number → name
}

const (
	resourcesKey = "resources"
	maxResources = 5000
)

// Load reads the names kept before.
func (s *Resources) Load() error {
	v, err := s.KV.Get(resourcesKey)
	if err != nil || v == "" {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Unmarshal([]byte(v), &s.names)
}

// Saw takes a request's router; a name that is new or changed is kept.
func (s *Resources) Saw(router string) {
	m := pangolinRouter.FindStringSubmatch(router)
	if m == nil {
		return
	}
	name := pathPart.ReplaceAllString(m[2], "")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.names[m[1]] == name || s.names[m[1]] == "" && len(s.names) >= maxResources {
		return
	}
	if s.names == nil {
		s.names = map[string]string{}
	}
	s.names[m[1]] = name
	if s.KV != nil {
		b, _ := json.Marshal(s.names)
		s.KV.Put(resourcesKey, string(b)) // a failure: the next start reads it from the log again
	}
}

// Names are the names by number. Safe on nil.
func (s *Resources) Names() map[string]string {
	if s == nil {
		return map[string]string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := maps.Clone(s.names)
	if out == nil {
		out = map[string]string{}
	}
	return out
}
