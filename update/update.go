// Package update asks GitHub 4 times a day whether a newer bouncer release is
// out. It only tells: bouncer never updates itself.
package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultURL is the newest release of bouncer (pre-releases left out).
const DefaultURL = "https://api.github.com/repos/tomfriart/bouncer/releases/latest"

const key = "update" // the saved state

// Every is how often GitHub is asked: 4 times a day.
const Every = 6 * 3600

// State is what the last check found.
type State struct {
	Latest    string `json:"latest,omitempty"` // "0.18.0"
	URL       string `json:"url,omitempty"`    // its release notes
	Checked   int64  `json:"checked,omitempty"`
	Notified  string `json:"notified,omitempty"` // the version alerted about
	Available bool   `json:"available"`          // Latest is newer than this one
}

// KV stores small values; *store.Store satisfies it.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Checker checks for a newer release.
type Checker struct {
	URL     string       // "": DefaultURL
	Current string       // the running version
	UA      string       // the User-Agent (GitHub wants one)
	HTTP    *http.Client // nil: a client with a 30 s limit
	KV      KV
	Now     func() int64             // nil: the clock
	Alert   func(title, text string) // told once per new version; nil: nobody

	mu sync.Mutex
}

var semver = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)

func parse(v string) ([3]int, bool) {
	m := semver.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, true
}

// Newer says whether latest is a later release than current. A version that
// isn't plain x.y.z (a dev build, a release candidate) is never newer or older.
func Newer(latest, current string) bool {
	l, ok1 := parse(latest)
	c, ok2 := parse(current)
	if !ok1 || !ok2 {
		return false
	}
	for i := range l {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func (c *Checker) now() int64 {
	if c.Now == nil {
		return time.Now().Unix()
	}
	return c.Now()
}

func (c *Checker) load() State {
	var s State
	if raw, _ := c.KV.Get(key); raw != "" {
		json.Unmarshal([]byte(raw), &s)
	}
	s.Available = Newer(s.Latest, c.Current)
	return s
}

func (c *Checker) save(s State) {
	b, _ := json.Marshal(s)
	c.KV.Put(key, string(b))
}

// State returns what the last check found, for the running version.
func (c *Checker) State() State {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.load()
}

// Due says whether the last check is Every old or more.
func (c *Checker) Due() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now()-c.load().Checked >= Every
}

// Check asks GitHub for the newest release. A failed check keeps what was
// known, and is tried again an hour later at the earliest.
func (c *Checker) Check(ctx context.Context) error {
	latest, link, err := c.fetch(ctx)
	c.mu.Lock()
	s := c.load()
	if err != nil {
		s.Checked = max(s.Checked, c.now()-Every+3600)
		c.save(s)
		c.mu.Unlock()
		return err
	}
	s.Latest, s.URL, s.Checked = strings.TrimPrefix(latest, "v"), link, c.now()
	s.Available = Newer(s.Latest, c.Current)
	tell := s.Available && s.Notified != s.Latest
	if tell {
		s.Notified = s.Latest
	}
	c.save(s)
	c.mu.Unlock()
	if tell && c.Alert != nil {
		c.Alert("bouncer "+s.Latest+" is available", "You run "+c.Current+". What changed: "+s.URL)
	}
	return nil
}

func (c *Checker) fetch(ctx context.Context) (string, string, error) {
	u := c.URL
	if u == "" {
		u = DefaultURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if c.UA != "" {
		req.Header.Set("User-Agent", c.UA)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", "", errors.New("GitHub can't be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", "", fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var r struct {
		Tag string `json:"tag_name"`
		URL string `json:"html_url"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r); err != nil || r.Tag == "" {
		return "", "", errors.New("GitHub's answer can't be read")
	}
	if !strings.HasPrefix(r.URL, "https://") {
		r.URL = ""
	}
	return r.Tag, r.URL, nil
}
