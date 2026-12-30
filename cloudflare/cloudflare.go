// Package cloudflare knows the networks Cloudflare reaches servers from: its
// proxy, and the checks for the certificates it makes.
package cloudflare

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
)

// builtin is what Cloudflare published on 30 December 2026, until the first
// lookup. The networks of its WARP app aren't in it: people browse from those.
var builtin = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
}

// The widest networks taken from a lookup: a wrong answer must never allow
// half the internet.
const widest4, widest6 = 12, 28

// day: how old the networks get before they are looked up again.
const day = 86400

// KV keeps the switch and the last good networks.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// List is Cloudflare's networks, allowed when the owner switched them on.
type List struct {
	KV     KV
	Client *http.Client
	Now    func() int64
	URLs   []string // nil: Cloudflare's own

	mu sync.Mutex // one lookup at a time
}

// Status is the list, for the page.
type Status struct {
	On       bool   `json:"on"`
	Networks int    `json:"networks"`
	Updated  int64  `json:"updated"` // last good lookup; 0: none yet
	Error    string `json:"error"`   // why the last lookup failed
}

type saved struct {
	Nets    []string `json:"nets"`
	Updated int64    `json:"updated"`
	Error   string   `json:"error"`
}

const keyOn, keyNets = "cloudflare:on", "cloudflare:nets"

// On: its networks are never banned. Off until the owner says so.
func (l *List) On() bool {
	v, _ := l.KV.Get(keyOn)
	return v == "1"
}

// Set switches it.
func (l *List) Set(on bool) error {
	v := "0"
	if on {
		v = "1"
	}
	return l.KV.Put(keyOn, v)
}

func (l *List) load() saved {
	var s saved
	if v, _ := l.KV.Get(keyNets); v != "" {
		json.Unmarshal([]byte(v), &s)
	}
	if len(s.Nets) == 0 {
		s.Nets = builtin
	}
	return s
}

// Networks are the networks to allow: none while it is off.
func (l *List) Networks() []netip.Prefix {
	if !l.On() {
		return nil
	}
	var out []netip.Prefix
	for _, n := range l.load().Nets {
		if p, err := netip.ParsePrefix(n); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// Status returns how it is.
func (l *List) Status() Status {
	s := l.load()
	return Status{On: l.On(), Networks: len(s.Nets), Updated: s.Updated, Error: s.Error}
}

// Refresh looks the networks up when it is on and they are older than a day.
// A failure keeps the last good ones. It says whether they changed.
func (l *List) Refresh(ctx context.Context) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.load()
	if !l.On() || s.Error == "" && l.Now()-s.Updated < day {
		return false
	}
	nets, err := l.lookup(ctx)
	was := strings.Join(s.Nets, " ")
	if err != nil {
		s.Error = err.Error()
	} else {
		s = saved{Nets: nets, Updated: l.Now()}
	}
	b, _ := json.Marshal(s)
	l.KV.Put(keyNets, string(b))
	return strings.Join(s.Nets, " ") != was
}

func (l *List) lookup(ctx context.Context) ([]string, error) {
	urls := l.URLs
	if urls == nil {
		urls = []string{"https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6"}
	}
	var out []string
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
		if err != nil {
			return nil, err
		}
		res, err := l.Client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("asking Cloudflare for its networks: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 1<<16))
		res.Body.Close()
		if err != nil || res.StatusCode != 200 {
			return nil, fmt.Errorf("asking Cloudflare for its networks: it answered %d", res.StatusCode)
		}
		nets := strings.Fields(string(b))
		if len(nets) == 0 {
			return nil, fmt.Errorf("Cloudflare's list of networks is empty")
		}
		for _, n := range nets {
			p, err := netip.ParsePrefix(n)
			if err != nil || p.Addr().Is4() && p.Bits() < widest4 || p.Addr().Is6() && p.Bits() < widest6 || !p.Addr().IsGlobalUnicast() || p.Addr().IsPrivate() {
				return nil, fmt.Errorf("Cloudflare's list of networks has something else in it: %.40q", n)
			}
			out = append(out, p.Masked().String())
		}
	}
	return out, nil
}
