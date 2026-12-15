package spf

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
)

// Provider is a mail provider whose sending networks can be allowed.
type Provider struct {
	ID, Name, Record string
	On               bool // on by default
}

// Known lists the providers the page offers.
var Known = []Provider{
	{"google", "Google (Gmail, Workspace)", "_spf.google.com", true},
	{"microsoft", "Microsoft 365 and Outlook.com", "spf.protection.outlook.com", true},
	{"apple", "Apple iCloud", "icloud.com", false},
	{"proton", "Proton Mail", "_spf.protonmail.ch", false},
	{"yahoo", "Yahoo and AOL", "_spf.mail.yahoo.com", false},
	{"zoho", "Zoho Mail", "zohomail.com", false},
}

// KV keeps the switches and the last good networks.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Providers keeps the chosen providers' networks fresh (once a day).
type Providers struct {
	KV     KV
	Lookup Lookup
	Now    func() int64

	mu sync.Mutex
}

// Status is one provider, for the page.
type Status struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	On       bool   `json:"on"`
	Networks int    `json:"networks"`
	Updated  int64  `json:"updated"` // last good refresh
	Error    string `json:"error"`   // why the last refresh failed
}

type saved struct {
	Nets    []string `json:"nets"`
	Updated int64    `json:"updated"`
	Error   string   `json:"error"`
}

func (m *Providers) on(p Provider) bool {
	v, _ := m.KV.Get("mailprov:on:" + p.ID)
	if v == "" {
		return p.On
	}
	return v == "1"
}

func (m *Providers) load(id string) saved {
	var s saved
	if v, _ := m.KV.Get("mailprov:nets:" + id); v != "" {
		json.Unmarshal([]byte(v), &s)
	}
	return s
}

func (m *Providers) save(id string, s saved) {
	b, _ := json.Marshal(s)
	m.KV.Put("mailprov:nets:"+id, string(b))
}

// Set switches a provider on or off.
func (m *Providers) Set(id string, on bool) error {
	for _, p := range Known {
		if p.ID == id {
			v := "0"
			if on {
				v = "1"
			}
			return m.KV.Put("mailprov:on:"+id, v)
		}
	}
	return fmt.Errorf("no mail provider %q", id)
}

// Refresh looks up the providers that are on and whose networks are older than
// a day (all of them with force). A failure keeps the last good networks.
func (m *Providers) Refresh(ctx context.Context, force bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.Now()
	for _, p := range Known {
		if !m.on(p) {
			continue
		}
		s := m.load(p.ID)
		if !force && s.Error == "" && now-s.Updated < 86400 {
			continue
		}
		nets, err := Networks(ctx, p.Record, m.Lookup)
		if err != nil {
			s.Error = err.Error()
			m.save(p.ID, s)
			continue
		}
		s.Nets, s.Updated, s.Error = nil, now, ""
		for _, n := range nets {
			s.Nets = append(s.Nets, n.String())
		}
		m.save(p.ID, s)
	}
}

// Networks returns the networks of the providers that are on.
func (m *Providers) Networks() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range Known {
		if !m.on(p) {
			continue
		}
		for _, n := range m.load(p.ID).Nets {
			if pfx, err := netip.ParsePrefix(n); err == nil {
				out = append(out, pfx)
			}
		}
	}
	return out
}

// Status returns every known provider.
func (m *Providers) Status() []Status {
	var out []Status
	for _, p := range Known {
		s := m.load(p.ID)
		out = append(out, Status{ID: p.ID, Name: p.Name, On: m.on(p), Networks: len(s.Nets), Updated: s.Updated, Error: s.Error})
	}
	return out
}
