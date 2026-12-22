// Package services works out which ports of this server are in use: forwarded
// by the NAT rules (UFW's, Docker's), listening on the host, or added by hand.
// Connections to them are never scans, and each service says whether country
// blocking and blocklists apply to it. It is pure: the caller lists the NAT
// tables and /proc/net and stores what Build returns.
package services

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Port is one port or a range of ports. From == To for one port.
type Port struct {
	Proto    string // tcp | udp
	From, To uint16
}

func (p Port) String() string {
	if p.From == p.To {
		return fmt.Sprintf("%d/%s", p.From, p.Proto)
	}
	return fmt.Sprintf("%d-%d/%s", p.From, p.To, p.Proto)
}

func (p Port) Contains(proto string, n uint16) bool {
	return p.Proto == proto && n >= p.From && n <= p.To
}

func (p Port) overlaps(q Port) bool { return p.Proto == q.Proto && p.From <= q.To && q.From <= p.To }

// free: the parts of p that no port in taken covers, in order.
func free(p Port, taken []Port) []Port {
	parts := []Port{p}
	for _, t := range taken {
		var next []Port
		for _, q := range parts {
			if !q.overlaps(t) {
				next = append(next, q)
				continue
			}
			if q.From < t.From {
				next = append(next, Port{q.Proto, q.From, t.From - 1})
			}
			if q.To > t.To {
				next = append(next, Port{q.Proto, t.To + 1, q.To})
			}
		}
		parts = next
	}
	return parts
}

func (p Port) MarshalJSON() ([]byte, error) { return json.Marshal(p.String()) }

func (p *Port) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	q, err := parsePort(s)
	if err != nil {
		return err
	}
	*p = q
	return nil
}

func parsePort(s string) (Port, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	num, proto, ok := strings.Cut(s, "/")
	if !ok || (proto != "tcp" && proto != "udp") {
		return Port{}, fmt.Errorf("%q: write a port as 25/tcp, 51820/udp or 8000-8010/tcp", s)
	}
	a, b, isRange := strings.Cut(num, "-")
	if !isRange {
		b = a
	}
	from, err1 := strconv.ParseUint(a, 10, 16)
	to, err2 := strconv.ParseUint(b, 10, 16)
	if err1 != nil || err2 != nil || from == 0 || to < from {
		return Port{}, fmt.Errorf("%q: ports go from 1 to 65535, the lower one first", s)
	}
	return Port{proto, uint16(from), uint16(to)}, nil
}

// ParsePorts reads "25/tcp, 8000-8010/tcp ,51820/udp". Duplicates are dropped.
func ParsePorts(s string) ([]Port, error) {
	var out []Port
	for _, f := range strings.Split(s, ",") {
		if strings.TrimSpace(f) == "" {
			continue
		}
		p, err := parsePort(f)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

func sortPorts(ps []Port) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].Proto != ps[j].Proto {
			return ps[i].Proto < ps[j].Proto
		}
		if ps[i].From != ps[j].From {
			return ps[i].From < ps[j].From
		}
		return ps[i].To < ps[j].To
	})
}

// Service is a set of ports and what applies to new connections to them. Bans
// apply to every port whatever the switches say.
type Service struct {
	ID      string `json:"id"` // "manual:<n>", "fwd:<dest>", "listen:<port>"
	Name    string `json:"name"`
	Source  string `json:"source"` // manual | forward | listening
	Ports   []Port `json:"ports"`
	Country bool   `json:"country"`        // country blocking applies
	Lists   bool   `json:"lists"`          // blocklists apply
	Gone    []Port `json:"gone,omitempty"` // found before, not now: kept for the grace period
	// ports of this service where a service added by hand decides the switches
	Overridden []Overridden `json:"overridden,omitempty"`
	// Bouncer: bouncer acts for this service. Off: nothing in bouncer's table
	// drops connections to its ports, and its log only lists what it would ban
	Bouncer  bool  `json:"bouncer"`
	OffSince int64 `json:"offSince,omitempty"` // when bouncer was turned off for it
	OnSince  int64 `json:"onSince,omitempty"`  // when it was last turned on again
}

// Off is the owner's bouncer switch for a port, kept by port like Pref.
type Off struct {
	Off     bool  `json:"off"`
	Since   int64 `json:"since,omitempty"`   // turned off
	OnSince int64 `json:"onSince,omitempty"` // turned on again: traffic before it never bans
	// Silent: Off, not Watch: its traffic isn't judged at all (0.23); 0.19.1
	// never sees it, so it reads a service in Off as off
	Silent bool `json:"-"`
}

// portState: a port and the service that decides it
type portState struct {
	port    Port
	off     bool
	silent  bool
	onSince int64
	name    string
}

// Overridden names the service added by hand that decides a found port.
type Overridden struct {
	Port Port   `json:"port"`
	By   string `json:"by"`
}

// Pref is what the owner chose for a found port; kept by port, so it survives
// a new forward destination.
type Pref struct {
	Country, Lists, Answered bool
	Name                     string
}

// Seen is when a found port was last seen, and how.
type Seen struct {
	At           int64
	Source, Dest string
}

type Result struct {
	Services                         []Service
	Open, CountryExempt, ListsExempt []Port
	Off                              []Port // ports of services with bouncer off
	states                           []portState
	New                              []Port          // found ports nobody chose for yet
	Seen                             map[string]Seen // to be stored
}

// Grace: a found port that is no longer found stays a service this long, so a
// firewall reload or a recreated container never closes it.
const Grace = 24 * 3600

func prefOf(prefs map[string]Pref, p Port) Pref {
	if x, ok := prefs[p.String()]; ok {
		return x
	}
	return Pref{Country: true, Lists: true}
}

// Build turns what was found now, what was found before and the owner's
// services and choices into services and port sets. Per port, a service added
// by hand wins over a forward, and a forward over a listening socket.
func Build(now int64, fwd []Forward, listening []Port, manual []Service, seen map[string]Seen, prefs map[string]Pref) Result {
	type found struct {
		port Port
		s    Seen
		gone bool
	}
	var cur []found
	newSeen := map[string]Seen{}
	for _, f := range fwd {
		for _, p := range f.Ports {
			if _, dup := newSeen[p.String()]; dup {
				continue
			}
			s := Seen{At: now, Source: "forward", Dest: f.Dest}
			newSeen[p.String()] = s
			cur = append(cur, found{p, s, false})
		}
	}
	for _, p := range listening {
		if slices.ContainsFunc(cur, func(x found) bool { return x.port.overlaps(p) }) {
			continue
		}
		if _, dup := newSeen[p.String()]; dup {
			continue
		}
		s := Seen{At: now, Source: "listening"}
		newSeen[p.String()] = s
		cur = append(cur, found{p, s, false})
	}
	var gone []found
	for k, s := range seen {
		if _, ok := newSeen[k]; ok || now-s.At >= Grace {
			continue
		}
		p, err := parsePort(k)
		if err != nil {
			continue
		}
		newSeen[k] = s
		gone = append(gone, found{p, s, true})
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].port.String() < gone[j].port.String() })

	r := Result{Seen: newSeen}
	var taken []Port // ports whose switches are settled, by precedence
	exempt := func(p Port, country, lists bool) {
		for _, q := range free(p, taken) { // the rest of a range another service partly has
			taken = append(taken, q)
			if !country {
				r.CountryExempt = append(r.CountryExempt, q)
			}
			if !lists {
				r.ListsExempt = append(r.ListsExempt, q)
			}
		}
	}
	for _, m := range manual {
		m.Source = "manual"
		r.Services = append(r.Services, m)
		for _, p := range m.Ports {
			exempt(p, m.Country, m.Lists)
		}
	}

	index := map[string]int{}
	place := func(f found) {
		id := "listen:" + f.port.String()
		if f.s.Source == "forward" {
			id = "fwd:" + f.s.Dest
		}
		i, ok := index[id]
		if !ok {
			i = len(r.Services)
			index[id] = i
			sv := Service{ID: id, Source: f.s.Source, Country: true, Lists: true}
			if f.s.Source == "forward" {
				sv.Name = forwardName(f.s.Dest)
			} else {
				sv.Name = listeningName + f.port.String()
			}
			r.Services = append(r.Services, sv)
		}
		sv := &r.Services[i]
		pf := prefOf(prefs, f.port)
		if len(sv.Ports)+len(sv.Gone) == 0 {
			sv.Country, sv.Lists = pf.Country, pf.Lists
		}
		if pf.Name != "" && !automatic(pf.Name) {
			sv.Name = pf.Name
		}
		if f.gone {
			sv.Gone = append(sv.Gone, f.port)
		} else {
			sv.Ports = append(sv.Ports, f.port)
		}
		exempt(f.port, pf.Country, pf.Lists)
		for _, m := range manual {
			if slices.ContainsFunc(m.Ports, f.port.overlaps) {
				sv.Overridden = append(sv.Overridden, Overridden{Port: f.port, By: m.Name})
				break
			}
		}
		if !f.gone && f.s.Source == "forward" && !pf.Answered && !slices.ContainsFunc(manualPorts(manual), f.port.overlaps) {
			r.New = append(r.New, f.port)
		}
	}
	// forwards first, then listening sockets; within each, found now before gone
	for _, src := range []string{"forward", "listening"} {
		for _, list := range [][]found{cur, gone} {
			for _, f := range list {
				if f.s.Source == src {
					place(f)
				}
			}
		}
	}
	// detected services in a stable order: forwards by destination, then listening by port
	det := r.Services[len(manual):]
	sort.SliceStable(det, func(i, j int) bool {
		if det[i].Source != det[j].Source {
			return det[i].Source == "forward"
		}
		return det[i].ID < det[j].ID
	})
	for i, s := range r.Services {
		if s.Ports == nil {
			r.Services[i].Ports = []Port{} // the page joins it: never null
		}
		r.Open = append(r.Open, s.Ports...)
		r.Open = append(r.Open, s.Gone...)
	}
	r.Open = dedupe(r.Open)
	sortPorts(r.New)
	sortPorts(r.CountryExempt)
	sortPorts(r.ListsExempt)
	return r
}

func manualPorts(ms []Service) []Port {
	var out []Port
	for _, m := range ms {
		out = append(out, m.Ports...)
	}
	return out
}

func dedupe(ps []Port) []Port {
	sortPorts(ps)
	var out []Port
	for _, p := range ps {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out
}

// forwardName names a found forward by where it goes; iptables-nft rules don't
// show that, so those are named by who wrote them.
func forwardName(dest string) string {
	switch dest {
	case "docker":
		return "Published by Docker"
	case "firewall":
		return "Forwarded by the firewall"
	}
	return "Forwarded to " + dest
}

const listeningName = "Listening: "

// automatic says whether a name is one bouncer gave: the page sends it along
// with a switch, and it must follow where the ports go.
func automatic(name string) bool {
	if name == forwardName("docker") || name == forwardName("firewall") {
		return true
	}
	if p, ok := strings.CutPrefix(name, listeningName); ok {
		_, err := parsePort(p)
		return err == nil
	}
	dest, ok := strings.CutPrefix(name, forwardName(""))
	_, err := netip.ParseAddr(dest)
	return ok && err == nil
}

// ApplyOff sets the bouncer switch of every service from the owner's choices
// per port. A port belongs to the first service that has it (by hand, then
// forwarded, then listening); a service is off when one of its ports is, and
// then all of them are.
func (r *Result) ApplyOff(offs map[string]Off) {
	var taken []Port
	r.Off, r.states = nil, nil
	for i := range r.Services {
		s := &r.Services[i]
		s.Bouncer, s.OffSince, s.OnSince = true, 0, 0
		var mine []Port
		silent := false
		for _, p := range append(slices.Clone(s.Ports), s.Gone...) {
			parts := free(p, taken) // the rest of a range another service partly has
			if len(parts) == 0 {
				continue
			}
			taken = append(taken, parts...)
			mine = append(mine, parts...)
			o := offs[p.String()] // kept per port as the service lists it
			if o.Off {
				s.Bouncer = false
				s.OffSince = max(s.OffSince, o.Since)
				silent = silent || o.Silent
			}
			s.OnSince = max(s.OnSince, o.OnSince)
		}
		for _, p := range mine {
			r.states = append(r.states, portState{p, !s.Bouncer, silent, s.OnSince, s.Name})
			if !s.Bouncer {
				r.Off = append(r.Off, p)
			}
		}
	}
	sortPorts(r.Off)
}

// Silent says whether the service of a port is Off: its traffic isn't judged.
func (r Result) Silent(proto string, port uint16) bool {
	s := r.stateOf(proto, port)
	return s != nil && s.silent
}

func (r Result) stateOf(proto string, port uint16) *portState {
	for i := range r.states {
		if r.states[i].port.Contains(proto, port) {
			return &r.states[i]
		}
	}
	return nil
}

// OffState says whether bouncer is off for the service of a port, and when it
// was last turned on again (0: never).
func (r Result) OffState(proto string, port uint16) (off bool, onSince int64) {
	if s := r.stateOf(proto, port); s != nil {
		return s.off, s.onSince
	}
	return false, 0
}

// ServiceName names the service of a port, "" for none.
func (r Result) ServiceName(proto string, port uint16) string {
	if s := r.stateOf(proto, port); s != nil {
		return s.name
	}
	return ""
}
