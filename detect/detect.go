// Package detect turns stored events into ban decisions. It is pure: no I/O,
// everything comes in through Input.
package detect

import (
	"fmt"
	"net/netip"
	"sort"

	"bouncer/event"
	"bouncer/readers"
)

// Threshold: Count events within Minutes. Count 0 switches the rule off.
type Threshold struct {
	Count   int `json:"count"`
	Minutes int `json:"minutes"`
}

type Settings struct {
	DryRun     bool      `json:"dryRun"`
	ScanPorts  Threshold `json:"scanPorts"`  // distinct closed ports
	ScanEvents Threshold `json:"scanEvents"` // connections to closed ports
	SSH        Threshold `json:"ssh"`
	Probe      Threshold `json:"probe"`
	Web        Threshold `json:"web"`
	Login      Threshold `json:"login"`
	RangeIPs   int       `json:"rangeIPs"`
	RangeDays  int       `json:"rangeDays"`
	// Escalate: rule bans last FirstDays, then SecondDays when the address comes back, then for good
	Escalate   bool     `json:"escalate"`
	FirstDays  int      `json:"firstDays"`
	SecondDays int      `json:"secondDays"`
	ProbePaths []string `json:"probePaths"`
	WebIgnore  []string `json:"webIgnore"`
}

var DefaultSettings = Settings{DryRun: true,
	ScanPorts: Threshold{5, 10}, ScanEvents: Threshold{30, 60}, SSH: Threshold{5, 10}, Probe: Threshold{2, 60},
	Web: Threshold{40, 10}, Login: Threshold{5, 15}, RangeIPs: 3, RangeDays: 30,
	Escalate: true, FirstDays: 90, SecondDays: 365,
	ProbePaths: readers.DefaultProbePaths, WebIgnore: readers.DefaultIgnore}

// Stored is an event with its database id.
type Stored struct {
	ID int64 `json:"id"`
	event.Event
}

// BanInfo is what the rules need of a ban.
type BanInfo struct {
	Network  string
	Source   string // rule | manual
	Created  int64
	Active   bool
	Unbanned *int64 // when it was lifted (pardon or expiry)
}

type Input struct {
	Now      int64
	Events   []Stored // at least the longest window
	Bans     []BanInfo
	Allow    []string
	Settings Settings
}

type Decision struct {
	Time        int64   `json:"time"`
	Network     string  `json:"network"`
	Rule        string  `json:"rule"`
	Reason      string  `json:"reason"`
	EvidenceIDs []int64 `json:"evidence"`
	// Protected: why the network can't be banned, when the rule would ban it
	Protected string `json:"protected,omitempty"`
}

type pardon struct {
	pfx netip.Prefix
	at  int64
}

type evaluator struct {
	in      Input
	active  []netip.Prefix
	pardons []pardon
	decided []netip.Prefix
	out     []Decision
}

// keyOf groups an address: IPv4 alone, IPv6 by its /64.
func keyOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return netip.PrefixFrom(a, 64).Masked()
}

// pardonedAt returns the latest lift time of an inactive ban overlapping p.
func (e *evaluator) pardonedAt(p netip.Prefix) int64 {
	var at int64
	for _, x := range e.pardons {
		if x.pfx.Overlaps(p) && x.at > at {
			at = x.at
		}
	}
	return at
}

// pardonedWhole returns the latest lift time of an inactive ban covering all of p.
func (e *evaluator) pardonedWhole(p netip.Prefix) int64 {
	var at int64
	for _, x := range e.pardons {
		if x.pfx.Bits() <= p.Bits() && x.pfx.Contains(p.Addr()) && x.at > at {
			at = x.at
		}
	}
	return at
}

func covers(list []netip.Prefix, p netip.Prefix) bool {
	for _, a := range list {
		if a.Bits() <= p.Bits() && a.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

func (e *evaluator) add(p netip.Prefix, rule, reason string, ev []Stored) {
	if covers(e.active, p) || covers(e.decided, p) {
		return
	}
	ids := make([]int64, len(ev))
	for i, x := range ev {
		ids[i] = x.ID
	}
	why, _ := Protected(p.String(), e.in.Allow)
	e.decided = append(e.decided, p)
	e.out = append(e.out, Decision{Time: e.in.Now, Network: p.String(), Rule: rule, Reason: reason, EvidenceIDs: ids, Protected: why})
}

// Evaluate returns decisions for networks that are not banned yet; those it
// would ban but may not carry Protected.
func Evaluate(in Input) []Decision {
	e := &evaluator{in: in}
	for _, b := range in.Bans {
		p, err := ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		if b.Active {
			e.active = append(e.active, p)
		} else if b.Unbanned != nil {
			e.pardons = append(e.pardons, pardon{p, *b.Unbanned})
		}
	}
	st := in.Settings
	e.ranges()

	evs := append([]Stored(nil), in.Events...)
	sort.SliceStable(evs, func(i, j int) bool {
		if evs[i].Time != evs[j].Time {
			return evs[i].Time < evs[j].Time
		}
		return evs[i].ID < evs[j].ID
	})
	byKind := map[event.Kind]map[netip.Prefix][]Stored{}
	var keys []netip.Prefix
	seen := map[netip.Prefix]bool{}
	for _, ev := range evs {
		a, err := netip.ParseAddr(ev.IP)
		if err != nil {
			continue
		}
		k := keyOf(a)
		if ev.Time <= e.pardonedAt(k) {
			continue
		}
		if byKind[ev.Kind] == nil {
			byKind[ev.Kind] = map[netip.Prefix][]Stored{}
		}
		byKind[ev.Kind][k] = append(byKind[ev.Kind][k], ev)
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Addr().Less(keys[j].Addr()) })

	type rule struct {
		name, format string
		kind         event.Kind
		th           Threshold
		distinct     bool
	}
	rules := []rule{
		{"scan", "%d connections to %d closed ports within %d minutes", event.Scan, st.ScanPorts, true},
		{"scan", "%d connections to closed ports within %d minutes", event.Scan, st.ScanEvents, false},
		{"ssh", "%d failed SSH logins within %d minutes", event.SSH, st.SSH, false},
		{"probe", "%d probes for known weak spots within %d minutes", event.Probe, st.Probe, false},
		{"web", "%d refused web requests within %d minutes", event.Web, st.Web, false},
		{"login", "%d failed Pangolin logins within %d minutes", event.Login, st.Login, false},
	}
	for _, k := range keys {
		for _, r := range rules {
			if r.th.Count <= 0 || r.th.Minutes <= 0 {
				continue
			}
			w, n := window(byKind[r.kind][k], int64(r.th.Minutes)*60, r.th.Count, r.distinct)
			if w == nil {
				continue
			}
			reason := fmt.Sprintf(r.format, len(w), r.th.Minutes)
			if r.distinct {
				reason = fmt.Sprintf(r.format, len(w), n, r.th.Minutes)
			}
			e.add(k, r.name, reason, w)
		}
	}
	return e.out
}

// window finds the first stretch shorter than win holding count events (with
// distinct: count different details) and returns it with the number counted.
func window(evs []Stored, win int64, count int, distinct bool) ([]Stored, int) {
	if len(evs) < count {
		return nil, 0
	}
	seen := map[string]int{}
	for i, j := 0, 0; j < len(evs); j++ {
		seen[evs[j].Detail]++
		for evs[j].Time-evs[i].Time >= win {
			if seen[evs[i].Detail]--; seen[evs[i].Detail] == 0 {
				delete(seen, evs[i].Detail)
			}
			i++
		}
		n := j - i + 1
		if distinct {
			n = len(seen)
		}
		if n >= count {
			return evs[i : j+1], n
		}
	}
	return nil, 0
}

// ranges bans a /24 in which several single addresses got a rule ban recently.
func (e *evaluator) ranges() {
	st := e.in.Settings
	if st.RangeIPs <= 0 || st.RangeDays <= 0 {
		return
	}
	since := e.in.Now - int64(st.RangeDays)*86400
	groups := map[netip.Prefix]map[netip.Addr]bool{}
	var order []netip.Prefix
	bans := append([]BanInfo(nil), e.in.Bans...)
	sort.SliceStable(bans, func(i, j int) bool { return bans[i].Created < bans[j].Created })
	for _, b := range bans {
		if b.Source != "rule" || b.Created < since {
			continue
		}
		p, err := ParsePrefix(b.Network)
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
			continue
		}
		g := netip.PrefixFrom(p.Addr(), 24).Masked()
		if b.Created <= e.pardonedWhole(g) {
			continue
		}
		if groups[g] == nil {
			groups[g] = map[netip.Addr]bool{}
			order = append(order, g)
		}
		groups[g][p.Addr()] = true
	}
	for _, g := range order {
		if n := len(groups[g]); n >= st.RangeIPs {
			e.add(g, "range", fmt.Sprintf("%d banned addresses in this /24 within %d days", n, st.RangeDays), nil)
		}
	}
}
