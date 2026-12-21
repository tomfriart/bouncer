// Package detect turns stored events into ban decisions. It is pure: no I/O,
// everything comes in through Input.
package detect

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"bouncer/event"
	"bouncer/readers"
)

// Threshold: Count events within Minutes. Count 0 switches the rule off.
type Threshold struct {
	Count   int `json:"count"`
	Minutes int `json:"minutes"`
}

// Burst is a count within seconds: refused web requests fired at once.
type Burst struct {
	Count   int `json:"count"`
	Seconds int `json:"seconds"`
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
	Escalate bool `json:"escalate"`
	// Triage: "off", "trial" or "on" (see package triage); "": trial. Only
	// with Engine "rules".
	Triage string `json:"triage"`
	// Engine: who decides. "new" (the default, 0.23): the new engine, the old
	// rules watching beside it; "rules": the rules, the new engine watching.
	Engine string `json:"engine"`
	// BotSigns: how much bot signs weigh in the new engine: less, normal or more.
	BotSigns string `json:"botSigns"`
	// NoUpdateCheck: don't ask GitHub once a day for a newer release
	NoUpdateCheck bool `json:"noUpdateCheck"`
	FirstDays     int  `json:"firstDays"`
	SecondDays    int  `json:"secondDays"`
	// HomeFirstDays, HomeSecondDays: the same for home and mobile networks (and
	// ranges), whose addresses change hands: never for good
	HomeFirstDays  int      `json:"homeFirstDays"`
	HomeSecondDays int      `json:"homeSecondDays"`
	ProbePaths     []string `json:"probePaths"`
	WebIgnore      []string `json:"webIgnore"`

	// 0.2 rules
	Trap      Threshold `json:"trap"`      // connections to trap ports (scan events)
	TrapPorts []string  `json:"trapPorts"` // "23/tcp", "8000-8010/tcp"
	NoHost    Threshold `json:"nohost"`    // requests for sites this server doesn't have
	// OwnDomains: unknown names under these count at NoHostOwn, a higher bar
	// (mail servers ask for mta-sts.<domain>, phones for autodiscover.<domain>)
	OwnDomains []string  `json:"ownDomains"`
	NoHostOwn  Threshold `json:"nohostOwn"`
	CatchAll   []string  `json:"catchAll"`  // Traefik router names that mean "no site matched"
	TrapName   Threshold `json:"trapName"`  // requests for trap names
	Burst      Burst     `json:"burst"`     // refused web requests within seconds
	TrapNames  []string  `json:"trapNames"` // host names nobody has a reason to ask for; "*.x" covers every name under x
	LearnAuto  bool      `json:"learnAuto"` // add suggested probe patterns by themselves
	Exploit    Threshold `json:"exploit"`
	Exploits   []string  `json:"exploits"`
	Agent      Threshold `json:"agent"`
	Agents     []string  `json:"agents"`
	SSHUser    Threshold `json:"sshUser"` // logins as user names that don't exist and are in SSHUsers
	SSHUsers   []string  `json:"sshUsers"`
	Multi      Threshold `json:"multi"`     // Count different kinds of attack
	WebCodes   []int     `json:"webCodes"`  // statuses counted as refused web requests
	ScanRate   int       `json:"scanRate"`  // scan log limit per source, per minute
	ScanBurst  int       `json:"scanBurst"` // and its burst
	Protect    []string  `json:"protect"`   // extra protected addresses, networks and host names
	Countries  []string  `json:"countries"` // ISO codes whose new connections are dropped
	// CountryMode: "block" drops the Countries; "allow" drops everything else
	CountryMode string `json:"countryMode"`
	// RulesOff: rules switched off, by their setting name (RuleKeys); their
	// numbers are kept for when they are switched on again
	RulesOff []string `json:"rulesOff"`
	// RulesWatch: rules in Watch: what they would ban is listed, not banned
	RulesWatch []string `json:"rulesWatch"`
}

// RuleKeys: the rules that can be switched off, by setting name
var RuleKeys = []string{"scanPorts", "scanEvents", "trap", "ssh", "sshUser", "probe", "exploit", "agent", "nohost", "nohostOwn",
	"web", "login", "multi", "range", "trapName", "burst", "stray"}

// Watching reports whether the rule with this setting name is in Watch.
func (s Settings) Watching(key string) bool { return slices.Contains(s.RulesWatch, key) }

// Off reports whether the rule with this setting name is switched off.
func (s Settings) Off(key string) bool {
	for _, k := range s.RulesOff {
		if k == key {
			return true
		}
	}
	return false
}

var DefaultTrapPorts = []string{"23/tcp", "2323/tcp", "135/tcp", "139/tcp", "445/tcp", "1433/tcp", "3306/tcp", "3389/tcp",
	"5432/tcp", "5900/tcp", "6379/tcp", "9200/tcp", "11211/tcp", "27017/tcp", "2375/tcp", "2376/tcp"}

var DefaultSSHUsers = []string{"admin", "test", "ubnt", "oracle", "guest", "pi", "support", "user", "ftpuser", "postgres"}

var DefaultSettings = Settings{DryRun: true,
	ScanPorts: Threshold{5, 10}, ScanEvents: Threshold{30, 60}, SSH: Threshold{5, 10}, Probe: Threshold{1, 60},
	Web: Threshold{40, 10}, Login: Threshold{10, 15}, RangeIPs: 5, RangeDays: 30,
	Escalate: true, FirstDays: 30, SecondDays: 365, HomeFirstDays: 3, HomeSecondDays: 30,
	ProbePaths: readers.DefaultProbePaths, WebIgnore: readers.DefaultIgnore,
	Trap: Threshold{1, 60}, TrapPorts: DefaultTrapPorts, NoHost: Threshold{2, 60}, CatchAll: []string{}, OwnDomains: []string{}, NoHostOwn: Threshold{10, 10},
	Exploit: Threshold{1, 60}, Exploits: readers.DefaultExploits, Agent: Threshold{1, 60}, Agents: readers.DefaultAgents,
	SSHUser: Threshold{1, 60}, SSHUsers: DefaultSSHUsers, Multi: Threshold{2, 60}, TrapName: Threshold{1, 60}, TrapNames: []string{}, Burst: Burst{10, 2},
	WebCodes: readers.DefaultCodes, ScanRate: 10, ScanBurst: 20, Protect: []string{}, Countries: []string{}, CountryMode: "block", RulesOff: []string{}, Engine: EngineNew}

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
	Pardoned bool   // the owner lifted it (or said it was wrong): not a served ban
}

type Input struct {
	Now      int64
	Events   []Stored // at least the longest window
	Bans     []BanInfo
	Allow    []string
	Settings Settings
	// IsOpen says whether a port is a service port now (connections to it are
	// never trap hits); nil: none is
	IsOpen func(proto string, port uint16) bool
	// Seen is when Traefik last served a name with a route of its own (one of
	// the owner's sites), 0 for a name it didn't lately; nil: none
	Seen func(host string) int64
	// Served is how many requests a site answered for an address group (see
	// keyOf) from from to to, inclusive; nil: none known
	Served func(k netip.Prefix, from, to int64) int
	// Hosting says whether a /24 belongs to a hosting provider: only those get a
	// range ban (many people can share a home ISP's range); nil: any /24
	Hosting func(p netip.Prefix) bool
	// UsedPath says whether sites answered a path for other visitors (the site
	// has it); a probe for one doesn't count, unless it is a hidden file; nil: none
	UsedPath func(path, ip string) bool
	// Regular says whether an address group is a regular visitor of the sites,
	// and why: those aren't banned by the uncertain rules (UncertainRules); nil: none
	Regular func(k netip.Prefix) (string, bool)
	// Judge, when set, decides about an uncertain rule's address instead of
	// Regular (Triage): count is what the rule saw, need its count
	Judge func(k netip.Prefix, rule string, count, need int) Judgement
}

// Judgement is Triage's answer: Verdict "bot", "person" or "unsure".
type Judgement struct {
	Verdict, Why string
	Short        bool   // a judgement call: the short ban lengths
	Signs        string // the signs both ways, as JSON
}

// UncertainRules can be set off by a real person by mistake: refused requests,
// failed logins, unknown names, several kinds. A regular visitor isn't banned
// by them. The others show a scanner.
var UncertainRules = map[string]bool{"web": true, "burst": true, "login": true, "nohost": true, "owndomain": true, "multi": true}

// RoutingPause: how long the unknown-name rules wait after a known site last
// found no route
const RoutingPause = 15 * 60

// Seen is when a requested name was last served as a site, 0 for never.
func Seen(seen func(string) int64, host string) int64 {
	if seen == nil {
		return 0
	}
	return seen(readers.SiteName(host))
}

// RoutingDown is when a site last found no route within RoutingPause, 0 when
// routing is fine. Then Traefik is without its routes (Pangolin restarting) and
// every visitor looks like someone guessing names. It takes misses from at
// least 2 addresses, for a site served in the day before the miss and not
// since: one address, a deleted site or a site that answers again can't pause
// the rules.
func RoutingDown(evs []Stored, seen func(string) int64, now int64) int64 {
	var last int64
	ips := map[string]bool{}
	for _, ev := range evs {
		if ev.Kind != event.NoHost || ev.Time < now-RoutingPause {
			continue
		}
		if t := Seen(seen, ev.Detail); t > 0 && t < ev.Time && t >= ev.Time-86400 {
			ips[ev.IP] = true
			last = max(last, ev.Time)
		}
	}
	if len(ips) < 2 {
		return 0
	}
	return last
}

type Decision struct {
	Time        int64   `json:"time"`
	Network     string  `json:"network"`
	Rule        string  `json:"rule"`
	Reason      string  `json:"reason"`
	EvidenceIDs []int64 `json:"evidence"`
	// Protected: why the network can't be banned, when the rule would ban it
	Protected string `json:"protected,omitempty"`
	// Review: why Triage couldn't tell; the owner decides, nothing is banned
	Review string `json:"review,omitempty"`
	// Verdict: Triage's, when it was asked; Signs its signs as JSON
	Verdict string `json:"verdict,omitempty"`
	Signs   string `json:"-"`
	// Short: Triage judged it a bot by its signs: the short ban lengths
	Short bool `json:"short,omitempty"`
	// Setting: the rule's setting name (RuleKeys), for its mode
	Setting string `json:"-"`
}

type pardon struct {
	pfx netip.Prefix
	at  int64
}

type evaluator struct {
	in      Input
	active  []netip.Prefix
	pardons []pardon
	decided []netip.Prefix        // decisions that ban: nothing inside them is decided again
	noted   map[netip.Prefix]bool // spared or sent to review: noted once, other rules still run
	out     []Decision
	scores  *[]Score // Scores: what each rule sees in its window now, instead of decisions
}

// Key is the group the rules count an address in: IPv4 alone, IPv6 by its /64.
func Key(a netip.Addr) netip.Prefix { return keyOf(a) }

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

func (e *evaluator) add(p netip.Prefix, rule, setting, reason string, ev []Stored, count, need int) {
	if covers(e.active, p) || covers(e.decided, p) {
		return
	}
	ids := make([]int64, len(ev))
	for i, x := range ev {
		ids[i] = x.ID
	}
	why, _ := Protected(p.String(), e.in.Allow)
	d := Decision{Time: e.in.Now, Network: p.String(), Rule: rule, Setting: setting, Reason: reason, EvidenceIDs: ids}
	switch {
	case why != "" || !UncertainRules[rule]:
	case e.in.Judge != nil:
		j := e.in.Judge(p, rule, count, need)
		d.Verdict, d.Signs = j.Verdict, j.Signs
		switch j.Verdict {
		case "person":
			why = j.Why
		case "bot":
			d.Reason += "; " + j.Why
			d.Short = j.Short
		default:
			d.Review = j.Why
		}
	case e.in.Regular != nil:
		if r, ok := e.in.Regular(p); ok {
			why = r
		}
	}
	d.Protected = why
	if why == "" && d.Review == "" {
		e.decided = append(e.decided, p)
	} else if e.noted[p] { // already noted: a certain rule may still ban it
		return
	} else {
		if e.noted == nil {
			e.noted = map[netip.Prefix]bool{}
		}
		e.noted[p] = true
	}
	e.out = append(e.out, d)
}

// Evaluate returns decisions for networks that are not banned yet; those it
// would ban but may not carry Protected.
func Evaluate(in Input) []Decision { return evaluate(in, nil) }

// Scores returns, for every address group not banned yet, what each rule
// counts in its window ending now (the new engine's evidence). Ranges count
// as reached.
func Scores(in Input) []Score {
	out := []Score{}
	evaluate(in, &out)
	return out
}

func evaluate(in Input, scores *[]Score) []Decision {
	e := &evaluator{in: in, scores: scores}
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
	if scores != nil { // a range reached is reached
		for _, d := range e.out {
			*scores = append(*scores, Score{Network: d.Network, Rule: d.Rule, Setting: d.Setting, Count: st.RangeIPs, Need: st.RangeIPs, Reason: d.Reason})
		}
		e.out = nil
	}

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
		evs          func(k netip.Prefix) []Stored
		th           Threshold
		key          func(Stored) string // nil: count events; else count distinct keys
		both         bool                // reason takes events and distinct keys
		// accept, when set, must also hold for the stretch found
		accept  func(k netip.Prefix, w []Stored, win int64) bool
		setting string // its name in Settings, to switch it off
	}
	of := func(kind event.Kind) func(netip.Prefix) []Stored {
		return func(k netip.Prefix) []Stored { return byKind[kind][k] }
	}
	detail := func(s Stored) string { return s.Detail }
	kindKey := func(s Stored) string { return string(s.Kind) }
	traps := trapPorts(st.TrapPorts)
	unused := map[string]bool{}
	for _, u := range st.SSHUsers {
		unused[strings.ToLower(strings.TrimSpace(u))] = true
	}
	filter := func(kind event.Kind, keep func(Stored) bool) func(netip.Prefix) []Stored {
		return func(k netip.Prefix) []Stored {
			var out []Stored
			for _, ev := range byKind[kind][k] {
				if keep(ev) {
					out = append(out, ev)
				}
			}
			return out
		}
	}
	isTrap := func(ev Stored) bool {
		proto, port, ok := scanPort(ev.Detail)
		if !ok || (in.IsOpen != nil && in.IsOpen(proto, port)) {
			return false
		}
		for _, t := range traps {
			if t.proto == proto && port >= t.from && port <= t.to {
				return true
			}
		}
		return false
	}
	// a probe for a path the sites answer for others is the site's own, but a
	// hidden file (/.env, /.git) never is
	isProbe := func(ev Stored) bool {
		return in.UsedPath == nil || hiddenFile(ev.Detail) || !in.UsedPath(ev.Detail, ev.IP)
	}
	isUnused := func(ev Stored) bool {
		u, ok := strings.CutPrefix(ev.Detail, "invalid user ")
		return ok && unused[strings.ToLower(u)]
	}
	multiKinds := []event.Kind{event.Scan, event.SSH, event.Probe, event.Exploit, event.Agent, event.NoHost}
	// a known site is never an unknown name; while routing is down no name is
	down := RoutingDown(in.Events, in.Seen, in.Now) != 0
	unknown := func(s Stored) bool { return !down && Seen(in.Seen, s.Detail) == 0 }
	isOwn := func(s Stored) bool { return unknown(s) && ownDomain(s.Detail, st.OwnDomains) }
	notOwn := func(s Stored) bool { return unknown(s) && !ownDomain(s.Detail, st.OwnDomains) }
	multi := func(k netip.Prefix) []Stored {
		var out []Stored
		for _, kind := range multiKinds {
			for _, s := range byKind[kind][k] {
				if kind != event.NoHost || notOwn(s) { // own names: not a kind of attack by themselves
					out = append(out, s)
				}
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Time != out[j].Time {
				return out[i].Time < out[j].Time
			}
			return out[i].ID < out[j].ID
		})
		return out
	}
	// refused web requests of any kind, for the burst rule; unknown names
	// only while routing works
	refused := func(k netip.Prefix) []Stored {
		var out []Stored
		for _, kind := range []event.Kind{event.Web, event.Probe, event.Exploit, event.Agent, event.NoHost, event.TrapName} {
			for _, s := range byKind[kind][k] {
				if kind != event.NoHost || unknown(s) {
					out = append(out, s)
				}
			}
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Time != out[j].Time {
				return out[i].Time < out[j].Time
			}
			return out[i].ID < out[j].ID
		})
		return out
	}
	rules := []rule{
		{"scan", "%d connections to %d closed ports within %d minutes", of(event.Scan), st.ScanPorts, detail, true, nil, "scanPorts"},
		{"scan", "%d connections to closed ports within %d minutes", of(event.Scan), st.ScanEvents, nil, false, nil, "scanEvents"},
		{"ssh", "%d failed SSH logins within %d minutes", of(event.SSH), st.SSH, nil, false, nil, "ssh"},
		{"probe", "%d probes for known weak spots within %d minutes", filter(event.Probe, isProbe), st.Probe, nil, false, nil, "probe"},
		{"web", "%d refused web requests within %d minutes", of(event.Web), st.Web, nil, false, mostlyRefused(in.Served), "web"},
		{"login", "%d failed logins within %d minutes", of(event.Login), st.Login, nil, false, nil, "login"},
		{"trap", "%d connections to trap ports within %d minutes", filter(event.Scan, isTrap), st.Trap, nil, false, nil, "trap"},
		{"nohost", "%d requests for sites this server doesn't have within %d minutes", filter(event.NoHost, notOwn), st.NoHost, nil, false, nil, "nohost"},
		{"owndomain", "%d requests for unknown names under your domains within %d minutes", filter(event.NoHost, isOwn), st.NoHostOwn, nil, false, nil, "nohostOwn"},
		{"exploit", "%d requests with exploit strings within %d minutes", of(event.Exploit), st.Exploit, nil, false, nil, "exploit"},
		{"agent", "%d requests from scanner tools within %d minutes", of(event.Agent), st.Agent, nil, false, nil, "agent"},
		{"sshuser", "%d logins as unused user names within %d minutes", filter(event.SSH, isUnused), st.SSHUser, nil, false, nil, "sshUser"},
		{"multi", "%d different kinds of attack within %d minutes", multi, st.Multi, kindKey, false, nil, "multi"},
		{"trapname", "%d requests for a trap name within %d minutes", of(event.TrapName), st.TrapName, nil, false, nil, "trapName"},
	}
	for _, k := range keys {
		for _, r := range rules {
			if r.th.Count <= 0 || r.th.Minutes <= 0 || st.Off(r.setting) {
				continue
			}
			if scores != nil {
				var accept func([]Stored) bool
				win := int64(r.th.Minutes) * 60
				if r.accept != nil {
					accept = func(w []Stored) bool { return r.accept(k, w, win) }
				}
				e.score(k, r.name, r.setting, r.evs(k), win, r.th.Count, r.key, accept, func(w []Stored, n int) string { return ruleReason(r.name, r.format, r.both, r.th.Minutes, w, n) })
				continue
			}
			var accept func([]Stored) bool
			if r.accept != nil {
				win := int64(r.th.Minutes) * 60
				accept = func(w []Stored) bool { return r.accept(k, w, win) }
			}
			w, n := window(r.evs(k), int64(r.th.Minutes)*60, r.th.Count, r.key, accept)
			if w == nil {
				continue
			}
			e.add(k, r.name, r.setting, ruleReason(r.name, r.format, r.both, r.th.Minutes, w, n), w, max(n, countSince(r.evs(k), in.Now-int64(r.th.Minutes)*60, r.key)), r.th.Count)
		}
		if b := st.Burst; b.Count > 0 && b.Seconds > 0 && !st.Off("burst") {
			win := int64(b.Seconds)
			accept := func(w []Stored) bool { return refusedOver(in.Served, 2)(k, w, win) } // a page with missing images loads others too
			if scores != nil {
				e.score(k, "burst", "burst", refused(k), win, b.Count, nil, accept, func(_ []Stored, n int) string {
					return singular(fmt.Sprintf("%d refused web requests within %d seconds", n, b.Seconds))
				})
				continue
			}
			if w, n := window(refused(k), win, b.Count, nil, accept); w != nil {
				e.add(k, "burst", "burst", singular(fmt.Sprintf("%d refused web requests within %d seconds", n, b.Seconds)), w, max(n, countSince(refused(k), in.Now-win, nil)), b.Count)
			}
		}
	}
	return e.out
}

// ruleReason is a rule's sentence for a window and its count.
func ruleReason(name, format string, both bool, minutes int, w []Stored, n int) string {
	var s string
	if both {
		s = fmt.Sprintf(format, len(w), n, minutes)
	} else {
		s = fmt.Sprintf(format, n, minutes)
	}
	s = singular(s)
	if name == "trapname" { // the names asked for, once each
		var names []string
		for _, ev := range w {
			if !slices.Contains(names, ev.Detail) {
				names = append(names, ev.Detail)
			}
		}
		s += ": " + strings.Join(names, ", ")
	}
	if name == "multi" { // the kinds, in the order they came
		var kinds []string
		for _, ev := range w {
			if k := kindNames[ev.Kind]; k != "" && !slices.Contains(kinds, k) {
				kinds = append(kinds, k)
			}
		}
		s += ": " + strings.Join(kinds, ", ")
	}
	return s
}

// kindNames say the kinds multi counts in a reason.
var kindNames = map[event.Kind]string{event.Scan: "port scans", event.SSH: "SSH password guessing", event.Probe: "probes",
	event.Exploit: "exploit strings", event.Agent: "scanner tools", event.NoHost: "unknown site names"}

type portRange struct {
	proto    string
	from, to uint16
}

// trapPorts reads "23/tcp" and "8000-8010/tcp"; entries it can't read are skipped
// (the settings check refuses them before they get here).
func trapPorts(list []string) []portRange {
	var out []portRange
	for _, s := range list {
		num, proto, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), "/")
		if !ok || (proto != "tcp" && proto != "udp") {
			continue
		}
		a, b, isRange := strings.Cut(num, "-")
		if !isRange {
			b = a
		}
		from, err1 := strconv.ParseUint(a, 10, 16)
		to, err2 := strconv.ParseUint(b, 10, 16)
		if err1 != nil || err2 != nil || from == 0 || to < from {
			continue
		}
		out = append(out, portRange{proto, uint16(from), uint16(to)})
	}
	return out
}

// scanPort reads a scan event's detail, "tcp/23".
func scanPort(d string) (string, uint16, bool) {
	proto, num, ok := strings.Cut(d, "/")
	if !ok {
		return "", 0, false
	}
	n, err := strconv.ParseUint(num, 10, 16)
	if err != nil {
		return "", 0, false
	}
	return proto, uint16(n), true
}

// window finds the first stretch shorter than win holding count events (with
// key: count different keys) for which accept (when set) holds, and returns it
// with the number counted.
func window(evs []Stored, win int64, count int, key func(Stored) string, accept func([]Stored) bool) ([]Stored, int) {
	if len(evs) < count {
		return nil, 0
	}
	if key == nil {
		seen := 0
		for i, j := 0, 0; j < len(evs); j++ {
			seen++
			for evs[j].Time-evs[i].Time >= win {
				seen--
				i++
			}
			if seen >= count && (accept == nil || accept(evs[i:j+1])) {
				return evs[i : j+1], seen
			}
		}
		return nil, 0
	}
	seen := map[string]int{}
	for i, j := 0, 0; j < len(evs); j++ {
		seen[key(evs[j])]++
		for evs[j].Time-evs[i].Time >= win {
			if seen[key(evs[i])]--; seen[key(evs[i])] == 0 {
				delete(seen, key(evs[i]))
			}
			i++
		}
		if len(seen) >= count && (accept == nil || accept(evs[i:j+1])) {
			return evs[i : j+1], len(seen)
		}
	}
	return nil, 0
}

// ranges bans a /24 in which several single addresses got a rule ban recently.
func (e *evaluator) ranges() {
	st := e.in.Settings
	if st.RangeIPs <= 0 || st.RangeDays <= 0 || st.Off("range") {
		return
	}
	since := e.in.Now - int64(st.RangeDays)*86400
	groups := map[netip.Prefix]map[netip.Addr]bool{}
	var order []netip.Prefix
	bans := append([]BanInfo(nil), e.in.Bans...)
	sort.SliceStable(bans, func(i, j int) bool { return bans[i].Created < bans[j].Created })
	for _, b := range bans {
		if b.Source != "rule" || b.Created < since || b.Pardoned {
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
		if e.in.Hosting != nil && !e.in.Hosting(g) {
			continue
		}
		if n := len(groups[g]); n >= st.RangeIPs {
			e.add(g, "range", "range", fmt.Sprintf("%d banned addresses in this /24 within %d days", n, st.RangeDays), nil, n, st.RangeIPs)
		}
	}
}

var (
	reOne     = regexp.MustCompile(`(^|\s)1 (connections|requests|probes|closed ports|failed SSH logins|refused web requests|failed logins|logins as unused user names)\b`)
	singulars = map[string]string{"connections": "connection", "requests": "request", "probes": "probe", "closed ports": "closed port",
		"failed SSH logins": "failed SSH login", "refused web requests": "refused web request",
		"failed logins": "failed login", "logins as unused user names": "login as an unused user name"}
)

// singular fixes "1 connections" in a reason.
func singular(s string) string {
	return reOne.ReplaceAllStringFunc(s, func(m string) string {
		sub := reOne.FindStringSubmatch(m)
		return sub[1] + "1 " + singulars[sub[2]]
	})
}

// ownDomain reports whether host (maybe with a port) is one of domains or a name
// under one of them.
func ownDomain(host string, domains []string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" {
		return false
	}
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}

// mostlyRefused: refused requests ban only when they outnumber the requests a
// site answered for the same address in the same stretch. Someone using a site
// (a Plex TV asking for something it may not have) gets the odd 404 among many
// answers; a scanner gets almost nothing but refusals.
func mostlyRefused(served func(netip.Prefix, int64, int64) int) func(netip.Prefix, []Stored, int64) bool {
	return refusedOver(served, 1)
}

// refusedOver: the refused requests are more than times the answered ones of
// the address in the same stretch.
func refusedOver(served func(netip.Prefix, int64, int64) int, times int) func(netip.Prefix, []Stored, int64) bool {
	return func(k netip.Prefix, w []Stored, win int64) bool {
		if served == nil {
			return true
		}
		last := w[len(w)-1].Time
		return len(w) > times*served(k, last-win+1, last)
	}
}

// hiddenFile says whether a path names a hidden file or folder (/.env,
// /x/.git/config), never something a site serves to visitors.
// /.well-known/ is the exception: it is meant to be served.
func hiddenFile(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." && part != ".well-known" {
			return true
		}
	}
	return false
}

// countSince counts events from a time on.
// countSince counts events since a time; with key, the distinct keys (as the rule counts).
func countSince(evs []Stored, since int64, key func(Stored) string) int {
	n, seen := 0, map[string]bool{}
	for _, e := range evs {
		if e.Time < since {
			continue
		}
		if key == nil {
			n++
		} else if k := key(e); !seen[k] {
			seen[k] = true
			n++
		}
	}
	return n
}

// The engines (Settings.Engine).
const (
	EngineNew   = "new"
	EngineRules = "rules"
)

// RulesDecide: the old rules decide, the new engine watches.
func (s Settings) RulesDecide() bool { return s.Engine == EngineRules }
