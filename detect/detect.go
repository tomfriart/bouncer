// Package detect turns stored events into ban decisions. It is pure: no I/O,
// everything comes in through Input.
package detect

import (
	"fmt"
	"net"
	"net/netip"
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
	WAF        Threshold `json:"waf"` // requests CrowdSec's web firewall blocked
	RangeIPs   int       `json:"rangeIPs"`
	RangeDays  int       `json:"rangeDays"`
	// Escalate: bans on hard proof last FirstDays, then SecondDays when the address comes back, then for good
	Escalate bool `json:"escalate"`
	// Triage: ignored since 0.26 (the engine always weighs people and bots);
	// kept so older settings still load.
	Triage string `json:"triage"`
	// Engine: "new", the only one left since 0.26.
	Engine string `json:"engine"`
	// BotSigns: how much bot signs weigh in the new engine: less, normal or more.
	BotSigns string `json:"botSigns"`
	// NoUpdateCheck: don't ask GitHub once a day for a newer release
	NoUpdateCheck bool `json:"noUpdateCheck"`
	FirstDays     int  `json:"firstDays"`
	SecondDays    int  `json:"secondDays"`
	// HomeFirstDays, HomeSecondDays: the same for home and mobile networks (and
	// ranges), whose addresses change hands: never for good
	HomeFirstDays  int `json:"homeFirstDays"`
	HomeSecondDays int `json:"homeSecondDays"`
	// UnsureMinutes: how long a ban on uncertain evidence lasts, the first time,
	// the second and so on; the last for every time after
	UnsureMinutes []int `json:"unsureMinutes"`
	// LearnLimits: adjust the counts of the rules that add up every night
	LearnLimits bool     `json:"learnLimits"`
	ProbePaths  []string `json:"probePaths"`
	WebIgnore   []string `json:"webIgnore"`

	// 0.2 rules
	Trap      Threshold `json:"trap"`      // connections to trap ports (scan events)
	TrapPorts []string  `json:"trapPorts"` // "23/tcp", "8000-8010/tcp"
	NoHost    Threshold `json:"nohost"`    // different requests for names this server doesn't have
	// OwnDomains: unknown names under these count at NoHostOwn, a higher bar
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
	"web", "login", "range", "trapName", "burst", "stray", "waf"}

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

// DefaultUnsureMinutes: 1, 5 and 10 minutes, 1, 3 and 30 days.
var DefaultUnsureMinutes = []int{1, 5, 10, 1440, 3 * 1440, 30 * 1440}

var DefaultSettings = Settings{DryRun: true,
	ScanPorts: Threshold{5, 10}, ScanEvents: Threshold{30, 60}, SSH: Threshold{5, 10}, Probe: Threshold{1, 60},
	Web: Threshold{40, 10}, Login: Threshold{10, 15}, WAF: Threshold{3, 60}, RangeIPs: 5, RangeDays: 30,
	Escalate: true, FirstDays: 30, SecondDays: 365, HomeFirstDays: 3, HomeSecondDays: 30,
	UnsureMinutes: DefaultUnsureMinutes, LearnLimits: true,
	ProbePaths: readers.DefaultProbePaths, WebIgnore: readers.DefaultIgnore,
	Trap: Threshold{1, 60}, TrapPorts: DefaultTrapPorts, NoHost: Threshold{2, 60}, CatchAll: []string{}, OwnDomains: []string{}, NoHostOwn: Threshold{10, 10},
	Exploit: Threshold{1, 60}, Exploits: readers.DefaultExploits, Agent: Threshold{1, 60}, Agents: readers.DefaultAgents,
	SSHUser: Threshold{1, 60}, SSHUsers: DefaultSSHUsers, TrapName: Threshold{1, 60}, TrapNames: []string{}, Burst: Burst{10, 2},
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
	// Unsure: it rests on counts, and you didn't choose its end. Hard proof
	// doesn't wait for it to end, and isn't forgotten when it does. Not for a
	// pardoned one.
	Unsure bool
	Brief  bool // shorter than a day: it doesn't count towards a range
}

type Input struct {
	Now      int64
	Events   []Stored // at least the longest window
	Day      []Stored // the last day's requests for unknown names, for the slow ones under OwnDomains; nil: they aren't counted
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
	// ServedPage says whether a site answered a page before (host and page as an
	// event keeps them): being refused it now counts for nothing, unless it is a
	// hidden file; nil: none
	ServedPage func(host, page string) bool
	// Normal says whether a request is on the "Normal here" list: people here
	// make it, and it counts for nothing; nil: none
	Normal func(Asked) bool
	// Most is the most a known person here did, per setting name, as far as
	// known: the reasons say so
	Most map[string]int
}

// usual: a request the sites answered before, or people here make: nothing odd.
func (in Input) usual(s Stored) bool {
	if HiddenFile(s.Page) {
		return false
	}
	return in.ServedPage != nil && in.ServedPage(s.Host, s.Page) || in.Normal != nil && in.Normal(AskedFor(s.Event))
}

// Refused: a page a site refused, and that neither browsers nor people here ask
// for by themselves.
func (in Input) Refused(s Stored) bool {
	p := AskedFor(s.Event).Page
	return p != "/" && !PageFile(p) && !in.usual(s)
}

// Odd: a request the rules that add up count.
func (in Input) Odd(s Stored) bool {
	return s.Kind == event.Web && in.Refused(s) || s.Kind == event.NoHost && in.Unknown(s)
}

// Unknown: a request for a name no site here has, and that nobody asks for by
// itself (a known site finds no route while Traefik is without its routes).
func (in Input) Unknown(s Stored) bool {
	a := AskedFor(s.Event)
	mail := OwnDomain(s.Detail, in.Settings.OwnDomains) && MailName(a.Host) && MailPage(a.Page)
	return Seen(in.Seen, s.Detail) == 0 && !mail && !in.usual(s)
}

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
	Weighed string `json:"-"` // how the engine weighed it, for the ban (engine.Weighing as JSON)
	// Wait: until the owner decides, each new try gets a short ban
	Wait bool `json:"wait,omitempty"`
	// Certain: it rests on hard proof, not on a count that adds up
	Certain bool `json:"certain,omitempty"`
	// Step: which of the lengths for uncertain evidence its ban got (0: hard
	// proof); Secs: how long the ban was to last (0: for good, or not known)
	Step int   `json:"step,omitempty"`
	Secs int64 `json:"secs,omitempty"`
	// Setting: the rule's setting name (RuleKeys), for its mode
	Setting string `json:"-"`
}

type pardon struct {
	pfx    netip.Prefix
	at     int64
	unsure bool // the end of a ban on counts: hard proof from before it stands
}

type evaluator struct {
	in      Input
	active  []netip.Prefix // of any ban
	proven  []netip.Prefix // of those that don't rest on counts
	pardons []pardon
	scores  *[]Score // what each rule sees in its window now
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

// pardonedAt returns the latest end of an inactive ban overlapping p; proof is
// the same for hard proof, which the end of a ban on counts doesn't wipe.
func (e *evaluator) pardonedAt(p netip.Prefix) (at, proof int64) {
	for _, x := range e.pardons {
		if !x.pfx.Overlaps(p) {
			continue
		}
		at = max(at, x.at)
		if !x.unsure {
			proof = max(proof, x.at)
		}
	}
	return at, proof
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

// Scores returns, for every address group not banned yet, what each rule
// counts in its window ending now (the new engine's evidence). Ranges count
// as reached.
func Scores(in Input) []Score {
	out := []Score{}
	evaluate(in, &out)
	return out
}

func evaluate(in Input, scores *[]Score) {
	e := &evaluator{in: in, scores: scores}
	for _, b := range in.Bans {
		p, err := ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		if b.Active {
			e.active = append(e.active, p)
			if !b.Unsure {
				e.proven = append(e.proven, p)
			}
		} else if b.Unbanned != nil {
			e.pardons = append(e.pardons, pardon{p, *b.Unbanned, b.Unsure})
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
	tries := sshTries(evs) // before a ban's end cuts a connection in two
	byKind := map[event.Kind]map[netip.Prefix][]Stored{}
	var keys []netip.Prefix
	ended := map[netip.Prefix][2]int64{} // pardonedAt of each address
	// counts says for which address group an event counts, if it does
	counts := func(ev Stored) (netip.Prefix, bool) {
		a, err := netip.ParseAddr(ev.IP)
		if err != nil {
			return netip.Prefix{}, false
		}
		k := keyOf(a)
		end, seen := ended[k]
		if !seen {
			end[0], end[1] = e.pardonedAt(k)
			ended[k] = end
			keys = append(keys, k)
		}
		return k, ev.Time > end[1]
	}
	for _, ev := range evs {
		k, ok := counts(ev)
		if !ok {
			continue
		}
		if byKind[ev.Kind] == nil {
			byKind[ev.Kind] = map[netip.Prefix][]Stored{}
		}
		byKind[ev.Kind][k] = append(byKind[ev.Kind][k], ev)
	}
	for k, blocked := range byKind[event.WAF] { // Traefik logged the same requests: they count once, as the stronger
		for _, kind := range []event.Kind{event.Web, event.NoHost} {
			if evs := byKind[kind][k]; len(evs) > 0 && !st.Off("waf") && st.WAF.Count > 0 {
				byKind[kind][k] = notIn(evs, blocked)
			}
		}
	}
	slow := map[netip.Prefix][]Stored{} // of a whole day, where that is longer than the rule's window
	dayNeed := DayCount(st)
	if dayNeed > 0 {
		for _, ev := range in.Day {
			if ev.Kind != event.NoHost || !OwnDomain(ev.Detail, st.OwnDomains) {
				continue
			}
			if k, ok := counts(ev); ok {
				slow[k] = append(slow[k], ev)
			}
		}
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Addr().Less(keys[j].Addr()) })

	type rule struct {
		name    string
		setting string // its name in Settings, to switch it off
		th      Threshold
		evs     func(k netip.Prefix) []Stored
		key     func(Stored) string            // nil: every event counts; else the different keys do
		say     func(w []Stored, n int) string // the reason, up to "within"
		more    func(w []Stored) string        // and what comes after it; nil: nothing
		accept  func(served, n int) bool       // must also hold, for the answers in the same stretch; nil: none
	}
	of := func(kind event.Kind) func(netip.Prefix) []Stored {
		return func(k netip.Prefix) []Stored { return byKind[kind][k] }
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
	detail := func(s Stored) string { return s.Detail }
	traps := trapPorts(st.TrapPorts)
	unused := map[string]bool{}
	for _, u := range st.SSHUsers {
		unused[strings.ToLower(strings.TrimSpace(u))] = true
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
		return in.UsedPath == nil || HiddenFile(readers.PlainPath(ev.Detail)) || !in.UsedPath(ev.Detail, ev.IP)
	}
	tried := func(s Stored) bool { return tries[s.ID] != "" }
	try := func(s Stored) string { return tries[s.ID] }
	isUnused := func(ev Stored) bool {
		u, ok := strings.CutPrefix(ev.Detail, "invalid user ")
		return ok && unused[strings.ToLower(u)] && tried(ev)
	}
	// while routing is down no name is unknown
	down := RoutingDown(in.Events, in.Seen, in.Now) != 0
	isOwn := func(s Stored) bool { return OwnDomain(s.Detail, st.OwnDomains) }
	unknown := func(s Stored) bool { return !down && in.Unknown(s) }
	asked := func(s Stored) string { a := AskedFor(s.Event); return a.Host + " " + a.Page }
	page := func(s Stored) string { return AskedFor(s.Event).Page } // whichever site: a monitor asks them all the same
	// refused web requests of any kind, for the burst rule
	refused := func(k netip.Prefix) []Stored {
		var out []Stored
		for _, kind := range []event.Kind{event.Web, event.Probe, event.Exploit, event.Agent, event.NoHost, event.TrapName} {
			for _, s := range byKind[kind][k] {
				if kind == event.Web && !in.Refused(s) || kind == event.NoHost && !unknown(s) || kind == event.Probe && !isProbe(s) {
					continue
				}
				out = append(out, s)
			}
		}
		return out
	}
	plain := func(one, many string) func([]Stored, int) string {
		return func(_ []Stored, n int) string { return number(n, one, many) }
	}
	once := func(one, many string) func([]Stored, int) string {
		return func(_ []Stored, n int) string { return different(n, one, many) }
	}
	rules := []rule{
		{name: "scan", setting: "scanPorts", th: st.ScanPorts, evs: of(event.Scan), key: detail, say: func(w []Stored, n int) string {
			return number(len(w), "connection", "connections") + " to " + number(n, "closed port", "closed ports")
		}},
		{name: "scan", setting: "scanEvents", th: st.ScanEvents, evs: of(event.Scan), say: plain("connection to closed ports", "connections to closed ports")},
		{name: "ssh", setting: "ssh", th: st.SSH, evs: filter(event.SSH, tried), key: try, say: plain("failed SSH login", "failed SSH logins")},
		{name: "probe", setting: "probe", th: st.Probe, evs: filter(event.Probe, isProbe), say: plain("probe for known weak spots", "probes for known weak spots")},
		{name: "web", setting: "web", th: st.Web, evs: filter(event.Web, in.Refused), key: page, say: once("refused page", "refused pages"), accept: moreRefused(1)},
		{name: "login", setting: "login", th: st.Login, evs: of(event.Login), say: plain("failed login", "failed logins")},
		{name: "waf", setting: "waf", th: st.WAF, evs: of(event.WAF), key: page, say: func(_ []Stored, n int) string {
			return different(n, "request", "requests") + " blocked by CrowdSec's web firewall"
		}},
		{name: "trap", setting: "trap", th: st.Trap, evs: filter(event.Scan, isTrap), say: plain("connection to trap ports", "connections to trap ports")},
		{name: "nohost", setting: "nohost", th: st.NoHost, evs: filter(event.NoHost, func(s Stored) bool { return !isOwn(s) && unknown(s) }), key: asked,
			say: func(w []Stored, n int) string { return namesAsked(w, n, "") }},
		{name: "owndomain", setting: "nohostOwn", th: st.NoHostOwn, evs: filter(event.NoHost, func(s Stored) bool { return isOwn(s) && unknown(s) }), key: asked,
			say: func(w []Stored, n int) string { return namesAsked(w, n, " under your domains") }},
		{name: "exploit", setting: "exploit", th: st.Exploit, evs: of(event.Exploit), say: plain("request with exploit strings", "requests with exploit strings")},
		{name: "agent", setting: "agent", th: st.Agent, evs: of(event.Agent), say: plain("request from scanner tools", "requests from scanner tools")},
		{name: "sshuser", setting: "sshUser", th: st.SSHUser, evs: filter(event.SSH, isUnused), key: try, say: plain("login as an unused user name", "logins as unused user names")},
		{name: "trapname", setting: "trapName", th: st.TrapName, evs: of(event.TrapName), say: plain("request for a trap name", "requests for a trap name"), more: trapNames},
	}
	// and how unlike people here that is, once it is known what they do
	unlike := func(setting string, n int) string {
		most, known := in.Most[setting]
		switch {
		case !known || n <= most:
			return ""
		case most == 0:
			return "; no person here ever did that"
		}
		return fmt.Sprintf("; no person here ever did more than %d", most)
	}
	for _, k := range keys {
		if covers(e.proven, k) { // nothing more to find
			continue
		}
		for _, r := range rules {
			if r.th.Count <= 0 || r.th.Minutes <= 0 || st.Off(r.setting) {
				continue
			}
			c := count{rule: r.name, setting: r.setting, evs: r.evs(k), win: int64(r.th.Minutes) * 60, need: r.th.Count, key: r.key, accept: r.accept,
				reason: func(w []Stored, n int) string {
					s := fmt.Sprintf("%s within %d minutes", r.say(w, n), r.th.Minutes)
					if r.more != nil {
						s += r.more(w)
					}
					return s + unlike(r.setting, n)
				}}
			if r.setting != "nohostOwn" || len(slow[k]) == 0 {
				e.score(k, ended[k][0], c)
				continue
			}
			day := c // one request every few minutes never fills the rule's window
			day.win, day.need = DayWindow, dayNeed
			day.evs = nil
			for _, ev := range slow[k] {
				if unknown(ev) {
					day.evs = append(day.evs, ev)
				}
			}
			day.reason = func(w []Stored, n int) string { return r.say(w, n) + " within 24 hours" }
			e.score(k, ended[k][0], c, day)
		}
		if b := st.Burst; b.Count > 0 && b.Seconds > 0 && !st.Off("burst") {
			key := func(s Stored) string {
				if s.Kind == event.Web {
					return page(s)
				}
				return asked(s)
			}
			// a page with missing images loads others too: twice the answers
			e.score(k, ended[k][0], count{rule: "burst", setting: "burst", evs: refused(k), win: int64(b.Seconds), need: b.Count, key: key, accept: moreRefused(2),
				reason: func(_ []Stored, n int) string {
					return fmt.Sprintf("%s within %d seconds", different(n, "refused request", "refused requests"), b.Seconds) + unlike("burst", n)
				}})
		}
	}
}

// trapNames lists the trap names asked for, once each.
func trapNames(w []Stored) string {
	var names []string
	for _, ev := range w {
		if !slices.Contains(names, ev.Detail) {
			names = append(names, ev.Detail)
		}
	}
	return ": " + strings.Join(names, ", ")
}

// moreRefused: refused requests ban only when the different ones are more than
// times the requests a site answered for the same address in the same stretch.
// Someone using a site (a Plex TV asking for something it may not have) gets
// the odd 404 among many answers; a scanner gets almost nothing but refusals.
func moreRefused(times int) func(served, n int) bool {
	return func(served, n int) bool { return n > times*served }
}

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
		if b.Source != "rule" || b.Created < since || b.Pardoned || b.Brief {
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
		if n := len(groups[g]); n >= st.RangeIPs && !covers(e.active, g) { // a range reached is reached
			*e.scores = append(*e.scores, Score{Network: g.String(), Rule: "range", Setting: "range", Count: st.RangeIPs, Need: st.RangeIPs,
				Reason: fmt.Sprintf("%d banned addresses in this /24 within %d days", n, st.RangeDays)})
		}
	}
}

// OwnDomain reports whether host (maybe with a port) is one of domains or a name
// under one of them.
func OwnDomain(host string, domains []string) bool {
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

// HiddenFile says whether a path names a hidden file or folder (/.env,
// /x/.git/config), never something a site serves to visitors.
// /.well-known/ is the exception: it is meant to be served.
func HiddenFile(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." && part != ".well-known" {
			return true
		}
	}
	return false
}

// EngineNew is the only engine left (Settings.Engine; the rules engine went in 0.26).
const EngineNew = "new"
