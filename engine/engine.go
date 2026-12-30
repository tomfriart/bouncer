// Package engine runs bouncer's loops: read the logs into the store, run the
// rules, and keep the firewall table in step with the bans.
package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/home"
	"bouncer/modes"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// dayEvery: seconds between readings of the last day (lastDay)
const dayEvery = 30

// Source is one log reader. Poll returns the events after cursor and the new cursor.
type Source interface {
	Name() string
	Poll(ctx context.Context, cursor string) ([]event.Event, string, error)
}

type fileSource struct {
	name  string
	tail  *readers.Tail
	parse func(string) (event.Event, bool)
}

// FileSource follows a log file and parses each line.
func FileSource(name string, t *readers.Tail, parse func(string) (event.Event, bool)) Source {
	return &fileSource{name, t, parse}
}

func (f *fileSource) Name() string { return f.name }
func (f *fileSource) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	lines, next, err := f.tail.Poll(cursor)
	if err != nil {
		return nil, cursor, err
	}
	var out []event.Event
	for _, l := range lines {
		if ev, ok := f.parse(l); ok {
			out = append(out, ev)
		}
	}
	return out, next, nil
}

type nflogSource struct{ n *readers.NFLog }

// NFLogSource hands over the firewall drops the NFLOG reader received.
func NFLogSource(n *readers.NFLog) Source { return nflogSource{n} }

func (s nflogSource) Name() string { return "nflog" }
func (s nflogSource) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	if !s.n.Running() {
		return s.n.Drain(), "", fmt.Errorf("not receiving firewall drops (NFLOG group %d)", s.n.Group)
	}
	return s.n.Drain(), "", nil
}

type Engine struct {
	St      *store.Store
	Sources []Source
	Table   *firewall.Table
	Home    *home.Resolver
	Alerts  *alerts.Alerter
	// Lists returns the blocklists for the table, without protected networks
	Lists func(protected []netip.Prefix) ([]firewall.List, int, error)
	// Listening reads the ports listening on the host (/proc/net)
	Listening func() ([]services.Port, error)
	// Countries returns the networks of countries (geo.DB.Networks)
	Countries func(codes []string) (v4, v6 []netip.Prefix, err error)
	// Country returns an address's country code, for alerts (geo.DB.Country)
	Country func(ip string) string
	Owner   func(ip string) string // who runs the network ("Google"); nil or "": unknown
	// Hosting says whether an address belongs to a hosting provider (long bans);
	// nil or false: a home or mobile network (short bans, no range bans)
	Hosting func(ip string) bool
	// Shared says whether an address is one many people browse through at the
	// same time, such as Private Relay's; nil: none are
	Shared func(ip string) bool
	// Triage: what each address did lately, for telling people from bots; nil: nothing known
	Triage        *triage.Profiles
	recordAt      int64           // when the scores were last noted on the address records
	day           []detect.Stored // the last day of requests for unknown names, as lastDay read it
	dayAt         int64           // when it did
	judgedMu      sync.Mutex
	lastJudged    map[string]*judged // the last round's judgements, for the address page
	reviewAlertAt int64              // when the last review message went out
	reviewHeld    int                // review messages held back since

	ownBlocks []OwnBlock // the owner's own addresses CrowdSec blocks (hmu)
	hits      banHits    // what each ban blocked
	// CrowdSec: its database, when the owner lets bouncer read it (nil: no)
	CrowdSec *readers.CrowdSec
	PageURL  string // the page, for links in messages; "" when unknown
	// EnvProtectHosts: the host names of PROTECT; the page adds its own
	EnvProtectHosts []string
	// Mail: the mail providers' networks, allowed only while 25/tcp is a service
	Mail interface{ Networks() []netip.Prefix }
	// Cloudflare: its networks, while the owner allows them
	Cloudflare interface{ Networks() []netip.Prefix }
	mailPort   atomic.Bool // 25/tcp was a service at the last build
	LogGroup   uint16
	// Sites: the owner's site names, from Traefik's routed requests; nil: none known
	Sites *Sites
	// Served: requests sites answered, per address; nil: none known
	Served *Served
	// SourcePorts: the ports whose traffic a log reader sees (sshd: the SSH
	// port, traefik and pangolin: Traefik's), to tell which service an event
	// belongs to when bouncer is off for it
	SourcePorts map[string][]services.Port
	// OffLog receives what bouncer let through to services it is off for, when
	// no scan log reader does (nil: none, or the scan log reader has it)
	OffLog      *readers.NFLog
	OffLogGroup uint16 // the NFLOG group for that; 0: not logged
	Log         *slog.Logger
	Now         func() int64

	mu           sync.Mutex             // serialises Evaluate and what Reconcile reads with actions from the web page
	writes       sync.Mutex             // one Reconcile at a time: it writes the table, for seconds, without mu; taken before mu
	seen         atomic.Pointer[latest] // what the page shows of the latest run
	lessons      sync.Mutex             // one lesson at a time; never taken with mu held
	normalMu     sync.Mutex             // guards normals
	normals      map[detect.Asked]bool  // the "Normal here" list; nil: to be read
	pending      []store.Decision
	protected    []store.Decision // protected hits of the latest run
	newestEvent  int64            // the newest event id the rules have seen
	Paths        *Paths           // answered paths: learned patterns never cover them
	suggestions  []Suggestion     // suggested probe patterns of the latest learning
	learnedAt    int64
	offHits      []OffHit // what the latest run would ban but for services with bouncer off
	lastCheck    int64
	lastNew      int
	lastRest     [32]byte       // the last full write, without its bans
	liveBans     []netip.Prefix // the bans in the live sets
	forced       int            // goes up when the next Reconcile must write everything
	lastApply    int64
	lastPrune    int64        // when old events were last pruned
	routingDown  atomic.Int64 // when a known site last found no route (detect.RoutingDown)
	routingSince atomic.Int64 // when the checks first saw routing down (0: not down)
	addFailed    bool         // a quick ban add failed: write the whole table next step
	listCount    atomic.Int64
	lastLists    []firewall.List // used when the lists can't be read (writes)

	hmu    sync.Mutex
	health map[string]*SourceHealth

	smu sync.Mutex
	det detected

	// Checks: per source name, how to check that the program writing its log runs
	Checks   map[string]Check
	loopAt   atomic.Int64 // when the 1 s loop last finished a step
	kick     chan struct{}
	kickOnce sync.Once
}

// Lock lets callers (the web API) change bans without racing a reconcile.
func (e *Engine) Lock()   { e.mu.Lock() }
func (e *Engine) Unlock() { e.mu.Unlock() }

func (e *Engine) now() int64 {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now().Unix()
}

const (
	homeAfter = 3600 // a home name failing to resolve this long is reported
)

func (e *Engine) problem(ctx context.Context, key, title, text string) {
	if e.Alerts != nil {
		e.Alerts.Problem(ctx, key, title, text)
	}
}

func (e *Engine) clear(ctx context.Context, key, text string) {
	if e.Alerts != nil {
		e.Alerts.Clear(ctx, key, text)
	}
}

func maxWindow(st store.Settings) int64 {
	m := 60
	for _, t := range []detect.Threshold{st.ScanPorts, st.ScanEvents, st.SSH, st.Probe, st.Web, st.Login,
		st.Trap, st.NoHost, st.NoHostOwn, st.Exploit, st.Agent, st.SSHUser, st.TrapName, st.WAF} {
		m = max(m, t.Minutes)
	}
	return int64(m) * 60
}

// lastDay is the last day's requests for unknown names under the owner's domains
// (detect.Input.Day), of the address groups that sent enough of them to reach the
// count. Read every dayEvery seconds: slow ones can wait. Hold e.mu.
func (e *Engine) lastDay(st store.Settings, now int64) ([]detect.Stored, error) {
	need := detect.DayCount(st)
	if need == 0 {
		return nil, nil
	}
	if e.dayAt != 0 && now >= e.dayAt && now-e.dayAt < dayEvery {
		return e.day, nil
	}
	evs, err := e.St.Events(store.EventQuery{Since: now - detect.DayWindow, Kind: event.NoHost, NoRaw: true})
	if err != nil {
		return nil, err
	}
	sent := map[netip.Prefix]int{}
	of := func(ev detect.Stored) (k netip.Prefix, ok bool) {
		k, ok = group(ev.IP)
		return k, ok && detect.OwnDomain(ev.Detail, st.OwnDomains)
	}
	for _, ev := range evs {
		if k, ok := of(ev); ok {
			sent[k]++
		}
	}
	e.day, e.dayAt = without(evs, func(ev detect.Stored) bool {
		k, ok := of(ev)
		return !ok || !reachable([]verdict.Evidence{{Count: sent[k], Need: need}}, 100)
	}), now
	return e.day, nil
}

// Evaluate runs the rules. New decisions are stored; outside dry run they become bans.
// A decision on a protected network is stored once and never banned.
func (e *Engine) Evaluate(ctx context.Context) ([]store.Decision, error) {
	var regular []store.Decision // regular visitors spared: told after the lock too
	var reviews []*reviewMsg
	var notify []*store.Ban // sent after the lock is released (it waits on the network)
	defer func() {
		for _, m := range reviews {
			e.sendReview(ctx, m)
		}
		for _, b := range notify {
			e.banAlert(ctx, b)
		}
		for _, d := range regular {
			e.regularAlert(ctx, d)
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.St.Settings()
	if err != nil {
		return nil, err
	}
	st, most := e.effective(st)
	now := e.now()
	evs, err := e.St.Events(store.EventQuery{Since: now - maxWindow(st), Not: event.CrowdSec, NoRaw: true})
	if err != nil {
		return nil, err
	}
	day, err := e.lastDay(st, now)
	if err != nil {
		return nil, err
	}
	// a lift matters to events in the rule windows and to the range rule's days
	all, err := e.St.BansForRules(now - max(maxWindow(st), detect.DayWindow, int64(st.RangeDays)*86400))
	if err != nil {
		return nil, err
	}
	infos := make([]detect.BanInfo, len(all))
	for i, b := range all {
		infos[i] = detect.BanInfo{Network: b.Network, Source: b.Source, Created: b.Created, Active: b.Active, Unbanned: b.Unbanned,
			Pardoned: !b.Active && b.Unbanned != nil && b.Strikes == 0 && b.Step == 0, Unsure: b.Step > 0 && !(b.Active && b.HandSet), Brief: brief(&b)}
	}
	svc, err := e.buildServices(now, false)
	if err != nil {
		return nil, err
	}
	e.mailPort.Store(isOpen(svc)("tcp", 25))
	allow, err := e.AllowStrings() // after the mail flag: providers are protected here too
	if err != nil {
		return nil, err
	}
	var seen func(string) int64
	if e.Sites != nil {
		seen = e.Sites.Seen
	}
	e.routingDown.Store(detect.RoutingDown(evs, seen, now))
	hostingNet := func(p netip.Prefix) bool { return e.hosting(p.Addr().String()) }
	in := detect.Input{Now: now, Events: evs, Day: day, Bans: infos, Allow: allow, Settings: st, IsOpen: isOpen(svc), Seen: seen, Served: e.Served.Count, Hosting: hostingNet, UsedPath: e.usedPath(now), ServedPage: e.Paths.Answered, Normal: e.normal(), Most: most}
	// traffic of services with bouncer off, or from before it was turned on
	// again, never bans: the engine judges without it, and what it would ban
	// with it is listed
	e.closeSettled(infos, allow, now)
	use := e.enforced(svc)
	if use != nil {
		not := func(ev detect.Stored) bool { return !use(ev) }
		in.Events, in.Day = without(evs, not), without(day, not)
	}
	// the engine; a fault in it bans nothing this round
	js, jerr := e.judgeRound(st, in, evs, infos, allow, use, now)
	applied := func(setting string) bool { return !st.Watching(setting) }
	var live []detect.Decision
	if jerr == nil {
		e.judgedMu.Lock()
		e.lastJudged = js
		e.judgedMu.Unlock()
		live = newDecisions(js, now, applied)
	}
	e.offHits = nil
	hin := in
	hin.Events, hin.Day = without(evs, e.silent(svc)), without(day, e.silent(svc)) // a service Off isn't judged at all, nor listed
	if use != nil && jerr == nil && (len(in.Events) != len(hin.Events) || len(in.Day) != len(hin.Day)) {
		var heardUse func(detect.Stored) bool // a stray page of a service that is Off isn't judged either
		if silent := e.silent(svc); silent != nil {
			heardUse = func(ev detect.Stored) bool { return !silent(ev) }
		}
		if hj, err := e.judgeSafe(st, hin, e.strays(st, hin.Events, infos, allow, nil, heardUse, now), now); err == nil {
			e.offHits = e.offOnly(newDecisions(hj, now, applied), live, slices.Concat(evs, day), use, svc)
		} else {
			e.Log.Error("the engine failed on the off-service list", "err", err)
		}
	}
	// turned off (or unsure): list what would be banned, as in dry run
	off, oerr := e.offState()
	listOnly := st.DryRun || off || oerr != nil
	e.pending, e.protected = nil, nil
	var out []store.Decision
	for _, dd := range live {
		d := store.Decision{Decision: dd}
		listOnly := listOnly || st.Watching(d.Setting)        // a rule in Watch lists what it would ban
		if d.Review != "" && d.Protected == "" && !listOnly { // the owner decides
			asked := e.St.Reviewing(d.Network)
			if asked && !d.Wait {
				continue
			}
			if d.Wait { // meanwhile each new try gets ten minutes
				b, err := e.waitBan(d.Decision, now)
				if err != nil {
					return out, err
				}
				if err := e.St.PutUnsure(b, false); err != nil {
					return out, err
				}
				d.Applied, d.Step, d.Secs = true, b.Step, banSecs(b)
				e.Log.Info("ban until the review is decided", "network", d.Network, "rule", d.Rule, "reason", d.Reason)
			}
			added, err := e.St.AddReview(store.Review{Network: d.Network, Created: now, Rule: d.Rule, Reason: d.Reason, Why: d.Review, Signs: d.Signs, Evidence: d.EvidenceIDs})
			if err != nil {
				return out, err
			}
			if added {
				e.Log.Info("review", "network", d.Network, "rule", d.Rule, "why", d.Review)
				if m := e.reviewAlert(d, now); m != nil {
					reviews = append(reviews, m)
				}
			}
			if err := e.St.AddDecision(d); err != nil {
				return out, err
			}
			out = append(out, d)
			continue
		}
		var b *store.Ban
		if d.Protected == "" {
			if b, err = e.ruleBan(st, d.Decision, now); err != nil {
				return out, err
			}
			d.Step, d.Secs = b.Step, banSecs(b)
		}
		if d.Protected != "" {
			if d.Verdict != string(triage.Person) { // Triage's people are in the Review tab's log
				e.protected = append(e.protected, d)
			}
			if e.St.Reviewing(d.Network) && !e.St.AskedOnProof(d.Network) { // a person after all; hard proof stays yours to judge
				e.St.DecideReview(d.Network, "person: "+d.Protected, now)
			}
			if seen, _ := e.St.HasDecision(d.Network, d.Reason, false); seen {
				continue
			}
			e.Log.Info("protected, not banned", "network", d.Network, "rule", d.Rule, "why", d.Protected)
			if !listOnly && strings.HasPrefix(d.Protected, "regular visitor") {
				regular = append(regular, d)
			}
		} else if listOnly {
			e.pending = append(e.pending, d)
			if e.St.HasListed(d.Network, d.Rule) { // its reasons carry the counts: listed once per rule
				continue
			}
		} else {
			d.Applied = true
			if err := e.putRuleBan(b); err != nil {
				return out, err
			}
			if !brief(b) && e.St.Reviewing(d.Network) {
				e.St.DecideReview(d.Network, "banned: "+d.Reason, now)
			}
			e.Log.Info("ban", "network", d.Network, "rule", d.Rule, "reason", d.Reason)
			if maybeMistake[d.Rule] && !brief(b) {
				notify = append(notify, b)
			}
		}
		if err := e.St.AddDecision(d); err != nil {
			return out, err
		}
		out = append(out, d)
	}
	if !listOnly {
		e.logVerdicts(live, triage.On, now)
	}
	for _, ev := range evs {
		e.newestEvent = max(e.newestEvent, ev.ID)
	}
	e.protected = e.undismissed(e.protected, evs)
	e.lastCheck, e.lastNew = now, 0
	defer e.show()
	if !listOnly {
		for _, d := range out {
			if d.Applied {
				e.lastNew++
			}
		}
	}
	return out, nil
}

// OffHit is what the engine would ban but for services with bouncer off.
type OffHit struct {
	store.Decision
	Services []string `json:"services"` // the services with bouncer off whose traffic counted
}

// latest is what the page shows of the latest run. It has a copy of its own, so
// the page never waits for the engine.
type latest struct {
	pending, protected []store.Decision
	offHits            []OffHit
	check              int64
	new                int
}

// show gives the page what the latest run found. Hold e.mu.
func (e *Engine) show() {
	e.seen.Store(&latest{slices.Clone(e.pending), slices.Clone(e.protected), slices.Clone(e.offHits), e.lastCheck, e.lastNew})
}

func (e *Engine) latest() latest {
	if l := e.seen.Load(); l != nil {
		return *l
	}
	return latest{}
}

// OffHits returns the latest run's would-bans for services with bouncer off.
func (e *Engine) OffHits() []OffHit { return slices.Clone(e.latest().offHits) }

// enforced says which events may lead to a ban: nil when all may (no service
// has bouncer off, nor was turned on again within the rule windows).
func (e *Engine) enforced(svc services.Result) func(detect.Stored) bool {
	type state struct {
		off     bool
		onSince int64
	}
	states := map[string]state{}
	for src, ports := range e.SourcePorts {
		var s state
		for _, p := range ports {
			off, since := svc.OffState(p.Proto, p.From)
			s.off = s.off || off
			s.onSince = max(s.onSince, since)
		}
		if s.off || s.onSince > 0 {
			states[src] = s
		}
	}
	if len(states) == 0 {
		return nil
	}
	return func(ev detect.Stored) bool {
		s, ok := states[ev.Source]
		return !ok || (!s.off && ev.Time >= s.onSince)
	}
}

// silent says which events come from a service that is Off; nil: none.
func (e *Engine) silent(svc services.Result) func(detect.Stored) bool {
	off := map[string]bool{}
	for src, ports := range e.SourcePorts {
		for _, p := range ports {
			if svc.Silent(p.Proto, p.From) {
				off[src] = true
			}
		}
	}
	if len(off) == 0 {
		return nil
	}
	return func(ev detect.Stored) bool { return off[ev.Source] }
}

// without leaves out the events that drop says; nil: none.
func without(evs []detect.Stored, drop func(detect.Stored) bool) []detect.Stored {
	if drop == nil {
		return evs
	}
	var out []detect.Stored
	for _, ev := range evs {
		if !drop(ev) {
			out = append(out, ev)
		}
	}
	return out
}

// offOnly: the decisions of the run with every event that the enforced run
// didn't make, with the services whose traffic made them.
func (e *Engine) offOnly(all []detect.Decision, ds []detect.Decision, evs []detect.Stored, use func(detect.Stored) bool, svc services.Result) []OffHit {
	made := map[string]bool{}
	for _, d := range ds {
		made[d.Network] = true
	}
	byID := map[int64]detect.Stored{}
	for _, ev := range evs {
		byID[ev.ID] = ev
	}
	var out []OffHit
	for _, d := range all {
		if made[d.Network] || d.Protected != "" || d.Review != "" { // spared or a review: no ban either way
			continue
		}
		h := OffHit{Decision: store.Decision{Decision: d}}
		for _, id := range d.EvidenceIDs {
			ev, ok := byID[id]
			if !ok || use(ev) {
				continue
			}
			for _, p := range e.SourcePorts[ev.Source] {
				if n := svc.ServiceName(p.Proto, p.From); n != "" && !slices.Contains(h.Services, n) {
					h.Services = append(h.Services, n)
				}
			}
		}
		out = append(out, h)
	}
	return out
}

// Allowed returns every network the table must never drop: the fixed ranges,
// PROTECT, the home connection and the allowlist.
func (e *Engine) Allowed() ([]netip.Prefix, []string, error) {
	allow, err := e.St.Allowlist()
	if err != nil {
		return nil, nil, err
	}
	ps := append(detect.NeverRanges(), detect.Protect()...)
	if e.Home != nil {
		ps = append(ps, e.Home.Prefixes()...)
	}
	for _, a := range allow {
		if p, err := detect.ParsePrefix(a); err == nil {
			ps = append(ps, p)
		}
	}
	if e.Mail != nil && e.mailPort.Load() { // this server receives mail
		for _, p := range e.Mail.Networks() {
			ps = append(ps, p)
			allow = append(allow, p.String())
		}
	}
	if e.Cloudflare != nil {
		for _, p := range e.Cloudflare.Networks() {
			ps = append(ps, p)
			allow = append(allow, p.String())
		}
	}
	return ps, allow, nil
}

// Reconcile ends expired bans and writes the firewall table when it changed
// (and every 10 minutes, in case something else removed it).
func (e *Engine) Reconcile(ctx context.Context) error {
	e.writes.Lock()
	defer e.writes.Unlock()
	off, err := e.offState()
	if err != nil {
		return err // unsure whether turned off: leave the table as it is
	}
	if off { // turned off on the page: keep the table gone (deleted once per start)
		if e.Table.Removed() {
			return nil
		}
		return e.Table.Remove()
	}
	now := e.now()
	w, err := e.wanted(now)
	if err != nil {
		return err
	}
	st, spec, allowP := w.st, w.spec, w.allow
	e.country(ctx, st, &spec)
	if e.Lists != nil {
		ls, n, err := e.Lists(allowP)
		if err != nil {
			e.Log.Warn("blocklists can't be read; the table keeps the last ones", "err", err)
			ls = e.lastLists
		} else {
			e.lastLists = ls
			e.listCount.Store(int64(n))
		}
		spec.Lists = ls
	}

	if e.Home != nil {
		for _, h := range e.Home.Status() {
			key := "home:" + h.Name
			if h.FailingSince > 0 && now-h.FailingSince >= homeAfter {
				e.problem(ctx, key, "bouncer can't look up "+h.Name,
					fmt.Sprintf("Looking up %s has failed since %s (%s). The last known address stays protected.", h.Name, time.Unix(h.FailingSince, 0).Format(time.RFC3339), h.Error))
			} else if h.FailingSince == 0 {
				e.clear(ctx, key, h.Name+" resolves again.")
			}
		}
	}

	// rest: everything but the bans. When only bans changed since the last full
	// write, they are changed in place (milliseconds) instead of writing the
	// whole table (seconds with big lists); the whole table still goes out
	// every 10 minutes.
	noBans := spec
	noBans.Bans = nil
	rest := sha256.Sum256([]byte(firewall.Script(noBans)))
	if now-w.lastApply < 600 && rest == w.lastRest && e.Table.Applied() > 0 && !e.Table.Removed() {
		add, del := firewall.BanChanges(w.live, spec.Bans)
		if len(add)+len(del) == 0 {
			return nil
		}
		if err := e.Table.ChangeBans(add, del); err == nil {
			e.wrote(w, w.lastRest, w.lastApply)
			return nil
		} else {
			e.Log.Warn("changing bans in place failed, writing the whole table", "err", err)
		}
	}
	if err := e.Table.Apply(spec); err != nil {
		e.Rewrite()
		e.problem(ctx, "nft", "bouncer can't write the firewall table", err.Error()+"\nThe previous table stays in place.")
		return err
	}
	e.wrote(w, rest, now)
	e.clear(ctx, "nft", "The firewall table was written again.")
	return nil
}

// want is what the table should hold, and what the last write left in it.
type want struct {
	st        store.Settings
	spec      firewall.Spec // without the lists and countries
	allow     []netip.Prefix
	lastRest  [32]byte
	lastApply int64
	live      []netip.Prefix
	forced    int
}

// wanted reads what the table should hold now. Writing it takes seconds, so
// that goes without the lock: a change made meanwhile gets the next write.
func (e *Engine) wanted(now int64) (w want, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.applyBanLengths(false); err != nil {
		return w, err
	}
	act, err := e.St.ActiveBans()
	if err != nil {
		return w, err
	}
	var bans []netip.Prefix
	allowP, allow, err := e.Allowed()
	if err != nil {
		return w, err // never write the table without knowing what must not be dropped
	}
	for _, b := range act {
		if b.Expires != nil && *b.Expires <= now {
			if err := e.St.Unban(b.Network, now); err != nil {
				return w, err
			}
			e.Log.Info("expired", "network", b.Network)
			continue
		}
		p, err := detect.ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		if why, prot := detect.Protected(b.Network, allow); prot {
			e.Log.Debug("ban not applied, protected", "network", b.Network, "why", why)
			continue
		}
		bans = append(bans, p)
	}
	st, err := e.St.Settings()
	if err != nil {
		return w, err
	}
	svc, err := e.buildServices(now, true)
	if err != nil {
		return w, err
	}
	e.mailPort.Store(isOpen(svc)("tcp", 25))
	w.spec = firewall.Spec{Allow: allowP, Bans: bans, Open: ranges(svc.Open), LogGroup: e.LogGroup,
		ListsExempt: ranges(svc.ListsExempt), CountryExempt: ranges(svc.CountryExempt), ScanRate: st.ScanRate, ScanBurst: st.ScanBurst,
		Off: ranges(svc.Off), OffLog: e.OffLogGroup}
	w.st, w.allow = st, allowP
	w.lastRest, w.lastApply, w.live, w.forced = e.lastRest, e.lastApply, e.liveBans, e.forced
	return w, nil
}

// wrote notes what the table holds now; when a full write was asked for
// meanwhile, that still comes.
func (e *Engine) wrote(w want, rest [32]byte, at int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastApply = at
	if e.forced == w.forced {
		e.lastRest, e.liveBans = rest, w.spec.Bans
	}
}

// SaveDropped keeps the packet counts of a table about to be replaced (Table.OnReset).
func (e *Engine) SaveDropped(c firewall.Counters) {
	lists := map[int64]uint64{}
	for name, n := range c {
		if id, ok := firewall.ListID(name); ok {
			lists[id] += n
			continue
		}
		if name == "ban" || name == "scan" || name == "country" {
			var old uint64
			if v, _ := e.St.Get("dropped:" + name); v != "" {
				fmt.Sscan(v, &old)
			}
			e.St.Put("dropped:"+name, fmt.Sprint(old+n))
		}
	}
	e.St.AddDropped(lists)
}

// DroppedTotals are the packets dropped since bouncer started counting: the
// totals saved before each rewrite plus the live table's counters.
func (e *Engine) DroppedTotals() map[string]uint64 {
	out := map[string]uint64{"ban": 0, "scan": 0, "country": 0}
	for k := range out {
		if v, _ := e.St.Get("dropped:" + k); v != "" {
			var n uint64
			fmt.Sscan(v, &n)
			out[k] = n
		}
	}
	if e.Table != nil {
		if c, err := e.Table.Counters(); err == nil {
			for k := range out {
				out[k] += c[k]
			}
		}
	}
	return out
}

const droppedDayKey = "dropped:day" // "2026-12-21 <ban> <scan> <country>": the totals when the day began

// DroppedToday is what was dropped since the local day of t began. The first
// call of a day keeps the totals as that day's start; main calls it every minute.
func (e *Engine) DroppedToday(t time.Time) map[string]uint64 {
	return e.DayDropped(t, e.DroppedTotals())
}

// DayDropped is DroppedToday from totals already read (DroppedTotals).
func (e *Engine) DayDropped(t time.Time, tot map[string]uint64) map[string]uint64 {
	day := t.Format("2006-01-02")
	var d string
	var b, s, c uint64
	if v, _ := e.St.Get(droppedDayKey); v != "" {
		fmt.Sscan(v, &d, &b, &s, &c)
	}
	if d != day {
		d, b, s, c = day, tot["ban"], tot["scan"], tot["country"]
		e.St.Put(droppedDayKey, fmt.Sprint(d, " ", b, " ", s, " ", c))
	}
	sub := func(x, y uint64) uint64 {
		if x < y {
			return 0
		}
		return x - y
	}
	return map[string]uint64{"ban": sub(tot["ban"], b), "scan": sub(tot["scan"], s), "country": sub(tot["country"], c)}
}

// ListCount returns how many blocklist networks the table holds.
func (e *Engine) ListCount() int { return int(e.listCount.Load()) }

// droppedKey keeps the dropped-packet total at the last summary: "time total".
const droppedKey = "summary:dropped"

// Summary is the daily alert's content.
func (e *Engine) Summary(since int64) alerts.Summary { return e.summary(since, true) }

// SummaryNow is the summary of the last 24 hours, sent by hand: it leaves the
// packet count the morning summary counts from alone.
func (e *Engine) SummaryNow() alerts.Summary { return e.summary(e.now()-86400, false) }

// ruleKind is the event kind a rule counts.
func ruleKind(rule string) string {
	if k := map[string]string{"owndomain": "nohost", "sshuser": "ssh"}[rule]; k != "" {
		return k
	}
	return rule
}

func (e *Engine) summary(since int64, save bool) alerts.Summary {
	now := e.now()
	st, _ := e.St.Settings()
	s := alerts.Summary{DryRun: st.DryRun, PageURL: e.PageURL, Suggested: len(e.Suggestions())}
	country := func(n string) string {
		if e.Country == nil {
			return ""
		}
		return e.Country(strings.SplitN(n, "/", 2)[0])
	}
	owner := func(n string) string {
		if e.Owner == nil {
			return ""
		}
		return e.Owner(strings.SplitN(n, "/", 2)[0])
	}

	// what each ban asked for: the first of its evidence of its own kind
	bans, _ := e.St.AllBans()
	ds, _ := e.St.DecisionsSince(since)
	var ids []int64
	first := func(ev []int64) []int64 { return ev[:min(len(ev), 20)] }
	for _, b := range bans {
		if b.Source == "rule" && b.Created >= since && !brief(&b) {
			ids = append(ids, first(b.EvidenceIDs)...)
		}
	}
	for _, d := range ds {
		ids = append(ids, first(d.EvidenceIDs)...)
	}
	evs, _ := e.St.EventsByID(ids)
	byID := map[int64]detect.Stored{}
	for _, ev := range evs {
		byID[ev.ID] = ev
	}
	what := func(rule string, ev []int64) string {
		kind := ruleKind(rule)
		var any, path string
		for _, id := range first(ev) {
			x, ok := byID[id]
			if !ok {
				continue
			}
			if string(x.Kind) == kind {
				return x.Detail
			}
			if any == "" {
				any = x.Detail
			}
			if path == "" && strings.Contains(x.Detail, "/") {
				path = x.Detail
			}
		}
		if path != "" {
			return path
		}
		return any
	}

	for _, b := range bans {
		if b.Source == "rule" && b.Created >= since && !brief(&b) {
			s.Bans = append(s.Bans, alerts.SummaryBan{Network: b.Network, Rule: b.Rule, Reason: b.Reason,
				What: what(b.Rule, b.EvidenceIDs), Country: country(b.Network), Owner: owner(b.Network)})
		}
		if b.Active {
			s.Active++
		}
		if !brief(&b) && (b.Unbanned != nil && *b.Unbanned >= since || b.Unbanned == nil && b.Expires != nil && *b.Expires >= since && *b.Expires <= now) {
			s.Ended++
		}
	}
	sort.Slice(s.Bans, func(i, j int) bool { return s.Bans[i].Network < s.Bans[j].Network })
	s.Blocking = e.BlockingSince(since)
	s.Triage = e.triageLine(since)
	s.Short, s.ShortBack = shortBans(ds)
	s.Learned = e.learnedSince(since)
	s.Week = e.week(now)

	protected := map[string]int{} // network → index in s.Protected
	for _, d := range ds {
		sb := alerts.SummaryBan{Network: d.Network, Rule: d.Rule, Reason: d.Reason, What: what(d.Rule, d.EvidenceIDs),
			Country: country(d.Network), Owner: owner(d.Network), Times: len(d.EvidenceIDs)}
		switch {
		case d.Protected != "":
			sb.Reason = d.Protected
			if i, ok := protected[d.Network]; ok {
				s.Protected[i].Times = max(s.Protected[i].Times, sb.Times)
				continue
			}
			if evs, err := e.St.Events(store.EventQuery{Network: d.Network, Since: since, Kind: event.Kind(ruleKind(d.Rule)), NoRaw: true}); err == nil && len(evs) > sb.Times {
				sb.Times = len(evs)
			}
			protected[d.Network] = len(s.Protected)
			s.Protected = append(s.Protected, sb)
		case !d.Applied:
			s.WouldBan = append(s.WouldBan, sb)
		}
	}

	s.Problems = e.problems()

	// packets dropped since the last summary, when it was about a day ago
	var total uint64
	for _, k := range []string{"ban", "country"} {
		if v, _ := e.St.Get("dropped:" + k); v != "" {
			var n uint64
			fmt.Sscan(v, &n)
			total += n
		}
	}
	if e.Table != nil {
		if c, err := e.Table.Counters(); err == nil {
			total += c["ban"] + c["country"]
		}
	}
	if v, _ := e.St.Get(droppedKey); v != "" {
		var at int64
		var prev uint64
		if n, _ := fmt.Sscan(v, &at, &prev); n == 2 && now-at >= 20*3600 && now-at <= 30*3600 && total >= prev {
			s.Dropped = total - prev
		}
	}
	if save {
		e.St.Put(droppedKey, fmt.Sprint(now, " ", total))
	}
	return s
}

// problems are what is wrong right now, one sentence each, for the summary.
func (e *Engine) problems() []string {
	var out []string
	if e.Off() {
		out = append(out, "bouncer is turned off: nothing is banned.")
	}
	for _, h := range e.Health() {
		switch {
		case h.Error != "":
			out = append(out, fmt.Sprintf("The %s log can't be read: %s.", h.Name, h.Error))
		case h.Check == "down":
			out = append(out, fmt.Sprintf("%s isn't running.", h.Name))
		}
	}
	if e.Table != nil {
		if err, _ := e.Table.LastError(); err != "" {
			out = append(out, "The firewall table can't be written: "+err+".")
		}
	}
	if e.Home != nil {
		for _, h := range e.Home.Status() {
			if h.Error != "" {
				out = append(out, fmt.Sprintf("%s can't be looked up: %s.", h.Name, h.Error))
			}
		}
	}
	return out
}

// Run calls step every second until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	kick := e.kicks()
	e.step(ctx, 0)
	for i := 1; ; {
		select {
		case <-ctx.Done():
			e.save()
			return
		case <-tick.C:
			e.step(ctx, i)
			i++
		case <-kick:
			if err := e.Reconcile(ctx); err != nil {
				e.Log.Warn("firewall table after a change", "err", err)
			}
		}
	}
}

// Kick asks the loop to write the table soon, after a change on the page. It
// never waits; kicks that come while one is waiting make one write.
func (e *Engine) Kick() {
	select {
	case e.kicks() <- struct{}{}:
	default:
	}
}

func (e *Engine) kicks() chan struct{} {
	e.kickOnce.Do(func() { e.kick = make(chan struct{}, 1) })
	return e.kick
}

// Pending returns what the latest evaluation would ban in dry run.
func (e *Engine) Pending() []store.Decision {
	return append([]store.Decision{}, e.latest().pending...)
}

// ProtectedHits returns what the latest evaluation would have banned but for protection.
func (e *Engine) ProtectedHits() []store.Decision {
	return append([]store.Decision{}, e.latest().protected...)
}

// LastCheck returns when the rules last ran and how many bans that run added.
func (e *Engine) LastCheck() (int64, int) {
	l := e.latest()
	return l.check, l.new
}

// forceFull makes the next Reconcile write the whole table. Hold e.mu.
func (e *Engine) forceFull() { e.lastRest, e.liveBans, e.forced = [32]byte{}, nil, e.forced+1 }

// Rewrite forces the table to be written at the next Reconcile.
func (e *Engine) Rewrite() {
	e.mu.Lock()
	e.forceFull()
	e.mu.Unlock()
}

// banEnd returns when a rule ban on hard proof ends, by its strikes (b.Strikes), counted
// from when it started: nil for good (the third strike, escalation off, or no rule ban).
func (e *Engine) banEnd(st store.Settings, b *store.Ban) *int64 {
	if !st.Escalate || b.Source != "rule" {
		return nil
	}
	var d int
	if b.Rule == "range" || !e.hosting(b.Network) { // addresses people use change hands: short, never for good
		d = st.HomeSecondDays
		if b.Strikes <= 1 || e.shared(b.Network) {
			d = st.HomeFirstDays
		}
	} else {
		switch b.Strikes {
		case 1:
			d = st.FirstDays
		case 2:
			d = st.SecondDays
		default:
			return nil
		}
	}
	start := b.Started
	if start == 0 {
		start = b.Created
	}
	end := start + int64(d)*86400
	return &end
}

// ApplyBanLengths sets the end dates of current rule bans from the ban length
// settings, after the owner changed them. Bans under a day keep theirs.
func (e *Engine) ApplyBanLengths() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applyBanLengths(true)
}

// applyBanLengths gives rule bans without a strike or step (from before 0.5) their first
// strike, with its end date. With all, it also recomputes the end dates of the others.
func (e *Engine) applyBanLengths(all bool) error {
	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	act, err := e.St.ActiveBans()
	if err != nil {
		return err
	}
	for _, b := range act {
		if b.Source != "rule" || b.HandSet || (b.Strikes > 0 || b.Step > 0) && !all && !e.tooLong(st, &b) {
			continue
		}
		if b.Step > 0 {
			if brief(&b) {
				continue
			}
			end := b.Created + e.stepSecs(st, b.Network, b.Step)
			b.Expires = &end
			if err := e.St.PutUnsure(&b, false); err != nil {
				return err
			}
			continue
		}
		if b.Strikes == 0 {
			b.Started = e.now()
			b.Strikes = 1
		} else if !detect.CertainRules[b.Rule] { // from before 0.28, on uncertain evidence: it keeps its end
			continue
		}
		b.Expires = e.banEnd(st, &b)
		if err := e.St.PutBan(&b); err != nil {
			return err
		}
	}
	return nil
}

// Off reports whether bouncer was turned off on the page: its table is gone and
// isn't written until it is turned on again. Stored, so a restart stays off.
func (e *Engine) Off() bool {
	off, _ := e.offState()
	return off
}

func (e *Engine) offState() (bool, error) {
	ms, err := e.St.Modes()
	return ms[modes.All].Mode == modes.Off, err
}

// SetOff turns bouncer off (deletes its table) or on (writes it again).
func (e *Engine) SetOff(ctx context.Context, off bool) error {
	if err := e.St.SetAllOff(off, e.now()); err != nil {
		return err
	}
	e.mu.Lock()
	e.forceFull()
	e.mu.Unlock()
	if off {
		e.Log.Info("turned off: firewall table removed")
	} else {
		e.Log.Info("turned on")
	}
	return e.Reconcile(ctx)
}

// maybeMistake: rules that can catch legitimate people or servers. Their bans
// are reported at once, so the owner can lift one, unless they last less than a
// day; the others wait for the daily summary.
var maybeMistake = map[string]bool{"login": true, "web": true, "waf": true, "owndomain": true, "range": true}

// banAlert reports a ban that could be a mistake.
func (e *Engine) banAlert(ctx context.Context, b *store.Ban) {
	if e.Alerts == nil {
		return
	}
	text := "Why: " + b.Reason + "."
	if e.Country != nil {
		if c := e.Country(strings.SplitN(b.Network, "/", 2)[0]); c != "" && c != "??" {
			text += "\nCountry: " + c + "."
		}
	}
	if e.Owner != nil {
		if o := e.Owner(strings.SplitN(b.Network, "/", 2)[0]); o != "" {
			text += "\nNetwork: " + o + "."
		}
	}
	if b.Expires != nil {
		text += "\nUntil: " + time.Unix(*b.Expires, 0).Format("2006-01-02") + "."
	} else {
		text += "\nFor good."
	}
	what := "address"
	if alerts.ShowNet(b.Network) == b.Network {
		what = "range"
	}
	text += "\nIf you know this " + what + ", unban it on the Ban list"
	if e.PageURL != "" {
		text += ": " + e.PageURL + "#bans"
	}
	text += "."
	e.Alerts.Notify(ctx, "bouncer banned "+alerts.ShowNet(b.Network)+" (could be a mistake)", text)
}

// goneEvery: how often, in steps, bouncer looks whether its table is still there.
const goneEvery = 10

// step is one second of Run. It reads the logs; when they brought new events it
// evaluates them and puts new bans into the live table at once (a quick add,
// not a rewrite: a ban lands within about a second of its log line). Every 30
// steps it evaluates anyway and writes the whole table when it changed; every
// 300 it looks for services again.
func (e *Engine) step(ctx context.Context, i int) {
	retry := e.addFailed // last step's quick add failed
	e.addFailed = false
	if i%300 == 0 {
		e.Detect(ctx)
	}
	n, err := e.collect(ctx)
	if err != nil {
		e.Log.Warn("collect", "err", err)
	}
	full := i%30 == 0
	if n > 0 || full {
		ds, err := e.Evaluate(ctx)
		if err != nil {
			e.Log.Warn("evaluate", "err", err)
		}
		if !full {
			e.addBans(ds)
		}
	}
	if i%goneEvery == goneEvery/2 && e.Table.Gone() {
		e.Log.Warn("another program deleted bouncer's firewall table (a restart of nftables does); writing it again")
		e.mu.Lock()
		e.forceFull()
		e.mu.Unlock()
		retry = true
	}
	if full || retry || e.St.Due(e.now()) { // a ban of a minute ends after a minute
		if err := e.Reconcile(ctx); err != nil {
			e.Log.Warn("reconcile", "err", err)
		}
	}
	if err := e.Learn(); err != nil {
		e.Log.Warn("learning probe patterns", "err", err)
	}
	if full {
		if i%120 == 0 { // its blocklist can hold tens of thousands
			e.WatchCrowdSec(ctx)
		}
		if e.Alerts != nil {
			e.Alerts.MaybeDaily(ctx, e.Summary)
		}
		e.save()
		e.ReadBanHits()
		if err := e.FlushBanHits(); err != nil {
			e.Log.Warn("save what the bans blocked", "err", err)
		}
		if now := e.now(); now-e.lastPrune >= 86400 {
			if n, err := e.St.PruneEvents(now - 90*86400); err != nil {
				e.Log.Warn("prune", "err", err)
			} else if n > 0 {
				e.Log.Info("pruned old events", "events", n)
			}
			if err := e.St.PruneSteps(now - quietDays*86400); err != nil {
				e.Log.Warn("prune steps", "err", err)
			}
			if err := e.St.FoldBlocked(now - blockedHours); err != nil {
				e.Log.Warn("fold what country blocking stopped", "err", err)
			}
			if err := e.St.PruneLearned(now/86400 - learnDays); err != nil {
				e.Log.Warn("prune what was learned", "err", err)
			}
			e.lastPrune = now
		}
	}
	e.loopAt.Store(e.now())
}

// save writes what is kept in memory: site names, the days of regular visitors
// and what each address did in the last 24 hours. Every half minute and at the
// end, so a restart forgets nothing.
func (e *Engine) save() {
	if e.Sites != nil {
		if err := e.Sites.Flush(e.St); err != nil {
			e.Log.Warn("save site names", "err", err)
		}
	}
	if e.Served != nil {
		if err := e.Served.FlushDays(e.St); err != nil {
			e.Log.Warn("save regular visitors", "err", err)
		}
	}
	if e.Paths != nil {
		if err := e.Paths.Flush(e.St, e.now()); err != nil {
			e.Log.Warn("save the sites that answer anything", "err", err)
		}
	}
	if e.Triage != nil {
		old := e.now() - triage.Window
		if err := e.Triage.Flush(func(ps []triage.Saved) error {
			if err := e.St.SaveProfiles(ps, old); err != nil {
				return err
			}
			return e.notePeople(ps, e.now())
		}); err != nil {
			e.Log.Warn("save what addresses did", "err", err)
		}
	}
}

// RoutingDown is when a known site last found no route within
// detect.RoutingPause (Pangolin restarting): the unknown-name rules wait. 0: not.
func (e *Engine) RoutingDown() int64 { return e.routingDown.Load() }

// addBans puts the bans just decided into the live table. When that fails the
// next step writes the whole table instead.
func (e *Engine) addBans(ds []store.Decision) {
	e.writes.Lock()
	defer e.writes.Unlock()
	e.mu.Lock()
	live := slices.Clone(e.liveBans)
	e.mu.Unlock()
	var ps []netip.Prefix
	for _, d := range ds {
		if !d.Applied {
			continue
		}
		if p, err := detect.ParsePrefix(d.Network); err == nil && !slices.Contains(live, p) { // in it already: a longer ban took a short one's place
			ps = append(ps, p)
		}
	}
	if len(ps) == 0 || e.Table.Removed() {
		return
	}
	if err := e.Table.AddBans(ps); err != nil {
		e.Log.Warn("quick ban add failed, writing the whole table", "err", err)
		e.addFailed = true
		return
	}
	// the live sets hold them now; the next Reconcile compares with them (and
	// takes out again an add an unban raced)
	e.mu.Lock()
	e.liveBans = append(slices.Clone(e.liveBans), ps...)
	e.mu.Unlock()
}

// shared says whether a network (address or range) is one many people browse through.
func (e *Engine) shared(network string) bool {
	return e.Shared != nil && e.Shared(strings.SplitN(network, "/", 2)[0])
}

// tooLong: a rule's ban on a shared network from before 0.29, longer than those get now.
func (e *Engine) tooLong(st store.Settings, b *store.Ban) bool {
	return st.Escalate && e.shared(b.Network) && (b.Expires == nil || *b.Expires > max(b.Created, b.Started)+sharedSecs(st))
}

// requeuer: a source whose events can't be read again (no cursor) takes them
// back when storing them failed.
type requeuer interface{ Requeue([]event.Event) }

func (s nflogSource) Requeue(evs []event.Event) { s.n.Requeue(evs) }

// hosting says whether a network (address or range) is at a hosting provider.
func (e *Engine) hosting(network string) bool {
	return e.Hosting != nil && e.Hosting(strings.SplitN(network, "/", 2)[0])
}
