// Package engine runs bouncer's loops: read the logs into the store, run the
// rules, and keep the firewall table in step with the bans.
package engine

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/netip"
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
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
)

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

// SourceHealth is one reader's state, for the page and the alerts.
type SourceHealth struct {
	Name         string `json:"name"`
	LastActivity int64  `json:"lastActivity"` // new lines or events
	LastEvent    int64  `json:"lastEvent"`
	Events       int    `json:"events"` // since start
	Error        string `json:"error"`
	ErrorSince   int64  `json:"errorSince"`
}

type Engine struct {
	St      *store.Store
	Sources []Source
	Table   *firewall.Table
	Home    *home.Resolver
	Alerts  *alerts.Alerter
	// Lists returns the blocklists for the table, without protected networks
	Lists func(allow []string) ([]firewall.List, int)
	// Listening reads the ports listening on the host (/proc/net)
	Listening func() ([]services.Port, error)
	// Countries returns the networks of countries (geo.DB.Networks)
	Countries func(codes []string) (v4, v6 []netip.Prefix, err error)
	// Country returns an address's country code, for alerts (geo.DB.Country)
	Country func(ip string) string
	PageURL string // the page, for links in messages; "" when unknown
	// EnvProtectHosts: the host names of PROTECT; the page adds its own
	EnvProtectHosts []string
	// Mail: the mail providers' networks, allowed only while 25/tcp is a service
	Mail     interface{ Networks() []netip.Prefix }
	mailPort atomic.Bool // 25/tcp was a service at the last build
	LogGroup uint16
	Log      *slog.Logger
	Now      func() int64

	mu        sync.Mutex // serialises Evaluate/Reconcile with actions from the web page
	pending   []store.Decision
	protected []store.Decision // protected hits of the latest run
	lastCheck int64
	lastNew   int
	lastHash  [32]byte
	lastApply int64
	lastPrune int64 // when old events were last pruned
	addFailed bool  // a quick ban add failed: write the whole table next step
	listCount int

	hmu    sync.Mutex
	health map[string]*SourceHealth

	smu sync.Mutex
	det detected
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
	stallAfter = 30 * 60 // a reader with no lines this long, after having had some…
	stallSeen  = 86400   // …in the day before, is reported
	errorAfter = 5 * 60  // a reader failing this long is reported
	homeAfter  = 3600    // a home name failing to resolve this long is reported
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

// Collect reads every source into the store, each with its cursor.
func (e *Engine) Collect(ctx context.Context) error {
	_, err := e.collect(ctx)
	return err
}

// collect is Collect, also returning how many events were stored.
func (e *Engine) collect(ctx context.Context) (int, error) {
	now := e.now()
	var firstErr error
	var total int
	for _, src := range e.Sources {
		name := src.Name()
		e.hmu.Lock()
		if e.health == nil {
			e.health = map[string]*SourceHealth{}
		}
		h := e.health[name]
		if h == nil {
			h = &SourceHealth{Name: name}
			e.health[name] = h
		}
		e.hmu.Unlock()

		cur, err := e.St.Cursor(name)
		if err != nil {
			return total, err
		}
		evs, next, perr := src.Poll(ctx, cur)
		if len(evs) > 0 || next != cur {
			if _, err := e.St.AddEvents(name, next, evs); err != nil {
				firstErr = err
				continue
			}
			total += len(evs)
		}
		e.hmu.Lock()
		if len(evs) > 0 || (next != cur && cur != "") {
			h.LastActivity = now
		}
		if len(evs) > 0 {
			h.LastEvent, h.Events = evs[len(evs)-1].Time, h.Events+len(evs)
		}
		if perr != nil {
			if h.ErrorSince == 0 {
				h.ErrorSince = now
			}
			h.Error = perr.Error()
		} else {
			h.Error, h.ErrorSince = "", 0
		}
		snap := *h
		e.hmu.Unlock()

		key := "reader:" + name
		switch {
		case snap.Error != "" && now-snap.ErrorSince >= errorAfter:
			e.problem(ctx, key, "bouncer can't read "+name, snap.Error)
		case snap.Error == "" && snap.LastActivity > 0 && now-snap.LastActivity >= stallAfter && now-snap.LastActivity < stallSeen:
			e.problem(ctx, key, "bouncer: "+name+" log is silent",
				fmt.Sprintf("No new lines from %s for %d minutes. Is the log still written where bouncer reads it?", name, (now-snap.LastActivity)/60))
		case snap.Error == "" && now-snap.LastActivity < stallAfter:
			e.clear(ctx, key, name+" is read again.")
		}
	}
	return total, firstErr
}

// Health returns every reader's state.
func (e *Engine) Health() []SourceHealth {
	e.hmu.Lock()
	defer e.hmu.Unlock()
	out := []SourceHealth{}
	for _, src := range e.Sources {
		if h := e.health[src.Name()]; h != nil {
			out = append(out, *h)
		} else {
			out = append(out, SourceHealth{Name: src.Name()})
		}
	}
	return out
}

func maxWindow(st store.Settings) int64 {
	m := 60
	for _, t := range []detect.Threshold{st.ScanPorts, st.ScanEvents, st.SSH, st.Probe, st.Web, st.Login,
		st.Trap, st.NoHost, st.NoHostOwn, st.Exploit, st.Agent, st.SSHUser, st.Multi} {
		m = max(m, t.Minutes)
	}
	return int64(m) * 60
}

// Evaluate runs the rules. New decisions are stored; outside dry run they become bans.
// A decision on a protected network is stored once and never banned.
func (e *Engine) Evaluate(ctx context.Context) ([]store.Decision, error) {
	var notify []*store.Ban // sent after the lock is released (it waits on the network)
	defer func() {
		for _, b := range notify {
			e.banAlert(ctx, b)
		}
	}()
	e.mu.Lock()
	defer e.mu.Unlock()
	st, err := e.St.Settings()
	if err != nil {
		return nil, err
	}
	now := e.now()
	evs, err := e.St.Events(store.EventQuery{Since: now - maxWindow(st)})
	if err != nil {
		return nil, err
	}
	all, err := e.St.AllBans()
	if err != nil {
		return nil, err
	}
	infos := make([]detect.BanInfo, len(all))
	for i, b := range all {
		infos[i] = detect.BanInfo{Network: b.Network, Source: b.Source, Created: b.Created, Active: b.Active, Unbanned: b.Unbanned}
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
	ds := detect.Evaluate(detect.Input{Now: now, Events: evs, Bans: infos, Allow: allow, Settings: st, IsOpen: isOpen(svc)})
	// turned off (or unsure): list what would be banned, as in dry run
	off, oerr := e.offState()
	listOnly := st.DryRun || off || oerr != nil
	e.pending, e.protected = nil, nil
	var out []store.Decision
	for _, dd := range ds {
		d := store.Decision{Decision: dd}
		if d.Protected != "" {
			e.protected = append(e.protected, d)
			if seen, _ := e.St.HasDecision(d.Network, d.Reason, false); seen {
				continue
			}
			e.Log.Info("protected, not banned", "network", d.Network, "rule", d.Rule, "why", d.Protected)
		} else if listOnly {
			e.pending = append(e.pending, d)
			if seen, _ := e.St.HasDecision(d.Network, d.Reason, false); seen {
				continue
			}
		} else {
			d.Applied = true
			b := &store.Ban{Network: d.Network, Source: "rule", Rule: d.Rule, Reason: d.Reason, Created: now, Started: now,
				Active: true, EvidenceIDs: d.EvidenceIDs, Strikes: 1}
			if old, _ := e.St.BanByNetwork(d.Network); old != nil {
				b.Note = old.Note
				if old.Source == "rule" {
					b.Strikes = old.Strikes + 1 // it came back after its last ban ended
				}
			}
			if d.Rule == "range" {
				b.Strikes = max(b.Strikes, 2) // a bad range is a stronger signal
			}
			b.Expires = banEnd(st, b)
			if err := e.St.PutBan(b); err != nil {
				return out, err
			}
			e.Log.Info("ban", "network", d.Network, "rule", d.Rule, "reason", d.Reason)
			if maybeMistake[d.Rule] {
				notify = append(notify, b)
			}
		}
		if err := e.St.AddDecision(d); err != nil {
			return out, err
		}
		out = append(out, d)
	}
	e.lastCheck, e.lastNew = now, 0
	if !listOnly {
		for _, d := range out {
			if d.Applied {
				e.lastNew++
			}
		}
	}
	return out, nil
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
	return ps, allow, nil
}

// Reconcile ends expired bans and writes the firewall table when it changed
// (and every 10 minutes, in case something else removed it).
func (e *Engine) Reconcile(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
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
	if err := e.applyBanLengths(false); err != nil {
		return err
	}
	act, err := e.St.ActiveBans()
	if err != nil {
		return err
	}
	var bans []netip.Prefix
	allowP, allow, err := e.Allowed()
	if err != nil {
		return err // never write the table without knowing what must not be dropped
	}
	for _, b := range act {
		if b.Expires != nil && *b.Expires <= now {
			if err := e.St.Unban(b.Network, now); err != nil {
				return err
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
		return err
	}
	svc, err := e.buildServices(now, true)
	if err != nil {
		return err
	}
	e.mailPort.Store(isOpen(svc)("tcp", 25))
	spec := firewall.Spec{Allow: allowP, Bans: bans, Open: ranges(svc.Open), LogGroup: e.LogGroup,
		ListsExempt: ranges(svc.ListsExempt), CountryExempt: ranges(svc.CountryExempt), ScanRate: st.ScanRate, ScanBurst: st.ScanBurst}
	e.country(ctx, st, &spec)
	if e.Lists != nil {
		spec.Lists, e.listCount = e.Lists(allow)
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

	hash := sha256.Sum256([]byte(firewall.Script(spec)))
	if hash == e.lastHash && now-e.lastApply < 600 {
		return nil
	}
	if err := e.Table.Apply(spec); err != nil {
		e.lastHash = [32]byte{}
		e.problem(ctx, "nft", "bouncer can't write the firewall table", err.Error()+"\nThe previous table stays in place.")
		return err
	}
	e.lastHash, e.lastApply = hash, now
	e.clear(ctx, "nft", "The firewall table was written again.")
	return nil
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

// ListCount returns how many blocklist networks the table holds.
func (e *Engine) ListCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.listCount
}

// Summary is the daily alert's content.
func (e *Engine) Summary(since int64) alerts.Summary {
	var s alerts.Summary
	bans, _ := e.St.AllBans()
	for _, b := range bans {
		if b.Source == "rule" && b.Created >= since {
			s.Bans = append(s.Bans, alerts.SummaryBan{Network: b.Network, Rule: b.Rule, Reason: b.Reason})
		}
	}
	sort.Slice(s.Bans, func(i, j int) bool { return s.Bans[i].Network < s.Bans[j].Network })
	ds, _ := e.St.DecisionsSince(since)
	for _, d := range ds {
		sb := alerts.SummaryBan{Network: d.Network, Rule: d.Rule, Reason: d.Reason}
		switch {
		case d.Protected != "":
			sb.Reason = d.Protected
			s.Protected = append(s.Protected, sb)
		case !d.Applied:
			s.WouldBan = append(s.WouldBan, sb)
		}
	}
	return s
}

// Run calls step every second until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for i := 0; ; i++ {
		e.step(ctx, i)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Pending returns what the latest evaluation would ban in dry run.
func (e *Engine) Pending() []store.Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]store.Decision{}, e.pending...)
}

// ProtectedHits returns what the latest evaluation would have banned but for protection.
func (e *Engine) ProtectedHits() []store.Decision {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]store.Decision{}, e.protected...)
}

// LastCheck returns when the rules last ran and how many bans that run added.
func (e *Engine) LastCheck() (int64, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lastCheck, e.lastNew
}

// Rewrite forces the table to be written at the next Reconcile.
func (e *Engine) Rewrite() {
	e.mu.Lock()
	e.lastHash = [32]byte{}
	e.mu.Unlock()
}

// banEnd returns when a rule ban on step b.Strikes ends, counted from when the step started:
// nil for good (the third step, escalation off, or a ban that is not a rule ban).
func banEnd(st store.Settings, b *store.Ban) *int64 {
	if !st.Escalate || b.Source != "rule" {
		return nil
	}
	var d int
	switch b.Strikes {
	case 1:
		d = st.FirstDays
	case 2:
		d = st.SecondDays
	default:
		return nil
	}
	start := b.Started
	if start == 0 {
		start = b.Created
	}
	end := start + int64(d)*86400
	return &end
}

// ApplyBanLengths sets the end dates of current rule bans from the ban length
// settings, after the owner changed them.
func (e *Engine) ApplyBanLengths() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.applyBanLengths(true)
}

// applyBanLengths gives rule bans without a step their first one (a range its
// second), with its end date. With all, it also recomputes every rule ban's end date.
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
		if b.Source != "rule" || b.HandSet || (b.Strikes > 0 && !all) {
			continue
		}
		if b.Strikes == 0 {
			b.Started = e.now()
			b.Strikes = 1
			if b.Rule == "range" {
				b.Strikes = 2
			}
		}
		b.Expires = banEnd(st, &b)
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
	v, err := e.St.Get("off")
	return v == "1", err
}

// SetOff turns bouncer off (deletes its table) or on (writes it again).
func (e *Engine) SetOff(ctx context.Context, off bool) error {
	v := ""
	if off {
		v = "1"
	}
	if err := e.St.Put("off", v); err != nil {
		return err
	}
	e.mu.Lock()
	e.lastHash = [32]byte{}
	e.mu.Unlock()
	if off {
		e.Log.Info("turned off: firewall table removed")
	} else {
		e.Log.Info("turned on")
	}
	return e.Reconcile(ctx)
}

// maybeMistake: rules that can catch legitimate people or servers. Their bans
// are reported at once, so the owner can lift one; the others wait for the
// daily summary.
var maybeMistake = map[string]bool{"login": true, "web": true, "owndomain": true, "range": true}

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
		text += ": " + e.PageURL
	}
	text += "."
	e.Alerts.Notify(ctx, "bouncer banned "+alerts.ShowNet(b.Network)+" (could be a mistake)", text)
}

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
	if full || retry {
		if err := e.Reconcile(ctx); err != nil {
			e.Log.Warn("reconcile", "err", err)
		}
	}
	if full {
		if e.Alerts != nil {
			e.Alerts.MaybeDaily(ctx, e.Summary)
		}
		if now := e.now(); now-e.lastPrune >= 86400 {
			if n, err := e.St.PruneEvents(now - 90*86400); err != nil {
				e.Log.Warn("prune", "err", err)
			} else if n > 0 {
				e.Log.Info("pruned old events", "events", n)
			}
			e.lastPrune = now
		}
	}
}

// addBans puts the bans just decided into the live table. When that fails the
// next step writes the whole table instead.
func (e *Engine) addBans(ds []store.Decision) {
	var ps []netip.Prefix
	for _, d := range ds {
		if !d.Applied {
			continue
		}
		if p, err := detect.ParsePrefix(d.Network); err == nil {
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
	// the live table now differs from the last full write: the next one must
	// not be skipped as unchanged (it also undoes an add an unban raced)
	e.mu.Lock()
	e.lastHash = [32]byte{}
	e.mu.Unlock()
}
