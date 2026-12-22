package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/home"
	"bouncer/store"
)

const days = int64(86400)

// fakeSource hands out queued events; its cursor counts the polls that had any.
type fakeSource struct {
	name  string
	queue []event.Event
	err   error
	polls int
}

func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	if f.err != nil {
		return nil, cursor, f.err
	}
	if len(f.queue) == 0 {
		return nil, cursor, nil
	}
	f.polls++
	evs := f.queue
	f.queue = nil
	return evs, fmt.Sprint(f.polls), nil
}

type fakeRunner struct {
	applyErr error
	json     string // what ListJSON answers; "": no table
	elemErr  error  // only for element changes
	deleted  int
	applied  []string
	checkErr error
	nat      [][]byte
	natErr   error
}

func (f *fakeRunner) Check(s string) error { return f.checkErr }
func (f *fakeRunner) Apply(s string) error {
	if f.elemErr != nil && strings.Contains(s, " element inet bouncer ") {
		return f.elemErr
	}
	if f.applyErr != nil {
		return f.applyErr
	}
	f.applied = append(f.applied, s)
	return nil
}
func (f *fakeRunner) Delete() error { f.deleted++; return nil }
func (f *fakeRunner) ListJSON() ([]byte, error) {
	if f.json != "" {
		return []byte(f.json), nil
	}
	return nil, errors.New("no table")
}
func (f *fakeRunner) ListNAT() ([][]byte, error) { return f.nat, f.natErr }
func (f *fakeRunner) last() string {
	if len(f.applied) == 0 {
		return ""
	}
	return f.applied[len(f.applied)-1]
}

// drops says whether the table holds a network now: the last whole table, and
// the changes after it.
func (f *fakeRunner) drops(network string) bool {
	in := false
	for _, s := range f.applied {
		for _, l := range strings.Split(s, "\n") {
			has := strings.Contains(l, " "+network+",") || strings.Contains(l, " "+network+" ")
			switch {
			case strings.Contains(l, "set ban4 "):
				in = has
			case strings.HasPrefix(l, "add element inet bouncer ban4 "):
				in = in || has
			case strings.HasPrefix(l, "delete element inet bouncer ban4 "):
				in = in && !has
			}
		}
	}
	return in
}

type sentMsg struct{ title, text string }

type env struct {
	e    *Engine
	st   *store.Store
	src  *fakeSource
	fw   *fakeRunner
	sent *[]sentMsg
	now  int64
	ctx  context.Context
	dns  *[]netip.Addr
}

func setup(t *testing.T, dryRun bool) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	s, _ := st.Settings()
	s.DryRun = dryRun
	st.SaveSettings(s)
	v := &env{st: st, src: &fakeSource{name: "sshd"}, fw: &fakeRunner{}, now: 1_800_000_000, ctx: context.Background()}
	sent := []sentMsg{}
	v.sent = &sent
	dns := []netip.Addr{netip.MustParseAddr("192.0.2.77")}
	v.dns = &dns
	clock := func() int64 { return v.now }
	res := &home.Resolver{Names: []string{"home.example.net"}, KV: st, Now: clock,
		Lookup: func(ctx context.Context, h string) ([]netip.Addr, error) { return *v.dns, nil }}
	res.Refresh(v.ctx)
	detect.SetHome(res.Covers)
	t.Cleanup(func() { detect.SetHome(nil) })
	al := &alerts.Alerter{KV: st, Now: clock, Channels: func() []alerts.Channel {
		return []alerts.Channel{{Name: "test", Send: func(ctx context.Context, title, text string, urgent bool) error {
			*v.sent = append(*v.sent, sentMsg{title, text})
			return nil
		}}}
	}}
	v.e = &Engine{St: st, Sources: []Source{v.src}, Table: &firewall.Table{R: v.fw}, Home: res, Alerts: al,
		Lists: func([]netip.Prefix) ([]firewall.List, int, error) { return nil, 0, nil }, LogGroup: 7, EnvProtectHosts: []string{"home.example.net"},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: clock}
	return v
}

func (v *env) ssh(ip string, n int) {
	for i := 0; i < n; i++ {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(n-i)*10, Kind: event.SSH, IP: ip, Detail: "root", Source: "sshd"})
	}
}

func (v *env) round(t *testing.T) {
	t.Helper()
	if err := v.e.Collect(v.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := v.e.Evaluate(v.ctx); err != nil {
		t.Fatal(err)
	}
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
}

func banSet(script string) string {
	for _, l := range strings.Split(script, "\n") {
		if strings.Contains(l, "set ban4 ") {
			return l
		}
	}
	return ""
}

func TestCollectAdvancesCursor(t *testing.T) {
	v := setup(t, true)
	v.ssh("203.0.113.5", 2)
	if err := v.e.Collect(v.ctx); err != nil {
		t.Fatal(err)
	}
	if c, _ := v.st.Cursor("sshd"); c != "1" {
		t.Fatalf("cursor %q", c)
	}
	if evs, _ := v.st.Events(store.EventQuery{}); len(evs) != 2 {
		t.Fatalf("events %d", len(evs))
	}
}

func TestEvaluateBansOutsideDryRun(t *testing.T) {
	v := setup(t, false)
	v.e.Hosting = func(string) bool { return true }
	v.ssh("203.0.113.5", 5)
	v.round(t)
	b, _ := v.st.BanByNetwork("203.0.113.5/32")
	if b == nil || !b.Active || b.Rule != "ssh" || len(b.EvidenceIDs) != 5 || b.Strikes != 0 || b.Step != 1 || b.Expires == nil || *b.Expires != v.now+60 { // a count: a minute since 0.28
		t.Fatalf("ban %+v", b)
	}
	if !strings.Contains(banSet(v.fw.last()), "203.0.113.5") {
		t.Fatalf("not in the table:\n%s", v.fw.last())
	}
}

func TestDryRunMakesNoRuleBans(t *testing.T) {
	v := setup(t, true)
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned in dry run: %+v", b)
	}
	if p := v.e.Pending(); len(p) != 1 || p[0].Network != "203.0.113.5/32" {
		t.Fatalf("pending %+v", p)
	}
	if strings.Contains(v.fw.last(), "203.0.113.5") {
		t.Fatal("in the table in dry run")
	}
}

func TestManualBanAppliedInDryRun(t *testing.T) {
	v := setup(t, true)
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	v.round(t)
	if !strings.Contains(banSet(v.fw.last()), "198.51.100.0/24") {
		t.Fatalf("manual ban not applied:\n%s", v.fw.last())
	}
}

func TestProtectedNeverInBanSet(t *testing.T) {
	v := setup(t, false)
	// a manual ban covering the home address is kept out of the table
	v.st.PutBan(&store.Ban{Network: "192.0.2.0/24", Source: "manual", Created: v.now, Active: true})
	v.round(t)
	if strings.Contains(banSet(v.fw.last()), "192.0.2") {
		t.Fatalf("protected network in the ban set:\n%s", v.fw.last())
	}
	if !strings.Contains(v.fw.last(), "192.0.2.77") {
		t.Fatal("home address not in the allow set")
	}
}

func TestProtectedDecisionRecordedOnce(t *testing.T) {
	v := setup(t, false)
	v.ssh("192.0.2.77", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("192.0.2.77/32"); b != nil {
		t.Fatalf("home banned: %+v", b)
	}
	ds, _ := v.st.Decisions(10)
	if len(ds) != 1 || ds[0].Applied || !strings.Contains(ds[0].Protected, "home connection") {
		t.Fatalf("decisions %+v", ds)
	}
	v.round(t)
	if ds, _ := v.st.Decisions(10); len(ds) != 1 {
		t.Fatalf("protected decision recorded again: %d", len(ds))
	}
}

func TestExpiry(t *testing.T) {
	v := setup(t, false)
	exp := v.now + 10
	v.st.PutBan(&store.Ban{Network: "203.0.113.9/32", Source: "manual", Created: v.now, Expires: &exp, Active: true})
	v.round(t)
	v.now += 11
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b.Active {
		t.Fatal("not expired")
	}
	if got := v.fw.last(); got != "delete element inet bouncer ban4 { 203.0.113.9/32 }\n" {
		t.Fatalf("expired ban not taken out: %q", got)
	}
}

func TestApplyOnlyOnChange(t *testing.T) {
	v := setup(t, true)
	v.round(t)
	v.round(t)
	if len(v.fw.applied) != 1 {
		t.Fatalf("applied %d times without a change", len(v.fw.applied))
	}
	v.st.PutBan(&store.Ban{Network: "203.0.113.9/32", Source: "manual", Created: v.now, Active: true})
	v.round(t)
	if len(v.fw.applied) != 2 {
		t.Fatalf("change not applied (%d)", len(v.fw.applied))
	}
	v.now += 601
	v.round(t)
	if len(v.fw.applied) != 3 {
		t.Fatal("not rewritten after 10 minutes")
	}
}

func TestNftFailureRaisesAlert(t *testing.T) {
	v := setup(t, true)
	v.fw.applyErr = errors.New("Error: syntax error")
	v.e.Reconcile(v.ctx)
	v.e.Reconcile(v.ctx)
	if len(*v.sent) != 1 || !strings.Contains((*v.sent)[0].title, "firewall") {
		t.Fatalf("sent %+v", *v.sent)
	}
	v.fw.applyErr = nil
	v.e.Reconcile(v.ctx)
	if len(*v.sent) != 2 || !strings.HasPrefix((*v.sent)[1].title, "Resolved") {
		t.Fatalf("sent %+v", *v.sent)
	}
}

func TestQuietLogNoAlert(t *testing.T) {
	v := setup(t, true)
	v.ssh("203.0.113.5", 1)
	v.e.Collect(v.ctx)
	v.now += 5 * 3600 // hours without a line is normal for some logs
	v.e.Collect(v.ctx)
	if len(*v.sent) != 0 {
		t.Fatalf("alert for a quiet log: %+v", *v.sent)
	}
	h := v.e.Health()
	if len(h) != 1 || h[0].Reads != 1 || !h[0].Polled {
		t.Fatalf("health %+v", h)
	}
}

func TestCheckDownAlert(t *testing.T) {
	v := setup(t, true)
	down := errors.New("nothing listens on 2022/tcp")
	var err error
	v.e.Checks = map[string]Check{"sshd": {What: "sshd listens on 2022/tcp", Run: func(context.Context) error { return err }}}
	v.e.RunChecks(v.ctx)
	if h := v.e.Health(); h[0].Check != "ok" || h[0].CheckText != "sshd listens on 2022/tcp" {
		t.Fatalf("health %+v", h)
	}
	err = down
	v.e.RunChecks(v.ctx)
	if h := v.e.Health(); h[0].Check != "down" || h[0].CheckText != down.Error() {
		t.Fatalf("health %+v", h)
	}
	v.now += 4 * 60
	v.e.RunChecks(v.ctx)
	if len(*v.sent) != 0 {
		t.Fatalf("alert before 5 min: %+v", *v.sent)
	}
	v.now += 2 * 60
	v.e.RunChecks(v.ctx)
	if len(*v.sent) != 1 || !strings.Contains((*v.sent)[0].title, "sshd") {
		t.Fatalf("sent %+v", *v.sent)
	}
	err = nil
	v.e.RunChecks(v.ctx)
	if len(*v.sent) != 2 || !strings.HasPrefix((*v.sent)[1].title, "Resolved") {
		t.Fatalf("sent %+v", *v.sent)
	}
}

func TestCheckWithoutRun(t *testing.T) {
	v := setup(t, true)
	v.e.Checks = map[string]Check{"sshd": {What: "only the log is read"}}
	v.e.RunChecks(v.ctx)
	if h := v.e.Health(); h[0].Check != "none" || h[0].CheckText != "only the log is read" {
		t.Fatalf("health %+v", h)
	}
}

func TestReaderErrorAlert(t *testing.T) {
	v := setup(t, true)
	v.src.err = errors.New("open /host/log/auth.log: no such file or directory")
	v.e.Collect(v.ctx)
	v.now += 6 * 60
	v.e.Collect(v.ctx)
	if len(*v.sent) != 1 {
		t.Fatalf("sent %+v", *v.sent)
	}
	if h := v.e.Health(); len(h) != 1 || h[0].Error == "" {
		t.Fatalf("health %+v", h)
	}
}

func TestHomeLookupFailingAlert(t *testing.T) {
	v := setup(t, true)
	v.e.Home.Lookup = func(ctx context.Context, h string) ([]netip.Addr, error) { return nil, errors.New("timeout") }
	v.e.Home.Refresh(v.ctx)
	v.now += 61 * 60
	v.e.Home.Refresh(v.ctx)
	v.e.Reconcile(v.ctx)
	if len(*v.sent) != 1 || !strings.Contains((*v.sent)[0].title, "home.example.net") {
		t.Fatalf("sent %+v", *v.sent)
	}
}

// Hard proof: 30 days, a year, then for good.
func TestRuleBansEscalate(t *testing.T) {
	v := setup(t, false)
	v.e.Hosting = func(string) bool { return true } // a hosting network: the long steps
	const ip, net = "203.0.113.42", "203.0.113.42/32"
	v.probe(ip)
	v.round(t)
	b, _ := v.st.BanByNetwork(net)
	if b == nil || b.Strikes != 1 || *b.Expires != v.now+30*days {
		t.Fatalf("first ban %+v", b)
	}
	v.now = *b.Expires
	v.round(t)
	v.now += 100
	v.probe(ip)
	v.round(t)
	b2, _ := v.st.BanByNetwork(net)
	if !b2.Active || b2.Strikes != 2 || b2.Expires == nil || *b2.Expires != b2.Created+365*days {
		t.Fatalf("second ban %+v", b2)
	}
	v.now = *b2.Expires
	v.round(t)
	v.now += 100
	v.probe(ip)
	v.round(t)
	if b3, _ := v.st.BanByNetwork(net); !b3.Active || b3.Strikes != 3 || b3.Expires != nil {
		t.Fatalf("third ban %+v", b3)
	}
}

// A range is banned only at a hosting provider, and briefly: many people can
// share it.
func TestRangeBanHostingOnlyAndShort(t *testing.T) {
	v := setup(t, false)
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4", "198.51.100.5"} { // 5 since 0.5
		v.st.PutBan(&store.Ban{Network: ip + "/32", Source: "rule", Rule: "ssh", Created: v.now - days, Active: true, Strikes: 1})
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("198.51.100.0/24"); b != nil {
		t.Fatalf("range of a home network banned: %+v", b)
	}
	v.e.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	v.round(t)
	b, _ := v.st.BanByNetwork("198.51.100.0/24")
	if b == nil || b.Strikes != 1 || b.Expires == nil || *b.Expires != v.now+3*days {
		t.Fatalf("range ban %+v", b)
	}
}

// Home and mobile addresses change hands: their bans are short and never for
// good. Unknown owners count as home.
func TestHomeNetworkBansShort(t *testing.T) {
	v := setup(t, false)
	const ip, net = "203.0.113.42", "203.0.113.42/32"
	for i, want := range []int64{3, 30, 30} {
		v.probe(ip)
		v.round(t)
		b, _ := v.st.BanByNetwork(net)
		if b == nil || !b.Active || b.Strikes != i+1 || b.Expires == nil || *b.Expires != b.Created+want*days {
			t.Fatalf("ban %d: %+v", i+1, b)
		}
		v.now = *b.Expires
		v.round(t)
		v.now += 100
	}
}

func TestEscalationOffKeepsBansForGood(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Escalate = false
	v.st.SaveSettings(s)
	v.probe("203.0.113.42")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b == nil || b.Expires != nil {
		t.Fatalf("ban %+v", b)
	}
}

func TestDailySummary(t *testing.T) {
	v := setup(t, false)
	v.e.Country = func(ip string) string { return map[string]string{"203.0.113.5": "NL"}[ip] }
	v.e.Owner = func(ip string) string { return map[string]string{"203.0.113.5": "Example Cloud"}[ip] }
	v.e.PageURL = "http://192.0.2.1:47233/"
	v.st.Put("dropped:ban", "100")
	v.e.Summary(v.now - days) // the first summary only notes the packet count
	v.now += 86400
	v.onStep(t, "203.0.113.5/32", 3) // the next one lasts a day
	v.ssh("203.0.113.5", 5)
	v.round(t)
	v.st.Put("dropped:ban", "350")
	sum := v.e.Summary(v.now - days)
	if len(sum.Bans) != 1 || sum.Bans[0].Network != "203.0.113.5/32" || sum.Bans[0].What != "root" || sum.Bans[0].Country != "NL" || sum.Bans[0].Owner != "Example Cloud" {
		t.Fatalf("summary %+v", sum)
	}
	if sum.Active != 1 || sum.Dropped != 250 || sum.PageURL != v.e.PageURL {
		t.Fatalf("summary %+v", sum)
	}
	// the next day: the ban was lifted, nothing new
	v.st.Unban("203.0.113.5/32", v.now+600)
	v.now += 86400 + 120
	sum = v.e.Summary(v.now - days)
	if len(sum.Bans) != 0 || sum.Active != 0 || sum.Ended != 1 {
		t.Fatalf("next day %+v", sum)
	}
}

// When the lists can't be read the table keeps the ones it has.
func TestListsErrorKeepsPrevious(t *testing.T) {
	v := setup(t, false)
	list := []firewall.List{{ID: 4, V4: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}
	var err error
	v.e.Lists = func([]netip.Prefix) ([]firewall.List, int, error) { return list, 1, err }
	if e := v.e.Reconcile(v.ctx); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(v.fw.last(), "192.0.2.0/24") {
		t.Fatalf("no list in %s", v.fw.last())
	}
	list, err = nil, errors.New("database is locked")
	if e := v.e.Reconcile(v.ctx); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(v.fw.last(), "192.0.2.0/24") {
		t.Fatalf("list dropped: %s", v.fw.last())
	}
}

// A protected address counts all its requests of the rule's kind in the day,
// not only those the rule needed; a summary sent by hand leaves the
// packet count of the morning one alone.
func TestDailySummaryProtectedTimes(t *testing.T) {
	v := setup(t, false)
	v.ssh("192.0.2.77", 8) // the home address: protected
	v.round(t)
	sum := v.e.SummaryNow()
	if len(sum.Protected) != 1 || sum.Protected[0].Times != 8 || sum.Protected[0].What != "root" {
		t.Fatalf("protected %+v", sum.Protected)
	}
	if v, _ := v.st.Get(droppedKey); v != "" {
		t.Fatalf("by hand saved %q", v)
	}
}

// A probe pattern on a path the sites answer for other visitors bans no one.
func TestProbeOnUsedPathNoBan(t *testing.T) {
	v := setup(t, false)
	v.e.Paths = &Paths{}
	v.e.Paths.Saw("app.example.com", "/admin/", "198.51.100.1", false, v.now-60)
	v.e.Paths.Saw("app.example.com", "/admin/", "198.51.100.2", false, v.now-60)
	v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 10, Kind: event.Probe, IP: "203.0.113.5", Detail: "/admin/", Source: "traefik"},
		{Time: v.now - 10, Kind: event.Probe, IP: "203.0.113.6", Detail: "/.env", Source: "traefik"}})
	if _, err := v.e.Evaluate(v.ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("banned for a used path: %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil {
		t.Fatal("hidden file not banned")
	}
}
