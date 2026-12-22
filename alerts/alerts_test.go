package alerts

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

type memKV map[string]string

func (m memKV) Get(k string) (string, error) { return m[k], nil }
func (m memKV) Put(k, v string) error        { m[k] = v; return nil }

type sent struct{ title, text string }

type fakeCh struct {
	msgs []sent
	err  error
}

func (f *fakeCh) send(ctx context.Context, title, text string, urgent bool) error {
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, sent{title, text})
	return nil
}

func setup(now *time.Time) (*Alerter, *fakeCh, *fakeCh) {
	a, b := &fakeCh{}, &fakeCh{}
	al := &Alerter{KV: memKV{}, Now: func() int64 { return now.Unix() }, Loc: time.UTC, Hour: 8,
		Channels: func() []Channel { return []Channel{{"ntfy", a.send}, {"discord", b.send}} }}
	return al, a, b
}

func TestProblemOnce(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	al, a, b := setup(&now)
	ctx := context.Background()
	al.Problem(ctx, "nft", "Firewall not written", "nft said no")
	al.Problem(ctx, "nft", "Firewall not written", "nft said no")
	if len(a.msgs) != 1 || len(b.msgs) != 1 || a.msgs[0].title != "Firewall not written" {
		t.Fatalf("ntfy %v discord %v", a.msgs, b.msgs)
	}
}

func TestClearSendsResolved(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	al, a, _ := setup(&now)
	ctx := context.Background()
	al.Clear(ctx, "nft", "fine again") // nothing raised: nothing sent
	if len(a.msgs) != 0 {
		t.Fatalf("sent %v", a.msgs)
	}
	al.Problem(ctx, "nft", "Firewall not written", "x")
	al.Clear(ctx, "nft", "The firewall table was written again.")
	al.Clear(ctx, "nft", "The firewall table was written again.")
	if len(a.msgs) != 2 || !strings.HasPrefix(a.msgs[1].title, "Resolved") {
		t.Fatalf("msgs %v", a.msgs)
	}
	al.Problem(ctx, "nft", "Firewall not written", "x")
	if len(a.msgs) != 3 {
		t.Fatal("a problem after it cleared was not sent again")
	}
}

func TestSendFailureRetries(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	al, a, b := setup(&now)
	ctx := context.Background()
	a.err = errors.New("down")
	al.Problem(ctx, "reader:sshd", "SSH log silent", "x")
	a.err = nil
	al.Problem(ctx, "reader:sshd", "SSH log silent", "x")
	if len(a.msgs) != 1 || len(b.msgs) != 1 {
		t.Fatalf("ntfy %d discord %d", len(a.msgs), len(b.msgs))
	}
}

func TestDailyOncePerDay(t *testing.T) {
	now := time.Date(2026, 12, 13, 7, 59, 0, 0, time.UTC)
	al, a, _ := setup(&now)
	ctx := context.Background()
	builds := 0
	build := func(since int64) Summary {
		builds++
		if since != now.Unix()-86400 {
			t.Fatalf("since %d", since)
		}
		return Summary{Bans: []SummaryBan{{Network: "203.0.113.5/32", Rule: "ssh", Reason: "5 failed SSH logins within 10 minutes"}}}
	}
	for _, at := range []time.Time{
		time.Date(2026, 12, 13, 7, 59, 0, 0, time.UTC),
		time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 13, 20, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 14, 8, 1, 0, 0, time.UTC),
	} {
		now = at
		al.MaybeDaily(ctx, build)
	}
	if builds != 2 || len(a.msgs) != 2 {
		t.Fatalf("builds %d sent %d", builds, len(a.msgs))
	}
}

func TestDailyEmptyNotSent(t *testing.T) {
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	al, a, _ := setup(&now)
	al.MaybeDaily(context.Background(), func(int64) Summary { return Summary{} })
	if len(a.msgs) != 0 {
		t.Fatalf("sent %v", a.msgs)
	}
}

func TestFormatSummaryEmpty(t *testing.T) {
	if title, _ := FormatSummary(Summary{}); title != "" {
		t.Fatalf("title %q", title)
	}
}

func TestFormatSummary(t *testing.T) {
	var s Summary
	add := func(n int, rule, what, country string) {
		for i := 0; i < n; i++ {
			s.Bans = append(s.Bans, SummaryBan{Network: fmt.Sprintf("203.0.113.%d/32", len(s.Bans)+1), Rule: rule, What: what, Country: country})
		}
	}
	add(5, "probe", "/boaform/admin/formLogin", "US")
	add(1, "probe", "/boaform/x", "AR")
	add(3, "probe", "/wp-admin/install.php?step=1", "IN")
	add(1, "probe", "/nms_probe_216019.aspx", "US")
	add(1, "probe", "/nms_probe_400877.aspx", "US")
	add(2, "agent", "Mozilla/5.0 zgrab/0.x", "US")
	add(1, "exploit", "404 /cgi-bin/luci", "")
	add(1, "probe", "/info.php", "BE")
	add(1, "probe", "/docker-compose.yml", "VE")
	add(1, "probe", "/a.php", "VE")
	add(1, "probe", "/b.php", "CN")
	add(1, "ssh", "root", "CN")
	add(1, "owndomain", "old.example.com", "DE")
	s.Protected = []SummaryBan{
		{Network: "192.0.2.9/32", Rule: "trapname", Reason: "home connection (home.example.net)", What: "trap.example.com", Times: 6},
	}
	s.Problems = []string{"Can't read the sshd log: permission denied"}
	s.Suggested = 2
	s.Active, s.Ended, s.Dropped = 198, 38, 2760
	s.PageURL = "http://192.0.2.1:47233/"
	title, text := FormatSummary(s)
	if title != "bouncer: 20 new bans · 3 to look at" {
		t.Fatalf("title %q", title)
	}
	for _, want := range []string{
		"To look at\n",
		"Can't read the sshd log: permission denied",
		"192.0.2.9, home connection (home.example.net): trap name trap.example.com, 6 times. Not banned: it's protected.",
		"2 suggested probe patterns wait in Settings.",
		"What they were after\n",
		"6  /boaform/… (router logins)\n",
		"3  /wp-… (WordPress)\n",
		"2  /nms_probe_*.aspx\n",
		"2  zgrab (scanner tool)\n",
		"1  /cgi-bin/… (router and CGI scripts)\n",
		"From: US 9, IN 3, CN 2, VE 2, AR 1, and 2 other countries",
		"Now: 198 active bans (20 new, 38 ended) · 2,760 packets dropped",
		"Open bouncer: http://192.0.2.1:47233/",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in\n%s", want, text)
		}
	}
	// the singles beyond the shown rows fold into one line
	if !strings.Contains(text, " other: ") || strings.Contains(text, "203.0.113.") || strings.Contains(text, "/32") {
		t.Errorf("rows\n%s", text)
	}
	if strings.Index(text, "To look at") > strings.Index(text, "What they were after") {
		t.Error("order")
	}
}

func TestFormatSummaryQuiet(t *testing.T) {
	s := Summary{Bans: []SummaryBan{{Network: "198.51.100.0/24", Rule: "range", Reason: "r"}}, Active: 1}
	title, text := FormatSummary(s)
	if title != "bouncer: 1 new ban · nothing to look at" || strings.Contains(text, "To look at") || strings.Contains(text, "packets") ||
		!strings.Contains(text, "1  ranges with many attackers\n") {
		t.Fatalf("%q\n%s", title, text)
	}
	// dry run: the would-be bans are what they were after
	s = Summary{WouldBan: []SummaryBan{{Network: "203.0.113.5/32", Rule: "probe", What: "/.env"}}, DryRun: true}
	title, text = FormatSummary(s)
	if title != "bouncer: no new bans · 1 to look at" || !strings.Contains(text, "Dry run is on: 1 address would have been banned.") ||
		!strings.Contains(text, "1  /.env… (secrets files)") {
		t.Fatalf("%q\n%s", title, text)
	}
	// only something to look at: still sent
	if title, _ := FormatSummary(Summary{Suggested: 1}); title != "bouncer: no new bans · 1 to look at" {
		t.Fatalf("%q", title)
	}
}

func TestTarget(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"probe", "/.git/config"}:        "/.git/…",
		{"probe", "/Admin/Config.php"}:   "/admin/…",
		{"probe", "/x_123456.php?a=1"}:   "/x_*.php",
		{"web", "404 /favicon.ico"}:      "/favicon.ico",
		{"agent", "curl/8.0"}:            "curl",
		{"agent", "SomeOddBot 1.0"}:      "SomeOddBot 1.0",
		{"trap", "tcp/999"}:              "trap port tcp/999",
		{"nohost", "203.0.113.1"}:        "your server's bare address",
		{"owndomain", "old.example.com"}: "unknown name old.example.com",
		{"scan", "tcp/22"}:               "port scans",
		{"multi", ""}:                    "several kinds of attack",
		{"probe", "203.0.113.1"}:         "your server's bare address",
		{"probe", "method ODGF"}:         "made-up method ODGF",
		{"probe", "www.example.com"}:     "probes",
		{"newrule", ""}:                  "newrule",
	} {
		if got, _ := target(in[0], in[1]); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}

func TestNotifyEveryTime(t *testing.T) {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	al, a, b := setup(&now)
	al.Notify(context.Background(), "t", "x")
	al.Notify(context.Background(), "t", "x")
	if len(a.msgs) != 2 || len(b.msgs) != 2 {
		t.Fatalf("ntfy %v discord %v", a.msgs, b.msgs)
	}
}
func TestShowNet(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.5/32": "203.0.113.5", "198.51.100.0/24": "198.51.100.0/24",
		"2001:db8::1/128": "2001:db8::1", "2001:db8::/32": "2001:db8::/32", "2001:db8:1:2::/64": "2001:db8:1:2::/64",
		"203.0.113.5": "203.0.113.5",
	} {
		if got := ShowNet(in); got != want {
			t.Errorf("%s: got %s", in, got)
		}
	}
}

// The summary names who runs the banned networks, the five biggest.
func TestFormatSummaryOwners(t *testing.T) {
	var s Summary
	for i, o := range []string{"Google", "Google", "Google", "DigitalOcean", "DigitalOcean", "Microsoft", "OVH", "Hetzner Online", "Contabo", "", ""} {
		s.Bans = append(s.Bans, SummaryBan{Network: fmt.Sprintf("203.0.113.%d/32", i+1), Rule: "probe", What: "/.env", Owner: o})
	}
	_, text := FormatSummary(s)
	if !strings.Contains(text, "Networks: Google 3, DigitalOcean 2, Contabo 1, Hetzner Online 1, Microsoft 1, and 1 other\n") {
		t.Fatalf("no networks line in\n%s", text)
	}
	s.Bans = s.Bans[9:] // owners unknown: no line
	if _, text = FormatSummary(s); strings.Contains(text, "Networks:") {
		t.Fatalf("networks line without owners:\n%s", text)
	}
}

// The summary says how many bans blocked something that day.
func TestFormatSummaryBlocking(t *testing.T) {
	s := Summary{Active: 200, Blocking: 57, Bans: []SummaryBan{{Network: "203.0.113.5/32", Rule: "probe", What: "/.env"}}}
	if _, text := FormatSummary(s); !strings.Contains(text, "Now: 200 active bans (1 new, 0 ended) · 57 blocked traffic") {
		t.Fatalf("text\n%s", text)
	}
}

// The summary carries Triage's line after Now.
func TestFormatSummaryTriage(t *testing.T) {
	s := Summary{Active: 3, Triage: "Triage: 2 bots banned, 1 person spared, 1 waiting for review", Bans: []SummaryBan{{Network: "203.0.113.5/32", Rule: "probe", What: "/.env"}}}
	if _, text := FormatSummary(s); !strings.Contains(text, "Now: 3 active bans (1 new, 0 ended)\nTriage: 2 bots banned, 1 person spared, 1 waiting for review") {
		t.Fatalf("text\n%s", text)
	}
}

// Short bans and what was learned have a line each; Mondays end with the score.
func TestFormatSummaryShort(t *testing.T) {
	s := Summary{Active: 312, Ended: 21, Bans: []SummaryBan{{Network: "203.0.113.5/32", Rule: "probe", What: "/.env"}}, PageURL: "http://192.0.2.1:47233/",
		Short: 14, ShortBack: 3, Learned: []string{"unknown names 6 → 5 (no person did more than 2)", "/x is normal here"},
		Week: &Week{Now: Score{Banned: 50, Certain: 47, Short: 14, ShortBack: 3}, Before: Score{Wrong: 4, Banned: 340, Certain: 311, Short: 10, ShortBack: 3}}}
	title, text := FormatSummary(s)
	want := "What they were after\n1  /.env… (secrets files)\n\n" +
		"Short bans: 14, 3 came back\nLearned last night: unknown names 6 → 5 (no person did more than 2); /x is normal here\n\n" +
		"Now: 312 active bans (1 new, 21 ended)\n\n" +
		"Last week, and the week before\nWrong bans: 0 (was 4)\nBans on certain evidence: 94% (was 91%)\nShort bans that came back: 21% (was 30%)\n\n" +
		"Open bouncer: http://192.0.2.1:47233/"
	if title != "bouncer: 1 new ban · nothing to look at" || text != want {
		t.Fatalf("%q\n%s\nwant\n%s", title, text, want)
	}
	for _, s := range []Summary{{Short: 1}, {Learned: []string{"/x is normal here"}}, {Week: &Week{Now: Score{Wrong: 1}}}} { // each worth a message by itself
		if title, _ := FormatSummary(s); title != "bouncer: no new bans · nothing to look at" {
			t.Errorf("%+v: %q", s, title)
		}
	}
	if _, text := FormatSummary(Summary{Short: 1}); !strings.HasPrefix(text, "Short bans: 1, none came back\n\nNow: ") {
		t.Errorf("one short ban:\n%s", text)
	}
}

// A week without bans says so, and says nothing about shares of nothing.
func TestFormatSummaryQuietWeek(t *testing.T) {
	week := func(now, before Score) string {
		_, text := FormatSummary(Summary{Week: &Week{Now: now, Before: before}})
		_, text, _ = strings.Cut(text, "Last week, and the week before\n")
		return text
	}
	if got, want := week(Score{}, Score{Banned: 3, Certain: 3, Short: 2, ShortBack: 1}), "Wrong bans: 0 (was 0)\nBans on certain evidence: no bans (was 100%)\nShort bans that came back: no short bans (was 50%)"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got, want := week(Score{Banned: 1000, Certain: 999}, Score{Wrong: 2}), "Wrong bans: 0 (was 2)\nBans on certain evidence: 99% (no bans the week before)"; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
