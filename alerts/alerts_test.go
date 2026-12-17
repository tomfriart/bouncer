package alerts

import (
	"context"
	"errors"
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
	s := Summary{
		Bans:      []SummaryBan{{"203.0.113.5/32", "ssh", "r"}, {"203.0.113.6/32", "ssh", "r"}, {"198.51.100.0/24", "range", "r"}},
		Protected: []SummaryBan{{"192.0.2.9/32", "web", "home connection (x)"}},
	}
	title, text := FormatSummary(s)
	if title == "" || !strings.Contains(text, "3 new bans") || !strings.Contains(text, "ssh 2") || !strings.Contains(text, "203.0.113.5: r") ||
		!strings.Contains(text, "192.0.2.9: ") || strings.Contains(text, "/32") || !strings.Contains(text, "198.51.100.0/24") {
		t.Fatalf("%q\n%s", title, text)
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
