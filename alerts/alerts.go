// Package alerts sends bouncer's alerts: a problem once when it starts (and
// once when it is over), and one summary a day.
package alerts

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// KV stores small values; *store.Store satisfies it. An empty value is unset.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Channel is one alert channel (ntfy, Discord).
type Channel struct {
	Name string
	Send func(ctx context.Context, title, text string, urgent bool) error
}

type Alerter struct {
	KV       KV
	Channels func() []Channel // the configured channels, read at each send
	Now      func() int64
	Loc      *time.Location
	Hour     int // the daily summary goes out at or after this hour
	Log      interface{ Warn(string, ...any) }
	Limit    time.Duration // one send's time limit; default 15 s

	qmu     sync.Mutex
	queue   chan job
	busy    map[string]bool
	retryAt map[string]int64
}

func (a *Alerter) channels() []Channel {
	if a.Channels == nil {
		return nil
	}
	return a.Channels()
}

func (a *Alerter) warn(msg string, args ...any) {
	if a.Log != nil {
		a.Log.Warn(msg, args...)
	}
}

// Problem sends title/text once per channel until Clear. A channel that fails
// is tried again at the next call.
func (a *Alerter) Problem(ctx context.Context, key, title, text string) {
	for _, ch := range a.channels() {
		flag := "alert:" + ch.Name + ":" + key
		if v, _ := a.KV.Get(flag); v != "" {
			continue
		}
		ch := ch
		a.do(ctx, flag, func(ctx context.Context) bool {
			if v, _ := a.KV.Get(flag); v != "" {
				return true
			}
			if err := a.send(ctx, ch, title, text, true); err != nil {
				a.warn("alert", "channel", ch.Name, "err", err)
				return false
			}
			a.KV.Put(flag, "1")
			return true
		})
	}
}

// Clear sends "Resolved" on the channels that got the problem, and forgets it.
func (a *Alerter) Clear(ctx context.Context, key, text string) {
	for _, ch := range a.channels() {
		flag := "alert:" + ch.Name + ":" + key
		if v, _ := a.KV.Get(flag); v == "" {
			continue
		}
		ch := ch
		a.do(ctx, flag, func(ctx context.Context) bool {
			if v, _ := a.KV.Get(flag); v == "" {
				return true
			}
			if err := a.send(ctx, ch, "Resolved: "+key, text, false); err != nil {
				a.warn("alert", "channel", ch.Name, "err", err)
				return false
			}
			a.KV.Put(flag, "")
			return true
		})
	}
}

type SummaryBan struct {
	Network string `json:"network"`
	Rule    string `json:"rule"`
	Reason  string `json:"reason"`
}

type Summary struct {
	Bans      []SummaryBan // new bans
	Protected []SummaryBan // would have been banned, but protected
	WouldBan  []SummaryBan // dry run: would have been banned
}

// MaybeDaily sends the summary of the last 24 hours once a day, at or after Hour.
func (a *Alerter) MaybeDaily(ctx context.Context, build func(since int64) Summary) {
	loc := a.Loc
	if loc == nil {
		loc = time.Local
	}
	now := time.Unix(a.Now(), 0).In(loc)
	if now.Hour() < a.Hour {
		return
	}
	day := now.Format("2006-01-02")
	var todo []Channel
	for _, ch := range a.channels() {
		if v, _ := a.KV.Get("alert:" + ch.Name + ":daily"); v != day {
			todo = append(todo, ch)
		}
	}
	if len(todo) == 0 {
		return
	}
	a.do(ctx, "daily", func(ctx context.Context) bool {
		title, text := FormatSummary(build(now.Unix() - 86400))
		ok := true
		for _, ch := range todo {
			if title != "" {
				if err := a.send(ctx, ch, title, text, false); err != nil {
					a.warn("daily summary", "channel", ch.Name, "err", err)
					ok = false
					continue
				}
			}
			a.KV.Put("alert:"+ch.Name+":daily", day)
		}
		return ok
	})
}

// FormatSummary writes the daily message; an empty title means nothing to say.
func FormatSummary(s Summary) (title, text string) {
	if len(s.Bans)+len(s.Protected)+len(s.WouldBan) == 0 {
		return "", ""
	}
	var b strings.Builder
	section := func(head string, xs []SummaryBan) {
		if len(xs) == 0 {
			return
		}
		count := map[string]int{}
		for _, x := range xs {
			count[x.Rule]++
		}
		rules := make([]string, 0, len(count))
		for r := range count {
			rules = append(rules, r)
		}
		sort.Slice(rules, func(i, j int) bool {
			if count[rules[i]] != count[rules[j]] {
				return count[rules[i]] > count[rules[j]]
			}
			return rules[i] < rules[j]
		})
		parts := make([]string, len(rules))
		for i, r := range rules {
			parts[i] = fmt.Sprintf("%s %d", r, count[r])
		}
		fmt.Fprintf(&b, "%d %s (%s)\n", len(xs), head, strings.Join(parts, ", "))
		for i, x := range xs {
			if i == 10 {
				fmt.Fprintf(&b, "  … and %d more\n", len(xs)-10)
				break
			}
			fmt.Fprintf(&b, "  %s: %s\n", ShowNet(x.Network), x.Reason)
		}
	}
	section("new bans", s.Bans)
	section("would ban (dry run)", s.WouldBan)
	section("not banned, protected", s.Protected)
	title = fmt.Sprintf("bouncer: %d new bans in the last 24 hours", len(s.Bans))
	return title, strings.TrimRight(b.String(), "\n")
}

// Notify sends title/text to every channel, every time (an event, not a
// problem that stays until cleared).
func (a *Alerter) Notify(ctx context.Context, title, text string) {
	for _, ch := range a.channels() {
		ch := ch
		a.do(ctx, "", func(ctx context.Context) bool {
			if err := a.send(ctx, ch, title, text, true); err != nil {
				a.warn("alert", "channel", ch.Name, "err", err)
				return false
			}
			return true
		})
	}
}

// ShowNet writes a ban's network the way a person reads it: one address as
// itself (203.0.113.5), a range with its size (203.0.113.0/24).
func ShowNet(n string) string {
	if a, ok := strings.CutSuffix(n, "/32"); ok && !strings.Contains(a, ":") {
		return a
	}
	if a, ok := strings.CutSuffix(n, "/128"); ok {
		return a
	}
	return n
}
