// Package alerts sends bouncer's alerts: a problem once when it starts (and
// once when it is over), and one summary a day.
package alerts

import (
	"context"
	"fmt"
	"net/netip"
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
	What    string `json:"what,omitempty"`    // what it asked for first: a path, a name, a user agent
	Country string `json:"country,omitempty"` // two letters, "" when unknown
	Owner   string `json:"owner,omitempty"`   // who runs the network ("Google"), "" when unknown
	Times   int    `json:"times,omitempty"`   // protected: the requests that would have banned it
}

type Summary struct {
	Bans      []SummaryBan // new bans
	Protected []SummaryBan // would have been banned, but protected
	WouldBan  []SummaryBan // dry run: would have been banned
	DryRun    bool
	Problems  []string // what is wrong right now, in a sentence each
	Suggested int      // probe patterns waiting in Settings
	Active    int      // bans in force now
	Ended     int      // bans that ended in the 24 hours
	Dropped   uint64   // packets dropped in the 24 hours; 0 when unknown
	Blocking  int      // active bans that blocked something in the 24 hours
	Triage    string   // Triage's line: what it did in the 24 hours; "": nothing
	Short     int      // bans of less than a day in the 24 hours, not in Bans or Ended
	ShortBack int      // those of an address that came back after one
	Learned   []string // what changed by itself in the 24 hours, each in a few words
	Week      *Week    // Mondays: how well bouncer judges
	PageURL   string
}

// Week is the score of the last seven days, and of the seven before.
type Week struct{ Now, Before Score }

// Score is how well bouncer judged in a week.
type Score struct {
	Wrong            int // bans the owner said hit a person
	Banned, Certain  int // addresses the rules banned, and those on certain evidence
	Short, ShortBack int // bans of less than a day, and those of an address that came back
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

// family is a well-known target: paths that start with prefix are shown as
// show, with a label.
type family struct{ prefix, show, label string }

var families = []family{
	{"/boaform/", "/boaform/…", "router logins"},
	{"/hnap1", "/hnap1", "router logins"},
	{"/cgi-bin/", "/cgi-bin/…", "router and CGI scripts"},
	{"/wp-", "/wp-…", "WordPress"},
	{"/wordpress", "/wordpress/…", "WordPress"},
	{"/xmlrpc.php", "/xmlrpc.php", "WordPress"},
	{"/.git", "/.git/…", "Git files"},
	{"/.env", "/.env…", "secrets files"},
	{"/.aws", "/.aws/…", "cloud keys"},
	{"/phpinfo.php", "/phpinfo.php", "PHP info"},
	{"/info.php", "/info.php", "PHP info"},
	{"/vendor/phpunit", "/vendor/phpunit/…", "PHPUnit exploit"},
	{"/actuator", "/actuator/…", "Spring Boot"},
	{"/owa/", "/owa/…", "Exchange"},
	{"/ecp/", "/ecp/…", "Exchange"},
	{"/remote/", "/remote/…", "VPN logins"},
	{"/geoserver", "/geoserver/…", "GeoServer"},
	{"/phpmyadmin", "/phpmyadmin/…", "phpMyAdmin"},
	{"/docker-compose", "/docker-compose…", "Docker files"},
}

// ruleTitles name what a rule catches, for bans with nothing better to show.
var ruleTitles = map[string]string{
	"scan": "port scans", "ssh": "SSH password guessing", "sshuser": "SSH logins as unused names",
	"login": "failed logins", "web": "refused web requests", "multi": "several kinds of attack",
	"range": "ranges with many attackers", "burst": "bursts of refused requests", "exploit": "exploit strings",
	"agent": "scanner tools", "probe": "probes", "nohost": "unknown site names",
	"owndomain": "unknown names under your domains", "trap": "trap ports", "trapname": "trap names", "waf": "blocks by CrowdSec's web firewall",
}

// tools are scanner names looked for in a user agent.
var tools = []string{"zgrab", "masscan", "nmap", "nuclei", "sqlmap", "nikto", "censys", "l9explore", "wpscan",
	"gobuster", "ffuf", "httpx", "python-requests", "go-http-client", "curl", "wget"}

// foldDigits writes runs of 3 or more digits as *, so numbered names group.
func foldDigits(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		j := i
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		switch {
		case j-i >= 3:
			b.WriteByte('*')
			i = j
		case j > i:
			b.WriteString(s[i:j])
			i = j
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

// target says what a ban was after, as a short key to group by, and a label
// for well-known ones.
func target(rule, what string) (key, label string) {
	w := strings.TrimSpace(what)
	if code, rest, ok := strings.Cut(w, " "); ok && len(code) == 3 && strings.Trim(code, "0123456789") == "" && strings.HasPrefix(rest, "/") {
		w = rest
	}
	if strings.HasPrefix(w, "/") {
		w, _, _ = strings.Cut(strings.ToLower(w), "?")
		for _, f := range families {
			if strings.HasPrefix(w, f.prefix) {
				return f.show, f.label
			}
		}
		if i := strings.Index(w[1:], "/"); i >= 0 {
			return foldDigits(w[:i+2]) + "…", ""
		}
		return foldDigits(w), ""
	}
	switch {
	case rule == "agent" && w != "":
		low := strings.ToLower(w)
		for _, t := range tools {
			if strings.Contains(low, t) {
				return t, "scanner tool"
			}
		}
		if len(w) > 40 {
			w = w[:40] + "…"
		}
		return w, "scanner tool"
	case rule == "trap" && w != "":
		return "trap port " + w, ""
	case rule == "trapname" && w != "":
		return "trap name " + w, ""
	case strings.HasPrefix(w, "method "):
		return "made-up " + w, ""
	case w != "" && func() bool { _, err := netip.ParseAddr(w); return err == nil }():
		return "your server's bare address", ""
	case (rule == "nohost" || rule == "owndomain") && w != "":
		return "unknown name " + w, ""
	}
	if t, ok := ruleTitles[rule]; ok {
		return t, ""
	}
	return rule, ""
}

// thousands writes 2760 as 2,760.
func thousands(n uint64) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

const (
	summaryRows      = 7 // rows of "what they were after" before the rest is folded
	summaryCountries = 5
)

// FormatSummary writes the daily message: what needs the owner first, then
// what the bans were after, where they came from, and the totals. An empty
// title means nothing to say.
func FormatSummary(s Summary) (title, text string) {
	var look []string
	look = append(look, s.Problems...)
	if s.DryRun {
		look = append(look, fmt.Sprintf("Dry run is on: %s would have been banned.", plural(len(s.WouldBan), "address", "addresses")))
	}
	for _, p := range s.Protected {
		key, _ := target(p.Rule, p.What)
		line := fmt.Sprintf("%s, %s: %s", ShowNet(p.Network), p.Reason, key)
		if p.Times > 1 {
			line += fmt.Sprintf(", %d times", p.Times)
		}
		look = append(look, line+". Not banned: it's protected.")
	}
	if s.Suggested > 0 {
		look = append(look, plural(s.Suggested, "suggested probe pattern waits", "suggested probe patterns wait")+" in Settings.")
	}
	all := append(append([]SummaryBan{}, s.Bans...), s.WouldBan...)
	if len(all) == 0 && len(look) == 0 && s.Short == 0 && len(s.Learned) == 0 && s.Week == nil {
		return "", ""
	}

	news := "no new bans"
	if len(s.Bans) > 0 {
		news = plural(len(s.Bans), "new ban", "new bans")
	}
	title = "bouncer: " + news + " · nothing to look at"
	if len(look) > 0 {
		title = fmt.Sprintf("bouncer: %s · %d to look at", news, len(look))
	}

	var b strings.Builder
	if len(look) > 0 {
		b.WriteString("To look at\n")
		for _, l := range look {
			b.WriteString("• " + l + "\n")
		}
		b.WriteString("\n")
	}

	if len(all) > 0 {
		type group struct {
			key, label string
			n          int
		}
		byKey := map[string]*group{}
		var groups []*group
		countries := map[string]int{}
		owners := map[string]int{}
		for _, x := range all {
			k, l := target(x.Rule, x.What)
			g := byKey[k]
			if g == nil {
				g = &group{key: k, label: l}
				byKey[k] = g
				groups = append(groups, g)
			}
			g.n++
			if x.Country != "" && x.Country != "??" {
				countries[x.Country]++
			}
			if x.Owner != "" {
				owners[x.Owner]++
			}
		}
		sort.Slice(groups, func(i, j int) bool {
			a, c := groups[i], groups[j]
			if a.n != c.n {
				return a.n > c.n
			}
			if (a.label != "") != (c.label != "") {
				return a.label != ""
			}
			return a.key < c.key
		})
		shown := groups
		if len(groups) > summaryRows+1 {
			shown = groups[:summaryRows]
		}
		b.WriteString("What they were after\n")
		for _, g := range shown {
			fmt.Fprintf(&b, "%d  %s", g.n, g.key)
			if g.label != "" {
				fmt.Fprintf(&b, " (%s)", g.label)
			}
			b.WriteString("\n")
		}
		if rest := groups[len(shown):]; len(rest) > 0 {
			n, keys := 0, []string{}
			for i, g := range rest {
				n += g.n
				if i < 4 {
					keys = append(keys, g.key)
				}
			}
			if len(rest) > 4 {
				keys = append(keys, "…")
			}
			fmt.Fprintf(&b, "%d  other: %s\n", n, strings.Join(keys, ", "))
		}

		if len(countries) > 0 {
			codes := make([]string, 0, len(countries))
			for c := range countries {
				codes = append(codes, c)
			}
			sort.Slice(codes, func(i, j int) bool {
				if countries[codes[i]] != countries[codes[j]] {
					return countries[codes[i]] > countries[codes[j]]
				}
				return codes[i] < codes[j]
			})
			var parts []string
			for _, c := range codes[:min(summaryCountries, len(codes))] {
				parts = append(parts, fmt.Sprintf("%s %d", c, countries[c]))
			}
			line := "\nFrom: " + strings.Join(parts, ", ")
			if rest := len(codes) - summaryCountries; rest > 0 {
				line += ", and " + plural(rest, "other country", "other countries")
			}
			b.WriteString(line + "\n")
		}
		if len(owners) > 0 {
			names := make([]string, 0, len(owners))
			for o := range owners {
				names = append(names, o)
			}
			sort.Slice(names, func(i, j int) bool {
				if owners[names[i]] != owners[names[j]] {
					return owners[names[i]] > owners[names[j]]
				}
				return names[i] < names[j]
			})
			var parts []string
			for _, o := range names[:min(summaryCountries, len(names))] {
				parts = append(parts, fmt.Sprintf("%s %d", o, owners[o]))
			}
			line := "Networks: " + strings.Join(parts, ", ")
			if len(countries) == 0 {
				line = "\n" + line // a blank line before, as before From
			}
			if rest := len(names) - summaryCountries; rest > 0 {
				line += fmt.Sprintf(", and %d other", rest)
				if rest > 1 {
					line += "s"
				}
			}
			b.WriteString(line + "\n")
		}
	}

	if s.Short > 0 || len(s.Learned) > 0 {
		if len(all) > 0 {
			b.WriteString("\n")
		}
		if s.Short > 0 {
			back := "none"
			if s.ShortBack > 0 {
				back = fmt.Sprint(s.ShortBack)
			}
			fmt.Fprintf(&b, "Short bans: %d, %s came back\n", s.Short, back)
		}
		if len(s.Learned) > 0 {
			b.WriteString("Learned last night: " + strings.Join(s.Learned, "; ") + "\n")
		}
		b.WriteString("\n")
	}

	now := fmt.Sprintf("Now: %s (%d new, %d ended)", plural(s.Active, "active ban", "active bans"), len(s.Bans), s.Ended)
	if s.Blocking > 0 {
		now += fmt.Sprintf(" · %d blocked traffic", s.Blocking)
	}
	if s.Dropped > 0 {
		now += " · " + thousands(s.Dropped) + " packets dropped"
	}
	b.WriteString(now + "\n")
	if s.Triage != "" {
		b.WriteString(s.Triage + "\n")
	}
	if s.Week != nil {
		b.WriteString("\n" + s.Week.text() + "\n")
	}
	if s.PageURL != "" {
		b.WriteString("Open bouncer: " + s.PageURL + "\n")
	}
	return title, strings.TrimRight(b.String(), "\n")
}

// text is the score, each number next to the week before. A share of nothing
// says so.
func (w Week) text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Last week, and the week before\nWrong bans: %d (was %d)\n", w.Now.Wrong, w.Before.Wrong)
	share := func(what, none string, n, of, was, wasOf int) {
		if of == 0 && wasOf == 0 {
			return
		}
		now, before := none, none+" the week before"
		if of > 0 {
			now = fmt.Sprintf("%d%%", 100*n/of) // rounded down: 100% is all of them
		}
		if wasOf > 0 {
			before = fmt.Sprintf("was %d%%", 100*was/wasOf)
		}
		fmt.Fprintf(&b, "%s: %s (%s)\n", what, now, before)
	}
	share("Bans on certain evidence", "no bans", w.Now.Certain, w.Now.Banned, w.Before.Certain, w.Before.Banned)
	share("Short bans that came back", "no short bans", w.Now.ShortBack, w.Now.Short, w.Before.ShortBack, w.Before.Short)
	return b.String()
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
