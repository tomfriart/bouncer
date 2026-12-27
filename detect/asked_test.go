package detect

import (
	"fmt"
	"net/netip"
	"testing"

	"bouncer/event"
)

// ask adds a web request as the reader notes it: with its name and page.
func (b *evb) ask(at int64, k event.Kind, ip, host, page string) {
	detail := page
	switch k {
	case event.NoHost, event.TrapName:
		detail = host
	case event.Web:
		detail = "404 " + page
	}
	b.add(at, k, ip, detail)
	e := &b.evs[len(b.evs)-1]
	e.Host, e.Page = host, page
}

// ssh adds an SSH line of a connection.
func (b *evb) ssh(at int64, ip, port, detail string, tried bool) {
	b.add(at, event.SSH, ip, detail)
	e := &b.evs[len(b.evs)-1]
	e.Conn, e.Tried = port, tried
}

// scoreOf is what a rule counts for an address, nil when it counts nothing.
func scoreOf(t *testing.T, in Input, ip, rule string) *Score {
	t.Helper()
	in.Now = now
	a := netip.MustParseAddr(ip)
	for _, s := range Scores(in) {
		if s.Rule == rule && s.Network == Key(a).String() {
			return &s
		}
	}
	return nil
}

func ownSettings() Settings {
	st := DefaultSettings
	st.OwnDomains = []string{"example.com"}
	return st
}

func TestHarmless(t *testing.T) {
	for _, p := range []string{"", "/", "/favicon.ico", "/favicon-32x32.png", "/apple-touch-icon.png", "/apple-touch-icon-120x120-precomposed.png",
		"/robots.txt", "/sitemap.xml", "/security.txt", "/ads.txt", "/.well-known/security.txt", "/.well-known/apple-app-site-association"} {
		if !Harmless(p) {
			t.Errorf("%q counts as made up", p)
		}
	}
	for _, p := range []string{"/admin", "/index.html", "/favicon.ico/x", "/apple-touch-icon/x", "/robots.txt.bak", "/.env", "/.well-known/.env", "/.well-known"} {
		if Harmless(p) {
			t.Errorf("%q counts as harmless", p)
		}
	}
}

func TestPageFile(t *testing.T) {
	for _, p := range []string{"/app.js", "/a/b/main.mjs", "/x.css", "/x.css.map", "/config.json", "/site.webmanifest", "/i.png", "/i.jpg", "/i.jpeg",
		"/i.gif", "/i.svg", "/favicon.ico", "/i.webp", "/i.avif", "/f.woff", "/f.woff2", "/f.ttf", "/f.otf", "/f.eot"} {
		if !PageFile(p) {
			t.Errorf("%q is a file of a page", p)
		}
	}
	for _, p := range []string{"", "/", "/login", "/js", "/x.php", "/x.js/y", "/backup.zip", "/.vscode/settings.json", "/.git/config.json"} {
		if PageFile(p) {
			t.Errorf("%q is no file of a page", p)
		}
	}
}

func TestMailName(t *testing.T) {
	for h, want := range map[string]bool{"autodiscover.example.com": true, "autoconfig.example.com": true, "mta-sts.example.com": true,
		"openpgpkey.example.com": true, "mail.example.com": false, "myautodiscover.example.com": false, "example.com": false, "": false} {
		if MailName(h) != want {
			t.Errorf("%q: %v", h, !want)
		}
	}
}

// The ids in a page are taken out: a hundred of them are one request.
func TestPageWithoutIDs(t *testing.T) {
	for in, want := range map[string]string{
		"/rooms/!abc:example.org/send/12":                 "/rooms/*/send/*",
		"/rooms/%21abc%3aexample.org/state":               "/rooms/*/state",
		"/events/$dk3:example.org":                        "/events/*",
		"/profile/@user:example.org":                      "/profile/*",
		"/api/items/0b7e1c9a-5d2f-4c1e-9f00-aabbccddeeff": "/api/items/*",
		"/i/deadbeefdeadbeef":                             "/i/*",
		"/i/deadbeef":                                     "/i/deadbeef",
		"/2026/12/post":                                   "/*/*/post",
		"/v3/keys":                                        "/v3/keys",
		"/x/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaz":    "/x/*",
		"/index.php":                                      "/index.php",
		"/":                                               "/",
	} {
		if got := Page(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestAskedFor(t *testing.T) {
	for _, c := range []struct {
		ev   event.Event
		want Asked
	}{
		{event.Event{Kind: event.NoHost, Host: "old.example.com", Page: "/"}, Asked{"old.example.com", "/"}},
		{event.Event{Kind: event.NoHost, Host: "old.example.com", Page: "/favicon.ico"}, Asked{"old.example.com", "/"}}, // by themselves
		{event.Event{Kind: event.NoHost, Host: "old.example.com", Page: "/item/12"}, Asked{"old.example.com", "/item/*"}},
		{event.Event{Kind: event.Web, Host: "app.example.com", Page: "/x"}, Asked{"app.example.com", "/x"}},
		// a line from before 0.28 that couldn't be read: what its detail tells
		{event.Event{Kind: event.NoHost, Detail: "Old.Example.com:443"}, Asked{"old.example.com", "/"}},
		{event.Event{Kind: event.Web, Detail: "404 /Some/12"}, Asked{"", "/some/*"}},
		{event.Event{Kind: event.Probe, Detail: "/.env"}, Asked{"", "/.env"}},
	} {
		if got := AskedFor(c.ev); got != c.want {
			t.Errorf("%+v: %+v, want %+v", c.ev, got, c.want)
		}
	}
}

// The owner's phone on 21 December: the bare address, refreshed and refreshed.
// One name, at the default limit of 2 and without any "Your domains".
func TestRefreshingAddsNothing(t *testing.T) {
	var b evb
	for i := int64(0); i < 60; i++ {
		for _, p := range []string{"/", "/favicon.ico", "/apple-touch-icon-precomposed.png", "/apple-touch-icon.png"} {
			b.ask(now-i*10, event.NoHost, "203.0.113.5", "192.0.2.1", p)
		}
	}
	in := Input{Events: b.evs, Settings: DefaultSettings}
	s := scoreOf(t, in, "203.0.113.5", "nohost")
	if s == nil || s.Count != 1 || s.Need != 2 || s.Reason != "1 unknown name within 60 minutes" || len(s.EvidenceIDs) != 1 {
		t.Fatalf("%+v", s)
	}
	if s := scoreOf(t, in, "203.0.113.5", "burst"); s == nil || s.Count != 1 {
		t.Fatalf("burst %+v", s)
	}
}

func TestManyNamesStillCount(t *testing.T) {
	var b evb
	for i := 0; i < 50; i++ {
		b.ask(now-int64(i), event.NoHost, "203.0.113.5", fmt.Sprintf("n%d.example.net", i), "/")
	}
	s := scoreOf(t, Input{Events: b.evs, Settings: DefaultSettings}, "203.0.113.5", "nohost")
	if s == nil || s.Count != 50 || s.Reason != "50 different unknown names within 60 minutes" || len(s.EvidenceIDs) != 50 {
		t.Fatalf("%+v", s)
	}
}

func TestManyPagesOnOneNameCount(t *testing.T) {
	var b evb
	for i := 0; i < 12; i++ {
		b.ask(now-int64(i), event.NoHost, "203.0.113.5", "old.example.com", fmt.Sprintf("/page%d", i))
		b.ask(now-int64(i), event.NoHost, "203.0.113.5", "old.example.com", fmt.Sprintf("/page%d", i)) // and each again
	}
	s := scoreOf(t, Input{Events: b.evs, Settings: ownSettings()}, "203.0.113.5", "owndomain")
	if s == nil || s.Count != 12 || s.Reason != "12 different requests for 1 unknown name under your domains within 10 minutes" || len(s.EvidenceIDs) != 12 {
		t.Fatalf("%+v", s)
	}
}

// An app whose session ended: its scripts, and one page for thirteen rooms.
func TestOneAppRetrying(t *testing.T) {
	var b evb
	for i := int64(0); i < 100; i++ {
		b.ask(now-i, event.Web, "203.0.113.5", "chat.example.com", "/bundles/app.js")
		b.ask(now-i, event.Web, "203.0.113.5", "chat.example.com", fmt.Sprintf("/_matrix/client/v3/rooms/!r%d:example.org/state", i%13))
	}
	in := Input{Events: b.evs, Settings: DefaultSettings}
	for _, rule := range []string{"web", "burst"} {
		if s := scoreOf(t, in, "203.0.113.5", rule); s == nil || s.Count != 1 {
			t.Errorf("%s: %+v", rule, s)
		}
	}
}

// A person's monitor asks the same page of every site at once.
func TestMonitorAcrossSites(t *testing.T) {
	var b evb
	for i := 0; i < 13; i++ {
		b.ask(now-int64(i%2), event.Web, "203.0.113.5", fmt.Sprintf("s%d.example.com", i), "/api/health")
	}
	in := Input{Events: b.evs, Settings: DefaultSettings}
	for _, rule := range []string{"web", "burst"} {
		if s := scoreOf(t, in, "203.0.113.5", rule); s == nil || s.Count != 1 {
			t.Errorf("%s: %+v", rule, s)
		}
	}
	if s := scoreOf(t, in, "203.0.113.5", "web"); s == nil || s.Reason != "1 refused page within 10 minutes" {
		t.Errorf("%+v", s)
	}
}

func TestMailNamesNeverCount(t *testing.T) {
	var b evb
	for i := int64(0); i < 30; i++ {
		b.ask(now-i, event.NoHost, "203.0.113.5", "autodiscover.example.com", fmt.Sprintf("/autodiscover/try%d", i))
		b.ask(now-i, event.NoHost, "203.0.113.5", "mta-sts.example.com", "/")
	}
	b.ask(now, event.NoHost, "203.0.113.6", "autodiscover.example.net", "/") // someone else's
	in := Input{Events: b.evs, Settings: ownSettings()}
	for _, rule := range []string{"owndomain", "nohost", "burst"} {
		if s := scoreOf(t, in, "203.0.113.5", rule); s != nil {
			t.Errorf("%s: %+v", rule, s)
		}
	}
	if s := scoreOf(t, in, "203.0.113.6", "nohost"); s == nil || s.Count != 1 {
		t.Errorf("another domain's: %+v", s)
	}
}

// What a site served before, or is on the "Normal here" list, counts for
// nothing; a hidden file always counts, whatever the lists say.
func TestServedAndNormalNeverCount(t *testing.T) {
	var b evb
	b.ask(now-9, event.Web, "203.0.113.5", "app.example.com", "/items/12") // served
	b.ask(now-8, event.Web, "203.0.113.5", "chat.example.com", "/rooms")   // normal
	b.ask(now-7, event.NoHost, "203.0.113.5", "wiki.example.com", "/")     // normal
	b.ask(now-6, event.Web, "203.0.113.5", "app.example.com", "/robots.txt")
	b.ask(now-5, event.Web, "203.0.113.5", "app.example.com", "/style.css")
	in := Input{Events: b.evs, Settings: ownSettings(),
		ServedPage: func(host, page string) bool {
			return host == "app.example.com" && (page == "/items/12" || page == "/.cache/x")
		},
		Normal: func(a Asked) bool {
			return a == Asked{"chat.example.com", "/rooms"} || a == Asked{"wiki.example.com", "/"} || a == Asked{"app.example.com", "/.cache/x"}
		}}
	for _, rule := range []string{"web", "owndomain", "burst"} {
		if s := scoreOf(t, in, "203.0.113.5", rule); s != nil {
			t.Errorf("%s: %+v", rule, s)
		}
	}
	b.ask(now-4, event.Web, "203.0.113.5", "app.example.com", "/.cache/x") // hidden
	b.ask(now-3, event.Web, "203.0.113.5", "app.example.com", "/other")
	in.Events = b.evs
	if s := scoreOf(t, in, "203.0.113.5", "web"); s == nil || s.Count != 2 {
		t.Errorf("hidden file and another page: %+v", s)
	}
}

// A probe the sites answer for others is no probe, in a burst neither.
func TestBurstLeavesOutUsedPaths(t *testing.T) {
	var b evb
	b.ask(now, event.Probe, "203.0.113.5", "app.example.com", "/admin/login")
	b.ask(now, event.Probe, "203.0.113.6", "app.example.com", "/.env")
	in := Input{Events: b.evs, Settings: DefaultSettings, UsedPath: func(path, ip string) bool { return true }}
	if s := scoreOf(t, in, "203.0.113.5", "burst"); s != nil {
		t.Errorf("%+v", s)
	}
	if s := scoreOf(t, in, "203.0.113.6", "burst"); s == nil || s.Count != 1 {
		t.Errorf("%+v", s)
	}
}

// Guessing passwords is the same request again: every try counts.
func TestPasswordsAlwaysCount(t *testing.T) {
	var b evb
	for i := int64(0); i < 20; i++ {
		b.ask(now-i*10, event.Login, "203.0.113.5", "vault.example.com", "/identity/connect/token")
	}
	s := scoreOf(t, Input{Events: b.evs, Settings: DefaultSettings}, "203.0.113.5", "login")
	if s == nil || s.Count != 20 || s.Reason != "20 failed logins within 15 minutes" || len(s.EvidenceIDs) != 20 {
		t.Fatalf("%+v", s)
	}
}

// One SSH try writes three or four lines.
func TestOneSSHTryIsOne(t *testing.T) {
	type line struct {
		port, detail string
		tried        bool
	}
	for name, c := range map[string]struct {
		lines []line
		want  int
	}{
		"one password":            {[]line{{"5000", "invalid user bob", false}, {"5000", "invalid user bob", true}, {"5000", "invalid user bob", false}}, 1},
		"three on one connection": {[]line{{"5000", "root", true}, {"5000", "root", true}, {"5000", "root", true}, {"5000", "root", false}}, 3},
		"two connections":         {[]line{{"5000", "root", true}, {"5000", "root", false}, {"5001", "root", true}, {"5001", "root", false}}, 2},
		"no password at all":      {[]line{{"5000", "invalid user bob", false}, {"5000", "invalid user bob", false}}, 1}, // refused keys, then gone
		"a lone banner":           {[]line{{"5000", "banner", false}}, 1},
		"lines from before 0.28":  {[]line{{"", "root", false}, {"", "root", false}}, 2},
	} {
		var b evb
		for i, l := range c.lines {
			b.ssh(now-60+int64(i), "203.0.113.5", l.port, l.detail, l.tried)
		}
		s := scoreOf(t, Input{Events: b.evs, Settings: DefaultSettings}, "203.0.113.5", "ssh")
		if s == nil || s.Count != c.want || len(s.EvidenceIDs) != c.want {
			t.Errorf("%s: %+v, want %d", name, s, c.want)
		}
	}
	// a banner grabber that always comes from the same port: each visit counts
	var b evb
	for i := int64(0); i < 5; i++ {
		b.ssh(now-i*121, "203.0.113.5", "61000", "banner", false)
	}
	if s := scoreOf(t, Input{Events: b.evs, Settings: DefaultSettings}, "203.0.113.5", "ssh"); s == nil || s.Count != 5 {
		t.Errorf("the same port again and again: %+v", s)
	}
	// the end of a try from before a ban ended is no new try
	var c evb
	c.ssh(now-60, "203.0.113.5", "5000", "root", true)
	c.ssh(now-50, "203.0.113.5", "5000", "root", false)
	end := now - 55
	if s := scoreOf(t, Input{Events: c.evs, Settings: DefaultSettings, Bans: []BanInfo{{Network: "203.0.113.5/32", Source: "rule", Unbanned: &end}}}, "203.0.113.5", "ssh"); s != nil {
		t.Errorf("a leftover line counted: %+v", s)
	}
	// "admin" tried once is one login, in its three lines
	var d evb
	for i, tried := range []bool{false, true, false} {
		d.ssh(now-3+int64(i), "203.0.113.5", "5000", "invalid user admin", tried)
	}
	if s := scoreOf(t, Input{Events: d.evs, Settings: DefaultSettings}, "203.0.113.5", "sshuser"); s == nil || s.Count != 1 || s.Reason != "1 login as an unused user name within 60 minutes" {
		t.Errorf("%+v", s)
	}
}

// A scanner tool that says its name needs no second look.
func TestToolIsProof(t *testing.T) {
	if !CertainRules["agent"] || Worth(DefaultSettings, event.Agent) != 100 {
		t.Fatalf("certain %v, worth %v", CertainRules["agent"], Worth(DefaultSettings, event.Agent))
	}
}

// The answers that spare someone are weighed against the different requests.
func TestAnswersAgainstDifferentRequests(t *testing.T) {
	var b evb
	for i := int64(0); i < 200; i++ { // 40 pages, each five times
		b.ask(now-i, event.Web, "203.0.113.5", "app.example.com", fmt.Sprintf("/page%d", i%40))
	}
	in := Input{Events: b.evs, Settings: DefaultSettings, Served: func(netip.Prefix, int64, int64) int { return 40 }}
	if s := scoreOf(t, in, "203.0.113.5", "web"); s != nil {
		t.Errorf("40 pages against 40 answers: %+v", s)
	}
	in.Served = func(netip.Prefix, int64, int64) int { return 39 }
	if s := scoreOf(t, in, "203.0.113.5", "web"); s == nil || s.Count != 40 || s.Reason != "40 different refused pages within 10 minutes" {
		t.Errorf("%+v", s)
	}
}
