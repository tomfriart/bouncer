package triage

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"bouncer/readers"
)

func key(s string) netip.Prefix { return netip.PrefixFrom(netip.MustParseAddr(s), 32) }

func TestHarmlessAndStray(t *testing.T) {
	own := []string{"example.com"}
	for _, c := range []struct {
		host, path string
		stray      bool
	}{
		{"192.0.2.1", "/", false}, {"192.0.2.1", "/favicon.ico", false}, {"192.0.2.1", "/robots.txt", false},
		{"192.0.2.1", "/.well-known/security.txt", false}, {"192.0.2.1", "/apple-touch-icon-precomposed.png", false},
		{"192.0.2.1", "/admin/index.html", true}, {"other.example.net", "/login", true}, {"", "/login", true},
		{"old.example.com", "/login", false}, {"example.com", "/web/", false}, // own names: a stale bookmark
	} {
		if got := IsStray(c.host, c.path, own); got != c.stray {
			t.Errorf("IsStray(%q, %q) = %v", c.host, c.path, got)
		}
	}
}

func TestClient(t *testing.T) {
	for _, c := range []struct {
		r    readers.Request
		want string
	}{
		{readers.Request{Site: true, Answered: true, UA: "Synapse/1.120"}, "Matrix server"},
		{readers.Request{Site: true, UA: "Synapse/1.120"}, ""}, // not answered: a User-Agent alone proves nothing,
		{readers.Request{Site: true, Answered: true, Path: "/_matrix/federation/v1/send/1"}, "Matrix server"},
		{readers.Request{Site: true, Answered: true, Path: "/.well-known/acme-challenge/abc"}, "Let's Encrypt"},
		{readers.Request{Site: true, Answered: true, UA: "Bitwarden_Mobile/2024.1"}, "Bitwarden app"},
		{readers.Request{Site: true, Answered: true, UA: "Home Assistant/2024 (iOS)"}, "Home Assistant app"},
		{readers.Request{Site: true, Path: "/_matrix/federation/v1/send/1"}, ""}, // not answered: proves nothing
		{readers.Request{UA: "Synapse/1.120"}, ""},                               // no site: proves nothing
		{readers.Request{Site: true, UA: "Mozilla/5.0"}, ""},
	} {
		if got := Client(c.r); got != c.want {
			t.Errorf("Client(%+v) = %q", c.r, got)
		}
	}
}

func TestProfiles(t *testing.T) {
	p := New()
	ip := "198.51.100.4"
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0 (iPhone)", Time: 100})
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/app.css", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0 (iPhone)", Time: 101})
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/identity/connect/token", Login: "Vaultwarden", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0", Time: 102})
	p.Saw(readers.Request{IP: "203.0.113.9", Host: "192.0.2.1", Path: "/admin/index.html", Proto: "HTTP/1.1", Scheme: "http", UA: "zgrab/0.x", Time: 103})
	a := p.Get(key(ip), 200)
	if a.Requests != 3 || a.Answered != 3 || a.Assets != 1 || a.H2 != 3 || a.Plain != 0 || a.BrowserUA != 3 || len(a.Logins) != 1 || a.Logins[0] != "Vaultwarden" {
		t.Fatalf("a %+v", a)
	}
	b := p.Get(key("203.0.113.9"), 200)
	if b.Requests != 1 || b.H2 != 0 || b.Plain != 1 || b.BotUA != 1 || len(b.Strays) != 1 || b.Strays[0].Path != "/admin/index.html" {
		t.Fatalf("b %+v", b)
	}
	if s := p.Strays(0); len(s) != 1 { // IsStray decides later, with the own domains
		t.Fatalf("strays %v", s)
	}
	if got := p.Get(key(ip), 102+Window+1); got.Requests != 0 { // a day after its last request
		t.Fatalf("a day later %+v", got)
	}
}

func TestJudge(t *testing.T) {
	browser := Profile{Requests: 5, Answered: 4, Assets: 2, H2: 5, BrowserUA: 5}
	scanner := Profile{Requests: 4, H2: 0, Plain: 4, NoUA: 4}
	for _, c := range []struct {
		name  string
		f     Facts
		want  Verdict
		short bool
		why   string
	}{
		{"person by pages", Facts{Profile: browser, Count: 10, Need: 10}, Person, false, "got 4 answers from your sites"},
		{"person by login", Facts{Profile: Profile{Requests: 1, Logins: []string{"Jellyfin"}}, Count: 10, Need: 10}, Person, false, "logged in at Jellyfin"},
		{"person by client", Facts{Profile: Profile{Requests: 3, Clients: []string{"Matrix server"}}, Hosting: true, Count: 10, Need: 10}, Person, false, "Matrix server"},
		{"person marked", Facts{Marked: "you marked it as a person", Count: 10, Need: 10}, Person, false, "you marked it"},
		{"regular", Facts{Regular: "regular visitor (answered on 4 days)", Count: 10, Need: 10}, Person, false, "regular visitor"},
		{"bot by signs", Facts{Profile: scanner, Hosting: true, Owner: "Example Cloud", Count: 10, Need: 10}, Bot, true, "hosting network (Example Cloud)"},
		{"research", Facts{Profile: browser, Owner: "Censys, Inc.", Count: 2, Need: 10}, Bot, false, "research scanner"},
		{"unsure: home browser, no answers", Facts{Profile: Profile{Requests: 12, H2: 12, BrowserUA: 12}, Count: 12, Need: 10}, Unsure, false, ""},
		{"unsure keeps going", Facts{Profile: Profile{Requests: 30, H2: 30, BrowserUA: 30}, Count: 30, Need: 10, Reviewing: true}, Bot, true, "kept going"},
		{"person but scans", Facts{Profile: browser, ScanOrSSH: true, Count: 10, Need: 10}, Unsure, false, ""},
		{"person keeps going", Facts{Profile: browser, Count: 31, Need: 10, Reviewing: true}, Unsure, false, ""},
		{"no review yet: not going", Facts{Profile: Profile{Requests: 30, H2: 30, BrowserUA: 30}, Count: 30, Need: 10}, Unsure, false, ""},
		{"research, but logged in", Facts{Profile: browser, Regular: "regular visitor", Owner: "Censys, Inc.", Count: 2, Need: 10}, Unsure, false, "research scanner"},
		{"many names", Facts{Profile: Profile{Requests: 5, H2: 5, BrowserUA: 5}, UnknownNames: 4, Hosting: true, Count: 10, Need: 10}, Bot, true, "4 unknown names"},
	} {
		r := Judge(c.f)
		if r.Verdict != c.want || r.Short != c.short || !strings.Contains(r.Why, c.why) {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
}

func TestResearch(t *testing.T) {
	for owner, want := range map[string]bool{"Censys, Inc.": true, "Shodan": true, "Palo Alto Networks": false, "ONYPHE": true, "The Shadowserver Foundation": true, "Google": false, "": false} {
		if Research(owner) != want {
			t.Errorf("Research(%q)", owner)
		}
	}
}

// From the replay of real traffic: a Plex app on a Chromecast gets many
// answers but loads no page assets, and Android apps say okhttp.
func TestAppsArePeople(t *testing.T) {
	p := New()
	for i := 0; i < 12; i++ {
		ua := "Mozilla/5.0 (Linux; Android 14; Chromecast; wv)PlexTV/2026.24.1"
		if i%2 == 0 {
			ua = "okhttp/4.12.0"
		}
		p.Saw(readers.Request{IP: "198.51.100.4", Site: true, Answered: true, Path: "/hubs/promoted", Proto: "HTTP/1.1", Scheme: "https", UA: ua, Time: int64(100 + i)})
	}
	f := Facts{Profile: p.Get(key("198.51.100.4"), 200), Count: 2, Need: 2}
	if f.BotUA != 0 {
		t.Fatalf("okhttp counted as a tool: %+v", f.Profile)
	}
	if r := Judge(f); r.Verdict != Person || !strings.Contains(r.Why, "Plex app") || !strings.Contains(r.Why, "got 12 answers from your sites") {
		t.Fatalf("%+v", r)
	}
}

// Never reaching one of the owner's sites is a bot sign.
func TestNeverReachedASite(t *testing.T) {
	p := New()
	p.Saw(readers.Request{IP: "198.51.100.9", Host: "old.example.com", Path: "/", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0", Time: 100})
	f := Facts{Profile: p.Get(key("198.51.100.9"), 200), Hosting: true, Owner: "Example Cloud", Count: 2, Need: 2}
	if r := Judge(f); r.Verdict != Bot || !strings.Contains(r.Why, "never reached one of your sites") {
		t.Fatalf("%+v", r)
	}
	f.Hosting = false // a home address that only asked an old name: the owner decides
	if r := Judge(f); r.Verdict != Unsure {
		t.Fatalf("home %+v", r)
	}
}

// Review findings: a mark beats a research network; the protocol signs count
// once, and only after 3 requests.
func TestJudgeReviewFindings(t *testing.T) {
	if r := Judge(Facts{Marked: "you marked it as a person", Owner: "Palo Alto Networks", Count: 2, Need: 2}); r.Verdict != Person {
		t.Fatalf("mark lost to research: %+v", r)
	}
	two := Profile{Requests: 2, Plain: 2} // two plain-http requests to a name no site has
	if r := Judge(Facts{Profile: two, Count: 2, Need: 2}); r.Verdict == Bot {
		t.Fatalf("two requests made a bot: %+v", r)
	}
	three := Profile{Requests: 3, Plain: 3, Sites: 3, BrowserUA: 3}
	_, bot := Signs(Facts{Profile: three})
	if len(bot) != 1 || bot[0] != "never HTTP/2, plain http only" {
		t.Fatalf("signs %q", bot)
	}
}

// With no own domains set, only the bare IP is a stray: any name could be the owner's.
func TestStrayWithoutOwnDomains(t *testing.T) {
	if IsStray("typo.example.com", "/login", nil) || !IsStray("192.0.2.1", "/login", nil) || !IsStray("[2001:db8::1]", "/login", nil) {
		t.Fatal("IsStray without own domains")
	}
}

func TestStrayTruncated(t *testing.T) {
	p := New()
	p.Saw(readers.Request{IP: "203.0.113.9", Host: strings.Repeat("h", 500), Path: "/" + strings.Repeat("p", 500), Time: 100})
	s := p.Strays(0)[key("203.0.113.9")]
	if len(s) != 1 || len(s[0].Host) > 200 || len(s[0].Path) > 200 {
		t.Fatalf("not cut: %d %d", len(s[0].Host), len(s[0].Path))
	}
}

// Logins and apps are handed on to be stored: new ones at once, the same one
// again at most once an hour; restored ones count as if just seen.
func TestSignsStoredAndRestored(t *testing.T) {
	p := New()
	var got []string
	p.OnSign = func(k netip.Prefix, sign string, at int64) { got = append(got, fmt.Sprintf("%s %s %d", k, sign, at)) }
	login := readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: 1000}
	p.Saw(login)
	login.Time = 1000 + 1800
	p.Saw(login) // within the hour: not again
	login.Time = 1000 + 3600
	p.Saw(login)
	if want := []string{"203.0.113.5/32 login:Jellyfin 1000", "203.0.113.5/32 login:Jellyfin 4600"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("stored %q", got)
	}

	q := New()
	q.Restore(key("198.51.100.7"), "login:Vaultwarden", 5000)
	q.Restore(key("198.51.100.7"), "client:Element app", 5100)
	g := q.Get(key("198.51.100.7"), 5000+3600)
	if fmt.Sprint(g.Logins) != "[Vaultwarden]" || fmt.Sprint(g.Clients) != "[Element app]" || g.Requests != 0 {
		t.Fatalf("restored %+v", g)
	}
	if g := q.Get(key("198.51.100.7"), 5100+Window+1); len(g.Logins) != 0 {
		t.Fatalf("a day later %+v", g)
	}
}
