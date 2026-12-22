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

const safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"

func TestProfiles(t *testing.T) {
	p := New()
	ip := "198.51.100.4"
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/", Proto: "HTTP/2.0", Scheme: "https", UA: safari, Time: 100})
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/app.css", Proto: "HTTP/2.0", Scheme: "https", UA: safari, Time: 101})
	p.Saw(readers.Request{IP: ip, Site: true, Answered: true, Path: "/identity/connect/token", Login: "Vaultwarden", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0", Time: 102})
	p.Saw(readers.Request{IP: "203.0.113.9", Host: "192.0.2.1", Path: "/admin/index.html", Proto: "HTTP/1.1", Scheme: "http", UA: "zgrab/0.x", Time: 103})
	a := p.Get(key(ip), 200)
	if a.Requests != 3 || a.Answered != 3 || a.Assets != 1 || a.Own != 3 || a.OwnH2 != 3 || a.OwnPlain != 0 || a.BrowserUA != 2 || a.FakeUA != 1 || len(a.Logins) != 1 || a.Logins[0] != "Vaultwarden" {
		t.Fatalf("a %+v", a)
	}
	b := p.Get(key("203.0.113.9"), 200)
	if b.Requests != 1 || b.Own != 0 || b.BotUA != 1 || len(b.Strays) != 1 || b.Strays[0].Path != "/admin/index.html" {
		t.Fatalf("b %+v", b)
	}
	if s := p.Strays(0); len(s) != 1 { // IsStray decides later, with the own domains
		t.Fatalf("strays %v", s)
	}
	if got := p.Get(key(ip), 102+Window+1); got.Requests != 0 { // a day after its last request
		t.Fatalf("a day later %+v", got)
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
	g := p.Get(key("198.51.100.4"), 200)
	if g.BotUA != 0 || g.FakeUA != 0 {
		t.Fatalf("an app counted as a tool or a fake browser: %+v", g)
	}
	if g.Answered != 12 || fmt.Sprint(g.Clients) != "[Plex app]" {
		t.Fatalf("%+v", g)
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

// A name that says Mozilla without an engine is no browser's; apps that name
// themselves after it aren't one either.
func TestFakeBrowser(t *testing.T) {
	for _, c := range []struct {
		ua            string
		browser, fake bool
	}{
		{"Mozilla/5.0", false, true},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", false, true},
		{"Mozilla/5.0 (compatible)", false, true},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64)", false, true},
		{safari, true, false},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", true, false}, // inside an app
		{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", true, false},
		{"Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko", true, false},
		{"Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1; Trident/4.0)", true, false},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", false, false}, // a crawler that says so
		{"Mozilla/5.0 (compatible; Odin; https://docs.example.com/)", false, false},                // neither
		{"Mozilla/5.0 (Linux) mirall/3.16.0 (Nextcloud, ubuntu-6.8.0)", false, false},
		{"Mozilla/5.0 (Android) Nextcloud-android/3.30.0", false, false},
		{"Mozilla/5.0 (Android) ownCloud-android/4.2", false, false},
		{"Mozilla/5.0 (Linux; Android 14; Chromecast; wv)PlexTV/2026.24.1", false, false},
		{"okhttp/4.12.0", false, false},
		{"", false, false},
	} {
		p := New()
		p.Saw(readers.Request{IP: "198.51.100.4", UA: c.ua, Time: 100})
		if g := p.Get(key("198.51.100.4"), 200); (g.BrowserUA == 1) != c.browser || (g.FakeUA == 1) != c.fake {
			t.Errorf("%q: browser %d, fake %d", c.ua, g.BrowserUA, g.FakeUA)
		}
	}
}

// Requests that Traefik's own router answered reached none of the owner's sites.
func TestInternalRouterIsNoSite(t *testing.T) {
	p := New()
	p.Saw(readers.Request{IP: "198.51.100.4", Host: "192.0.2.1", Path: "/", Status: 308, Scheme: "http", Proto: "HTTP/1.1", Site: true, Internal: true, Time: 100})
	p.Saw(readers.Request{IP: "198.51.100.4", Host: "app.example.com", Path: "/", Status: 200, Scheme: "http", Proto: "HTTP/2.0", Site: true, Answered: true, Time: 101})
	if g := p.Get(key("198.51.100.4"), 200); g.Requests != 2 || g.Own != 1 || g.OwnH2 != 1 || g.OwnPlain != 1 {
		t.Fatalf("%+v", g)
	}
}
