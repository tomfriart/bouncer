package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/readers"
	"bouncer/store"
	"bouncer/triage"
)

// What 0.28 promises, as stories: lines of Traefik's access log, read and judged
// second by second as the program does it. Each is told on a server that just
// got installed and on one with limits its owner chose, and again after ten days
// in which it learned from the people at home.

const (
	photos = "photos.example.com"
	bare   = "192.0.2.1"  // the server's own address
	atHome = "192.0.2.77" // the owner's home connection (setup)

	safari  = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1"
	fetcher = "com.apple.WebKit.Networking/21000 CFNetwork/3800 Darwin/25.0.0" // the phone's own, for icons
)

type server struct {
	*env
	tick int
}

// visit is one request; the zero values are a browser's GET over HTTP/2.
type visit struct {
	ip, host, path string
	status         int
	method, ua     string
	plain          bool // plain http, as a bare address is asked
}

// asks writes the request in the access log.
func (s *server) asks(t *testing.T, r visit) {
	t.Helper()
	st, err := s.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	line := map[string]any{"ClientAddr": r.ip + ":50000", "RequestHost": r.host, "RequestPath": r.path, "RequestMethod": "GET", "RequestProtocol": "HTTP/2.0",
		"RequestScheme": "https", "DownstreamStatus": r.status, "RouterName": "", "StartUTC": time.Unix(s.now, 0).UTC().Format(time.RFC3339Nano), "request_User-Agent": safari}
	if r.host == chat || r.host == photos {
		line["RouterName"] = r.host + "@http"
	}
	if r.plain {
		line["RequestProtocol"], line["RequestScheme"] = "HTTP/1.1", "http"
	}
	if r.method != "" {
		line["RequestMethod"] = r.method
	}
	if r.ua != "" {
		line["request_User-Agent"] = r.ua
	}
	b, err := json.Marshal(line)
	if err != nil {
		t.Fatal(err)
	}
	if ev, ok := readers.ParseTraefik(string(b), readers.WebRules{ProbePaths: st.ProbePaths, Ignore: st.WebIgnore, Exploits: st.Exploits, Agents: st.Agents, CatchAll: st.CatchAll,
		Codes: st.WebCodes, TrapNames: st.TrapNames, Routed: s.e.Sites.Saw, Served: s.e.Served.Saw, Answered: s.e.Paths.Saw, Request: s.e.Triage.Saw}); ok {
		s.src.queue = append(s.src.queue, ev)
	}
}

// pass lets seconds go by.
func (s *server) pass(seconds int) {
	for range seconds {
		s.now++
		s.tick++
		s.e.step(s.ctx, s.tick)
	}
}

// fine wants that nothing happened to an address, not for a minute either.
func (s *server) fine(t *testing.T, ip string) {
	t.Helper()
	s.pass(30)
	ds, err := s.st.DecisionsFor(ip + "/32")
	if err != nil || len(ds) > 0 || s.banned(t, ip) || s.st.Reviewing(ip+"/32") {
		t.Fatalf("%s: %+v %v", ip, ds, err)
	}
}

// caught wants a ban by a rule.
func (s *server) caught(t *testing.T, ip, rule string) *store.Ban {
	t.Helper()
	b, err := s.st.BanByNetwork(ip + "/32")
	if err != nil || b == nil || !b.Active || b.Rule != rule || !s.fw.drops(ip+"/32") {
		t.Fatalf("%s: %+v %v", ip, b, err)
	}
	return b
}

// element is what Element asks for when it opens on a phone, in one second:
// files and features this server doesn't have, and a key for each of 13 rooms.
func (s *server) element(t *testing.T, ip string) {
	t.Helper()
	pages := []string{"/config.chat.example.com.json", "/config.chat.example.com.json", "/.well-known/element/element.json",
		"/_matrix/client/v1/auth_metadata", "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata",
		"/_matrix/client/v3/user/@me:example.com/account_data/im.vector.setting.breadcrumbs"}
	for i := range 13 {
		pages = append(pages, fmt.Sprintf("/_matrix/client/v3/room_keys/keys/!room%d:example.com/%032x", i, i))
	}
	for i := range 8 {
		pages = append(pages, fmt.Sprintf("/_matrix/media/r0/thumbnail/example.com/%032x", i))
	}
	s.asks(t, visit{ip: ip, host: chat, path: "/", status: 200})
	s.asks(t, visit{ip: ip, host: "example.com", path: "/.well-known/matrix/client", status: 404})
	for _, p := range pages {
		s.asks(t, visit{ip: ip, host: chat, path: p, status: 404})
	}
	s.pass(5)
}

// brokenPage is a page left open while its app was updated: all it loads is
// gone, and so is the data behind it.
func (s *server) brokenPage(t *testing.T, ip string) {
	t.Helper()
	s.asks(t, visit{ip: ip, host: photos, path: "/albums", status: 200})
	for i := range 32 {
		s.asks(t, visit{ip: ip, host: photos, path: fmt.Sprintf("/assets/chunk-%d%s", i, []string{".js", ".css", ".woff2", ".json"}[i%4]), status: 404})
		s.asks(t, visit{ip: ip, host: photos, path: fmt.Sprint("/api/albums/", 1000+i), status: 404})
	}
	s.pass(5)
}

// tenDays: every day someone at home uses the sites, follows an old link and
// mistypes a name, and every night bouncer learns: twice their 3 names under
// example.com, twice their 6 different things within 2 seconds if that is more
// than the owner's limit, and 5 for other names, of which they asked none.
func (s *server) tenDays(t *testing.T) {
	t.Helper()
	for range 10 {
		s.element(t, atHome)
		s.brokenPage(t, atHome)
		for _, name := range []string{"old.example.com", "phtoos.example.com"} {
			s.asks(t, visit{ip: atHome, host: name, path: "/", status: 404})
		}
		s.pass(60)
		s.now += days - 70
		s.night(t)
	}
}

// tell tells a story about two addresses that nobody knows: one at first, one
// after ten days.
func tell(t *testing.T, story func(t *testing.T, s *server, ip string)) {
	owners := func(st *store.Settings) {
		st.NoHost, st.NoHostOwn = detect.Threshold{Count: 20, Minutes: 60}, detect.Threshold{Count: 15, Minutes: 10}
		st.Burst = detect.Burst{Count: 15, Seconds: 2}
	}
	for _, k := range []struct {
		name    string
		limits  func(*store.Settings)
		learned [4]int // after ten days: see tenDays
	}{
		{"as installed", func(*store.Settings) {}, [4]int{2, 6, 40, 12}},
		{"the owner's limits", owners, [4]int{5, 6, 40, 15}},
	} {
		t.Run(k.name, func(t *testing.T) {
			s := &server{env: setup(t, false)}
			s.src.name = "traefik"
			clock := func() int64 { return s.now }
			s.e.Sites, s.e.Served, s.e.Paths, s.e.Triage = &Sites{Now: clock}, &Served{Now: clock}, &Paths{}, triage.New()
			s.e.Hosting = func(string) bool { return false } // a home or phone network: no sign at all
			st, err := s.st.Settings()
			if err != nil {
				t.Fatal(err)
			}
			st.OwnDomains = []string{"example.com"}
			k.limits(&st)
			if err := s.st.SaveSettings(st); err != nil {
				t.Fatal(err)
			}
			for _, site := range []string{chat, photos} { // someone was here before
				s.asks(t, visit{ip: atHome, host: site, path: "/", status: 200})
			}
			s.pass(5)
			t.Run("at first", func(t *testing.T) { story(t, s, "203.0.113.5") })
			s.tenDays(t)
			if got := s.inForce(t); got != k.learned {
				t.Fatalf("after ten days the limits are %v, not %v", got, k.learned)
			}
			if n := s.normals(t); len(n) < 5 {
				t.Fatalf("normal here: %q", n)
			}
			t.Run("after ten days", func(t *testing.T) { story(t, s, "203.0.113.6") })
			s.fine(t, atHome)
		})
	}
}

// The owner's phone on 21 December: it opened the server's bare address and
// refreshed it, seven times in the afternoon and thirty in the evening, its
// icons with it, and went on with Element. That day it was banned four times.
func TestPhoneOf21December(t *testing.T) {
	tell(t, func(t *testing.T, s *server, ip string) {
		refresh := func(times int) {
			for range times {
				s.asks(t, visit{ip: ip, host: bare, path: "/", status: 404, plain: true})
				s.pass(4)
			}
			for _, icon := range []string{"/apple-touch-icon-precomposed.png", "/apple-touch-icon.png", "/favicon.ico"} {
				s.asks(t, visit{ip: ip, host: bare, path: icon, status: 404, plain: true, ua: fetcher})
			}
			s.pass(4)
		}
		refresh(7)
		s.now += 3 * hour
		refresh(8)
		s.pass(5 * minute)
		refresh(22)
		s.element(t, ip)
		s.fine(t, ip)
	})
}

// Element, an app whose page is broken, an old bookmark and a mistyped name, all
// within a few minutes.
func TestElementAndABrokenPage(t *testing.T) {
	tell(t, func(t *testing.T, s *server, ip string) {
		for range 4 {
			s.element(t, ip)
			s.brokenPage(t, ip)
			s.asks(t, visit{ip: ip, host: "wiki.example.com", path: "/start", status: 404})
			s.asks(t, visit{ip: ip, host: "caht.example.com", path: "/", status: 404})
			s.pass(20)
		}
		s.fine(t, ip)
	})
}

// Fifty names, only for their front page and as a browser asks them: people
// don't.
func TestFiftyNames(t *testing.T) {
	tell(t, func(t *testing.T, s *server, ip string) {
		st, _ := s.st.Settings()
		other := netip.MustParseAddr(ip).Next().Next().String()
		for _, k := range []struct {
			ip, domain, rule string
			limit            int
		}{{ip, "example.org", "nohost", st.NoHost.Count}, {other, "example.com", "owndomain", st.NoHostOwn.Count}} {
			asked := 0
			for asked < 50 && !s.banned(t, k.ip) {
				s.asks(t, visit{ip: k.ip, host: fmt.Sprintf("name%d.%s", asked, k.domain), path: "/", status: 404})
				s.pass(2)
				asked++
			}
			if b := s.caught(t, k.ip, k.rule); asked > k.limit || !strings.Contains(b.Reason, "different unknown names") {
				t.Fatalf("after %d names: %q", asked, b.Reason)
			}
		}
	})
}

// One name without a site, and many pages of it.
func TestOneNameManyPages(t *testing.T) {
	tell(t, func(t *testing.T, s *server, ip string) {
		page := func(i int) string { return fmt.Sprintf("/page-%c%c", 'a'+i/26, 'a'+i%26) }
		for i := range 30 {
			s.asks(t, visit{ip: ip, host: "shop.example.com", path: page(i), status: 404})
			s.pass(2)
		}
		if b := s.caught(t, ip, "owndomain"); !strings.Contains(b.Reason, "different requests for 1 unknown name under your domains") {
			t.Fatalf("%q", b.Reason)
		}
		// a name that isn't the owner's: one page is proof
		other := netip.MustParseAddr(ip).Next().Next().String()
		s.asks(t, visit{ip: other, host: "shop.example.org", path: page(0), status: 404})
		s.pass(2)
		s.caught(t, other, "stray")
	})
}

// Twenty passwords at one login page: the same request again, and each counts.
// Who mistypes theirs and then gets in is fine.
func TestTwentyPasswords(t *testing.T) {
	tell(t, func(t *testing.T, s *server, ip string) {
		login := func(ip string, status int) {
			s.asks(t, visit{ip: ip, host: photos, path: "/api/auth/login", status: status, method: "POST"})
			s.pass(5)
		}
		for range 20 {
			login(ip, 401)
		}
		s.caught(t, ip, "login")
		other := netip.MustParseAddr(ip).Next().Next().String()
		for range 6 {
			login(other, 401)
		}
		login(other, 201)
		s.fine(t, other)
	})
}
