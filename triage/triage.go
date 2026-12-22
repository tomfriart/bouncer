// Package triage keeps what each address did in the last 24 hours: what the
// engine tells people from bots by.
package triage

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"unicode"

	"bouncer/detect"
	"bouncer/readers"
)

// Window is how long a profile keeps what an address did.
const Window = 24 * 3600

// MaxProfiles: the most addresses kept at once.
const MaxProfiles = 200000

func cut(s string) string {
	if len(s) > 200 {
		return strings.ToValidUTF8(s[:200], "")
	}
	return s
}

type Verdict string

const (
	Bot    Verdict = "bot"
	Person Verdict = "person"
	Unsure Verdict = "unsure"
)

// Positions of Triage (settings "triage").
const (
	Off   = "off"   // the rules ban as they always did
	Trial = "trial" // the rules ban as they always did; Triage notes what it would do
	On    = "on"
)

// Stray is a request for a page of a site this server doesn't have.
type Stray struct {
	Host, Path string
	Time       int64
}

// Profile is what an address group did in the last Window.
type Profile struct {
	Requests, Answered, Assets     int
	Own, OwnH2, OwnPlain           int      // answered by a site's own router; over HTTP/2; over plain http
	BrowserUA, FakeUA, BotUA, NoUA int      // a browser's name; one that only says Mozilla; a crawler's or tool's
	Logins                         []string // apps that accepted its password
	Clients                        []string // known apps and servers it is
	Strays                         []Stray  // pages asked of sites this server doesn't have (at most 10)
	First, Last                    int64
	seen                           map[string]int64 // "login:"/"client:" name → last time, so a reset keeps recent ones
	stored                         map[string]int64 // when each was last handed to OnSign
	dirty                          bool             // changed since it was last saved
}

// Profiles keeps a profile per address group.
type Profiles struct {
	mu sync.Mutex
	// OnSign, if set, gets each login ("login:app") and known app
	// ("client:name") to store: new ones at once, the same one at most hourly.
	OnSign func(k netip.Prefix, sign string, at int64)
	m      map[netip.Prefix]*Profile
	n      int
}

func New() *Profiles { return &Profiles{m: map[netip.Prefix]*Profile{}} }

// Saw takes one request (readers.WebRules.Request).
func (p *Profiles) Saw(r readers.Request) {
	a, err := netip.ParseAddr(r.IP)
	if err != nil {
		return
	}
	k := detect.Key(a)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.n++; p.n%2000 == 0 {
		for x, pr := range p.m {
			if pr.Last < r.Time-Window {
				delete(p.m, x)
			}
		}
	}
	pr := p.m[k]
	if pr == nil && len(p.m) >= MaxProfiles { // a flood of addresses: drop the quiet ones, then stop taking new
		for x, o := range p.m {
			if o.Last < r.Time-3600 {
				delete(p.m, x)
			}
		}
		if len(p.m) >= MaxProfiles {
			return
		}
	}
	if pr == nil || pr.First < r.Time-Window {
		fresh := &Profile{First: r.Time, seen: map[string]int64{}}
		if pr != nil { // logins and clients seen within the window stay
			for n, at := range pr.seen {
				if at >= r.Time-Window {
					fresh.remember(n, at)
				}
			}
		}
		pr = fresh
		p.m[k] = pr
	}
	pr.dirty = true
	pr.Last = max(pr.Last, r.Time)
	pr.Requests++
	if r.Site && !r.Internal { // the bare address and Traefik's own redirect speak only plain http over HTTP/1.1
		pr.Own++
		if r.Proto == "HTTP/2.0" || r.Proto == "HTTP/3.0" {
			pr.OwnH2++
		}
		if r.Scheme == "http" {
			pr.OwnPlain++
		}
	}
	if ok(r) {
		pr.Answered++
		if asset(r.Path) {
			pr.Assets++
		}
	}
	switch {
	case r.UA == "":
		pr.NoUA++
	case botUA(r.UA):
		pr.BotUA++
	case browserUA(r.UA):
		pr.BrowserUA++
	case fakeUA(r.UA):
		pr.FakeUA++
	}
	var store []string
	if r.Login != "" && pr.remember("login:"+r.Login, r.Time) {
		store = append(store, "login:"+r.Login)
	}
	if c := Client(r); c != "" && pr.remember("client:"+c, r.Time) {
		store = append(store, "client:"+c)
	}
	if p.OnSign != nil && len(store) > 0 {
		p.mu.Unlock() // the store is slow: not under the lock
		for _, s := range store {
			p.OnSign(k, s, r.Time)
		}
		p.mu.Lock()
	}
	if !r.Site && !detect.Harmless(r.Path) && len(pr.Strays) < 10 {
		pr.Strays = append(pr.Strays, Stray{Host: cut(r.Host), Path: cut(r.Path), Time: r.Time})
	}
}

// remember notes a login ("login:app") or a client ("client:name") at a time;
// true when it is new, or last noted an hour or more before.
func (pr *Profile) remember(n string, at int64) bool {
	if pr.seen == nil {
		pr.seen = map[string]int64{}
	}
	last, had := pr.seen[n]
	if !had {
		if app, isLogin := strings.CutPrefix(n, "login:"); isLogin {
			pr.Logins = append(pr.Logins, app)
		} else {
			pr.Clients = append(pr.Clients, strings.TrimPrefix(n, "client:"))
		}
	}
	if at <= last {
		return false
	}
	pr.seen[n] = at
	if pr.stored == nil {
		pr.stored = map[string]int64{}
	}
	if s, ok := pr.stored[n]; ok && at < s+3600 {
		return false
	}
	pr.stored[n] = at
	return true
}

// Restore puts back a stored login or known app, as seen at a time: oldest
// first, after the saved profiles (Load).
func (p *Profiles) Restore(k netip.Prefix, sign string, at int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.m[k]
	if pr == nil {
		pr = &Profile{First: at}
		p.m[k] = pr
	}
	pr.Last, pr.dirty = max(pr.Last, at), true
	pr.remember(sign, at)
}

// ok: a site answered with a page (2xx). A redirect is no answer: many apps
// send every unknown path to their login page. Status 0: not known, trust Answered.
func ok(r readers.Request) bool {
	return r.Answered && (r.Status == 0 || r.Status < 300)
}

// Get returns a copy of a group's profile, empty when it is older than Window.
func (p *Profiles) Get(k netip.Prefix, now int64) Profile {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.m[k]
	if pr == nil || pr.Last < now-Window {
		return Profile{}
	}
	c := *pr
	c.Logins, c.Clients, c.Strays = slices.Clone(pr.Logins), slices.Clone(pr.Clients), slices.Clone(pr.Strays)
	return c
}

// LoginsIn lists the logins of every group inside a range, as "address: app".
func (p *Profiles) LoginsIn(r netip.Prefix, now int64) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for k, pr := range p.m {
		if pr.Last < now-Window || !r.Overlaps(k) || k.Bits() < r.Bits() {
			continue
		}
		for _, a := range pr.Logins {
			out = append(out, k.Addr().String()+": "+a)
		}
	}
	slices.Sort(out)
	return out
}

// Strays returns the groups that asked a site this server doesn't have for a
// page since a time, with those requests.
func (p *Profiles) Strays(since int64) map[netip.Prefix][]Stray {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[netip.Prefix][]Stray{}
	for k, pr := range p.m {
		for _, s := range pr.Strays {
			if s.Time >= since {
				out[k] = append(out[k], s)
			}
		}
	}
	return out
}

// IsStray: a request that reached no site, on the bare IP or a name that isn't
// the owner's, for a page: only scanners do that. Names under the owner's
// domains are left out: a phone with an old bookmark asks those.
func IsStray(host, path string, own []string) bool {
	if detect.Harmless(path) {
		return false
	}
	if len(own) == 0 { // any name could be the owner's: only the bare IP tells
		h := strings.Trim(host, "[]")
		if x, _, err := net.SplitHostPort(host); err == nil {
			h = strings.Trim(x, "[]")
		}
		_, err := netip.ParseAddr(h)
		return host == "" || err == nil
	}
	return !Own(host, own)
}

var assetExt = []string{".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".avif"}

func asset(path string) bool {
	for _, e := range assetExt {
		if strings.HasSuffix(path, e) {
			return true
		}
	}
	return false
}

var botWords = []string{"bot", "crawl", "spider", "scan", "curl", "python", "go-http", "zgrab", "wget", "java/", "libwww",
	"httpx", "nuclei", "expanse", "censys", "masscan", "nmap", "headless", "fasthttp", "aiohttp", "axios", "node-fetch", "netsupport"}

// notBots: names with a bot word in them that are none: a phone brand, and a
// monitor of the owner's.
var notBots = strings.NewReplacer("cubot", "", "uptimerobot", "")

func botUA(ua string) bool {
	l := notBots.Replace(strings.ToLower(ua))
	for _, w := range botWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// engines: what every browser's name has after "Mozilla/"; browsers inside
// phone apps have it too.
var engines = []string{"like Gecko", "Gecko/", "Trident/", "MSIE "}

func hasAny(s string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(s, w) })
}

// browserUA: a browser's name.
func browserUA(ua string) bool { return strings.HasPrefix(ua, "Mozilla/") && hasAny(ua, engines) }

// fakeUA: a name that starts like a browser's and then has no engine, such as
// a bare "Mozilla/5.0". "compatible; Name" says who it is, and some apps name
// themselves after Mozilla: those pretend nothing.
func fakeUA(ua string) bool {
	return strings.HasPrefix(ua, "Mozilla/") && !hasAny(ua, engines) && !strings.Contains(ua, "compatible;") &&
		!hasAny(strings.ToLower(ua), []string{"nextcloud", "owncloud", "mirall"}) && clientOf(ua) == ""
}

// clientUA: User-Agents of apps and servers that talk to the owner's sites.
var clientUA = []struct{ word, name string }{
	{"synapse", "Matrix server"}, {"dendrite", "Matrix server"}, {"conduit", "Matrix server"},
	{"element", "Element app"}, {"jellyfin", "Jellyfin app"}, {"bitwarden", "Bitwarden app"},
	{"home assistant", "Home Assistant app"}, {"homeassistant", "Home Assistant app"}, {"immich", "Immich app"},
	{"plex", "Plex app"}, {"davx5", "DAVx5"}, {"dataaccessd", "Apple calendar or contacts"}, {"letsencrypt", "Let's Encrypt"},
	{"uptimerobot", "UptimeRobot"}, {"uptime-kuma", "Uptime Kuma"},
}

// clientPath: paths that apps and servers ask for; answered, they show one.
var clientPath = []struct{ prefix, name string }{
	{"/_matrix/federation/", "Matrix server"}, {"/_matrix/key/", "Matrix server"},
	{"/.well-known/acme-challenge/", "Let's Encrypt"}, {"/autodiscover/", "mail client"},
	{"/microsoft-server-activesync", "mail client"}, {"/.well-known/caldav", "calendar app"},
	{"/.well-known/carddav", "contacts app"}, {"/sogo/dav/", "calendar app"}, {"/remote.php/dav", "calendar app"},
}

// Client names the known app or server a request came from, if any. It must
// have reached one of the owner's sites; by path, a site must have answered.
func Client(r readers.Request) string {
	if !ok(r) { // a User-Agent alone is easy to fake: a site must have answered it
		return ""
	}
	if !botUA(r.UA) {
		if c := clientOf(r.UA); c != "" {
			return c
		}
	}
	for _, c := range clientPath {
		if strings.HasPrefix(r.Path, c.prefix) {
			return c.name
		}
	}
	return ""
}

// clientOf names the app a User-Agent says it is, if it is a known one.
func clientOf(ua string) string {
	l := strings.ToLower(ua)
	for _, c := range clientUA {
		if word(l, c.word) {
			return c.name
		}
	}
	return ""
}

// word says whether w starts a word in s: "plex" in "plex/1.0", not in "perplexity".
func word(s, w string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], w)
		if j < 0 {
			return false
		}
		if at := i + j; at == 0 || !unicode.IsLetter(rune(s[at-1])) {
			return true
		}
		i += j + 1
	}
}

var researchWords = []string{"censys", "shodan", "onyphe", "shadowserver", "driftnet", "stretchoid", "recyber",
	"binaryedge", "leakix", "internet measurement", "internet-measurement", "criminal ip", "academic network scan"}

// Research says whether a network owner runs internet-wide scanners.
func Research(owner string) bool {
	l := strings.ToLower(owner)
	for _, w := range researchWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// Result is a verdict, with the signs both ways.
type Result struct {
	Verdict     Verdict  `json:"verdict"`
	Why         string   `json:"why"`
	PersonSigns []string `json:"personSigns"`
	Strong      int      `json:"strong"` // how many of the person signs are strong; they come first
	BotSigns    []string `json:"botSigns"`
	Score       int      `json:"score"`   // from 100 on it acts
	Certain     bool     `json:"certain"` // on hard proof
	Wait        bool     `json:"wait"`    // in Review, with a short ban for each new try
}

// Own says whether a name is one of the owner's domains or under one.
func Own(host string, own []string) bool {
	host = strings.ToLower(host)
	for _, d := range own {
		d = strings.ToLower(strings.TrimPrefix(d, "."))
		if d != "" && (host == d || strings.HasSuffix(host, "."+d)) {
			return true
		}
	}
	return false
}
