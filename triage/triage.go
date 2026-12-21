// Package triage tells people from bots. When a rule that a person can set
// off by mistake trips, Judge says bot (ban), person (spare) or unsure
// (the owner decides), from what the address did in the last 24 hours.
package triage

import (
	"fmt"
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

// KeepGoing: an address that trips a rule this many times its count isn't
// waiting for a review any more.
const KeepGoing = 3

// Stray is a request for a page of a site this server doesn't have.
type Stray struct {
	Host, Path string
	Time       int64
}

// Profile is what an address group did in the last Window.
type Profile struct {
	Requests, Sites, Answered, Assets int // Sites: requests that reached one of the owner's sites
	H2, Plain                         int // over HTTP/2; over plain http
	BrowserUA, BotUA, NoUA            int
	Logins                            []string // apps that accepted its password
	Clients                           []string // known apps and servers it is
	Strays                            []Stray  // pages asked of sites this server doesn't have (at most 10)
	First, Last                       int64
	seen                              map[string]int64 // "login:"/"client:" name → last time, so a reset keeps recent ones
	stored                            map[string]int64 // when each was last handed to OnSign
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
	pr.Last = max(pr.Last, r.Time)
	pr.Requests++
	if r.Site {
		pr.Sites++
	}
	if ok(r) {
		pr.Answered++
		if asset(r.Path) {
			pr.Assets++
		}
	}
	if r.Proto == "HTTP/2.0" || r.Proto == "HTTP/3.0" {
		pr.H2++
	}
	if r.Scheme == "http" {
		pr.Plain++
	}
	switch {
	case r.UA == "":
		pr.NoUA++
	case botUA(r.UA):
		pr.BotUA++
	case strings.HasPrefix(r.UA, "Mozilla/5.0"):
		pr.BrowserUA++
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
	if !r.Site && !Harmless(r.Path) && len(pr.Strays) < 10 {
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

// Restore puts back a stored login or known app, as seen at a time.
func (p *Profiles) Restore(k netip.Prefix, sign string, at int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pr := p.m[k]
	if pr == nil {
		pr = &Profile{First: at}
		p.m[k] = pr
	}
	pr.First, pr.Last = min(pr.First, at), max(pr.Last, at)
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

// Harmless: what browsers, phones and polite crawlers ask any name for.
func Harmless(path string) bool {
	switch path {
	case "", "/", "/favicon.ico", "/robots.txt", "/sitemap.xml", "/security.txt", "/ads.txt":
		return true
	}
	return strings.HasPrefix(path, "/.well-known/") || strings.HasPrefix(path, "/apple-touch-icon")
}

// IsStray: a request that reached no site, on the bare IP or a name that isn't
// the owner's, for a page: only scanners do that. Names under the owner's
// domains are left out: a phone with an old bookmark asks those.
func IsStray(host, path string, own []string) bool {
	if Harmless(path) {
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

func botUA(ua string) bool {
	l := strings.ToLower(ua)
	for _, w := range botWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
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
	l := strings.ToLower(r.UA)
	if !botUA(r.UA) {
		for _, c := range clientUA {
			if word(l, c.word) {
				return c.name
			}
		}
	}
	{
		for _, c := range clientPath {
			if strings.HasPrefix(r.Path, c.prefix) {
				return c.name
			}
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

// Facts are what Judge weighs for one address group.
type Facts struct {
	Profile
	Hosting      bool   // a hosting provider's network
	Owner        string // who runs the network
	Regular      string // why it is a regular visitor; "": it isn't
	Marked       string // why it is marked as a person; "": it isn't
	ScanOrSSH    bool   // port scans or SSH tries in the last 24 hours
	UnknownNames int    // different unknown names under the owner's domains it asked for lately
	Count, Need  int    // the rule's events and the count it needs
	Reviewing    bool   // a review is open for it: only then can it "keep going"
}

// Result is Judge's answer, with the signs it saw both ways.
type Result struct {
	Verdict     Verdict  `json:"verdict"`
	Why         string   `json:"why"`
	PersonSigns []string `json:"personSigns"`
	BotSigns    []string `json:"botSigns"`
	Short       bool     `json:"short"` // a judgement call: the short ban lengths
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Signs lists what speaks for a person and for a bot.
func Signs(f Facts) (person, bot []string) {
	if f.Marked != "" {
		person = append(person, f.Marked)
	}
	if f.Regular != "" {
		person = append(person, f.Regular)
	}
	for _, a := range f.Logins {
		person = append(person, "logged in at "+a)
	}
	for _, c := range f.Clients {
		person = append(person, "a known client: "+c)
	}
	switch {
	case f.Answered >= 10:
		person = append(person, fmt.Sprintf("got %d answers from your sites", f.Answered))
	case f.Answered >= 3 && f.Assets > 0:
		person = append(person, fmt.Sprintf("got %d answers from your sites, page assets too", f.Answered))
	}
	if f.Hosting {
		bot = append(bot, "hosting network ("+f.Owner+")")
	}
	if f.Requests > 0 && f.Sites == 0 {
		bot = append(bot, "never reached one of your sites")
	}
	var proto []string // one sign, and only from a few requests: two typos prove nothing
	if f.Requests >= 3 && f.H2 == 0 {
		proto = append(proto, "never HTTP/2")
	}
	if f.Requests >= 3 && f.Plain == f.Requests {
		proto = append(proto, "plain http only")
	}
	if len(proto) > 0 {
		bot = append(bot, strings.Join(proto, ", "))
	}
	if f.BotUA > 0 {
		bot = append(bot, "a crawler or tool User-Agent")
	}
	if f.Requests > 0 && f.NoUA == f.Requests {
		bot = append(bot, "no User-Agent")
	}
	if f.ScanOrSSH {
		bot = append(bot, "port scans or SSH tries in the last 24 hours")
	}
	if f.UnknownNames >= 3 {
		bot = append(bot, fmt.Sprintf("asked for %d unknown names under your domains", f.UnknownNames))
	}
	return person, bot
}

// Judge decides about an address group that tripped a rule a person can set
// off by mistake.
func Judge(f Facts) Result {
	person, bot := Signs(f)
	r := Result{PersonSigns: person, BotSigns: bot, Verdict: Unsure}
	going := f.Reviewing && f.Need > 0 && f.Count >= KeepGoing*f.Need
	switch {
	case f.Marked != "": // the owner said so
		r.Verdict, r.Why = Person, "a person: "+f.Marked
	case Research(f.Owner) && f.Regular == "" && len(f.Logins) == 0: // answers and clients: scanners get those too
		r.Verdict, r.Why = Bot, "a research scanner network ("+f.Owner+")"
	case Research(f.Owner): // a regular or a login on a scanner network: you decide
		r.Why = "a person by its signs (" + strings.Join(person, ", ") + "), but on a research scanner network (" + f.Owner + ")"
	case len(person) > 0 && !f.ScanOrSSH && !going:
		r.Verdict, r.Why = Person, "a person: "+strings.Join(person, ", ")
	case len(person) > 0:
		r.Why = "a person by its signs (" + strings.Join(person, ", ") + "), but "
		if f.ScanOrSSH {
			r.Why += "it also scanned ports or tried SSH"
		} else {
			r.Why += "it kept going"
		}
	case len(bot) >= 2 && f.Answered == 0:
		r.Verdict, r.Short, r.Why = Bot, true, "a bot: "+strings.Join(bot, ", ")
	case going:
		r.Verdict, r.Short, r.Why = Bot, true, fmt.Sprintf("kept going while waiting for a review (%s, %d× the rule's count)", plural(f.Count, "time", "times"), KeepGoing)
	default:
		r.Why = "no clear sign either way"
		if len(bot) > 0 {
			r.Why = "only one bot sign (" + bot[0] + ")"
		}
	}
	return r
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
