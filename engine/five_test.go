package engine

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/event"
)

// The five ways past the engine that its first long run on a server showed.

// A site that answers hidden files with a page (Pangolin's dashboard shows one
// at any address) doesn't say it has the page asked for: scanners that get one
// there don't make a probe path one that is used, whenever that comes out. What
// people here got there still counts.
func TestAnyPageIsNoUse(t *testing.T) {
	home := netip.MustParsePrefix("192.0.2.77/32")
	known := func(k netip.Prefix) bool { return k == home }
	p := &Paths{}
	for i := range 12 {
		p.Saw("board.example.com", "/wp-login.php", fmt.Sprintf("203.0.113.%d", i+1), false, 1)
	}
	if !p.UsedByOthers("/wp-login.php", "198.51.100.1", known) {
		t.Fatal("nothing says yet that the site answers everything")
	}
	p.Saw("board.example.com", "/.env", "203.0.113.1", false, 2)
	if p.UsedByOthers("/wp-login.php", "198.51.100.1", known) {
		t.Error("a page for any path counts as use")
	}
	for i := range 12 { // nor do later ones, and they leave room for the others
		p.Saw("board.example.com", "/wp-login.php", fmt.Sprintf("203.0.113.%d", i+101), false, 3)
	}
	if p.UsedByOthers("/wp-login.php", "198.51.100.1", known) {
		t.Error("later ones count")
	}
	p.Saw("board.example.com", "/credentials", "203.0.113.9", false, 4)
	p.Saw("board.example.com", "/credentials", "192.0.2.77", false, 4)
	if !p.UsedByOthers("/credentials", "198.51.100.1", known) {
		t.Error("what someone at home uses there is a probe")
	}
	if p.UsedByOthers("/credentials", "192.0.2.77", known) {
		t.Error("the asker itself counts")
	}
	for i := range 2 { // another site has the page
		p.Saw("blog.example.com", "/wp-login.php", fmt.Sprintf("203.0.113.%d", i+1), false, 5)
	}
	if !p.UsedByOthers("/wp-login.php", "198.51.100.1", known) {
		t.Error("a real page doesn't count any more")
	}
}

// Hidden parts deeper in a path are real pages of a code or file site, and
// /.well-known/ is meant to be served.
func TestAnyPageOnlyByTopHiddenFiles(t *testing.T) {
	p := &Paths{}
	p.Saw("git.example.com", "/sam/tool/src/.github/workflows", "203.0.113.1", false, 1)
	p.Saw("git.example.com", "/.well-known/openid-configuration", "203.0.113.1", false, 1)
	for i := range 2 {
		p.Saw("git.example.com", "/credentials", fmt.Sprintf("203.0.113.%d", i+1), false, 1)
	}
	if !p.UsedByOthers("/credentials", "198.51.100.1", nil) {
		t.Error("a code site counts as one that answers everything")
	}
}

// What answers everything is known again after a restart, and forgotten a month
// after it last did.
func TestAnyPageKept(t *testing.T) {
	v := setup(t, false)
	p := &Paths{}
	p.Saw("board.example.com", "/.env", "203.0.113.1", false, v.now)
	if err := p.Flush(v.st, v.now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		later int64
		used  bool
	}{{86400, false}, {31 * 86400, true}} {
		q := &Paths{}
		if err := q.Load(v.st, v.now+c.later); err != nil {
			t.Fatal(err)
		}
		for i := range 2 {
			q.Saw("board.example.com", "/wp-login.php", fmt.Sprintf("203.0.113.%d", i+1), false, v.now+c.later)
		}
		if got := q.UsedByOthers("/wp-login.php", "198.51.100.1", nil); got != c.used {
			t.Errorf("%d days later: used %v", c.later/86400, got)
		}
	}
}

// The whole story: two scanners got the dashboard's page for a probe path; the
// next one, on another site, is banned at once.
func TestProbeStaysAProbe(t *testing.T) {
	v := setup(t, false)
	v.e.Paths = &Paths{}
	v.src.name = "traefik"
	v.e.Paths.Saw("board.example.com", "/.env", "198.51.100.1", false, v.now-900)
	for i := range 2 {
		v.e.Paths.Saw("board.example.com", "/wp-login.php", fmt.Sprintf("198.51.100.%d", i+1), false, v.now-600)
	}
	v.e.Paths.Saw("board.example.com", "/credentials", "192.0.2.77", false, v.now-600) // the owner, at home
	v.src.queue = []event.Event{
		{Time: v.now - 1, Kind: event.Probe, IP: "203.0.113.5", Detail: "/wp-login.php", Host: "photos.example.com", Page: "/wp-login.php", Source: "traefik"},
		{Time: v.now - 1, Kind: event.Probe, IP: "203.0.113.6", Detail: "/credentials", Host: "board.example.com", Page: "/credentials", Source: "traefik"},
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil || b.Rule != "probe" {
		t.Errorf("scanner: %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b != nil {
		t.Errorf("banned for a page the owner uses: %+v", b)
	}
}

// Anyone can get a site's front page and its files, day after day: that makes
// no regular visitor. Using a site does.
func TestFrontPageIsNoVisit(t *testing.T) {
	now := int64(1_800_000_000)
	s := &Served{Now: func() int64 { return now }}
	for d := range int64(9) {
		for _, page := range []string{"/", "/robots.txt", "/favicon.ico", "/assets/index.js", "/style.css"} {
			s.Saw("203.0.113.5", page, now-d*86400)
		}
		s.Saw("203.0.113.6", "/library/sections", now-d*86400)
	}
	if why, ok := s.Regular(netip.MustParsePrefix("203.0.113.5/32")); ok {
		t.Errorf("a front page every day: %s", why)
	}
	if _, ok := s.Regular(netip.MustParsePrefix("203.0.113.6/32")); !ok {
		t.Error("someone who uses a site is no regular")
	}
	if n := s.Count(netip.MustParsePrefix("203.0.113.5/32"), now-3600, now); n != 5 { // they still weigh against refusals
		t.Errorf("answers counted: %d", n)
	}
}

// Days saved before 0.28.3 may be front pages only. They count again for an
// address that uses a site: the people stay regulars, and scanners don't.
func TestOldDaysNeedUse(t *testing.T) {
	v := setup(t, false)
	today := v.now / 86400
	v.st.Put("regularDays", fmt.Sprintf(`{"203.0.113.5/32":[%d,%d,%d],"203.0.113.6/32":[%d,%d,%d],"203.0.113.7/32":[%d]}`,
		today-3, today-2, today-1, today-3, today-2, today-1, today-40))
	clock := func() int64 { return v.now }
	person, scanner := netip.MustParsePrefix("203.0.113.5/32"), netip.MustParsePrefix("203.0.113.6/32")
	for restart := range 3 {
		s := &Served{Now: clock}
		if err := s.LoadDays(v.st); err != nil {
			t.Fatal(err)
		}
		s.Saw("203.0.113.6", "/", v.now)
		if restart == 1 {
			s.Saw("203.0.113.5", "/api/items", v.now)
		}
		if _, ok := s.Regular(person); ok != (restart > 0) {
			t.Errorf("start %d: person a regular: %v", restart, ok)
		}
		if _, ok := s.Regular(scanner); ok {
			t.Errorf("start %d: scanner a regular", restart)
		}
		if err := s.FlushDays(v.st); err != nil {
			t.Fatal(err)
		}
	}
}

// One request every four minutes never fills ten minutes, but it does fill a
// day. It starts with the short bans, like anything that adds up.
func TestSlowScanIsBanned(t *testing.T) {
	v := setup(t, false)
	v.src.name = "traefik"
	v.e.Hosting = func(string) bool { return true }
	s, _ := v.st.Settings()
	s.OwnDomains, s.NoHostOwn = []string{"example.com"}, detect.Threshold{Count: 5, Minutes: 10}
	v.st.SaveSettings(s)
	ask := func(ip, page string) {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.NoHost, IP: ip, Detail: "old.example.com", Host: "old.example.com", Page: page, Source: "traefik"})
	}
	first, steps := 0, 0
	for i := range 40 {
		ask("203.0.113.5", fmt.Sprintf("/try%c%c", 'a'+i/26, 'a'+i%26))
		ask("203.0.113.6", fmt.Sprintf("/page%d", i%3)) // an app that keeps trying the same three
		v.round(t)
		if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
			if first == 0 {
				first = i + 1
				if b.Rule != "owndomain" || !strings.Contains(b.Reason, "within 24 hours") || b.Expires == nil || *b.Expires > v.now+60 {
					t.Errorf("first ban: %+v", b)
				}
			}
			steps = max(steps, b.Step)
		}
		v.now += 240
	}
	if first == 0 || first > 10 || steps < 4 {
		t.Errorf("first ban at request %d, up to step %d", first, steps)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b != nil {
		t.Errorf("the same three pages: %+v", b)
	}
}

// Learning never offers what search engines and browsers ask any site for.
func TestSuggestNotWhatEveryoneAsks(t *testing.T) {
	var c learnCase
	for _, ip := range scanners {
		c.ban(ip+"/32", "probe")
	}
	for _, p := range []string{"/sitemap.xml", "/sitemap_index.xml", "/robots.txt", "/ads.txt", "/asset-manifest.json", "/manifest.json", "/site.webmanifest", "/browserconfig.xml", "/env.js"} {
		c.scanners("404 " + p)
	}
	if got := patterns(Suggest(LearnInput{Events: c.evs, Bans: c.bans})); !slices.Equal(got, []string{"/env.js"}) {
		t.Errorf("suggested %q", got)
	}
}

// One that learning put on the list before goes, once: put back, it is the
// owner's. One the owner typed stays.
func TestEveryonesPagesLeaveTheProbeList(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.ProbePaths = append(s.ProbePaths, "/sitemap.xml", "/env.js", "/manifest.json")
	v.st.SaveSettings(s)
	v.e.kvSave(patternsKey, []string{"/sitemap.xml", "/env.js"})
	has := func(p string) bool {
		s, _ := v.st.Settings()
		return slices.Contains(s.ProbePaths, p)
	}
	learn := func() {
		t.Helper()
		v.now += learnEvery
		if err := v.e.Learn(); err != nil {
			t.Fatal(err)
		}
	}
	learn()
	if has("/sitemap.xml") || !has("/env.js") || !has("/manifest.json") {
		t.Errorf("sitemap %v, env %v, the owner's own %v", has("/sitemap.xml"), has("/env.js"), has("/manifest.json"))
	}
	if ps, _ := v.st.WrongPatterns(); len(ps) != 1 || ps[0].Pattern != "/sitemap.xml" || ps[0].Who != "everyone" {
		t.Errorf("dropped: %+v", ps)
	}
	if err := v.e.PutBackPattern("/sitemap.xml"); err != nil {
		t.Fatal(err)
	}
	learn()
	if !has("/sitemap.xml") {
		t.Error("dropped again after the owner put it back")
	}
}

// The daily summary says why one went.
func TestSummarySaysWhyDropped(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.ProbePaths = append(s.ProbePaths, "/sitemap.xml")
	v.st.SaveSettings(s)
	v.e.kvSave(patternsKey, []string{"/sitemap.xml"})
	if err := v.e.Learn(); err != nil {
		t.Fatal(err)
	}
	if got := v.e.learnedSince(v.now - 60); !slices.Contains(got, "dropped probe pattern /sitemap.xml (browsers and search engines ask any site for it)") {
		t.Errorf("%q", got)
	}
}

// A flood of passers-by costs little: the day is read every half minute, and
// only of those who could reach the count.
func TestDayIsCheap(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.OwnDomains, s.NoHostOwn = []string{"example.com"}, detect.Threshold{Count: 5, Minutes: 10}
	v.st.SaveSettings(s)
	ask := func(ip, host string, n int) {
		for i := range n {
			v.src.queue = append(v.src.queue, event.Event{Time: v.now - 7200 - int64(i)*600, Kind: event.NoHost, IP: ip, Detail: host, Host: host, Page: fmt.Sprintf("/p%d", i), Source: "traefik"})
		}
	}
	ask("203.0.113.5", "old.example.com", 2) // two of ten: not even with every bot sign
	ask("203.0.113.6", "old.example.com", 3)
	ask("203.0.113.7", "shop.example.org", 5) // not the owner's
	ask("2001:db8::1", "old.example.com", 2)  // one /64
	ask("2001:db8::2", "old.example.com", 1)
	v.round(t)
	who := map[string]int{}
	for _, ev := range v.e.day {
		who[ev.IP]++
	}
	if len(who) != 3 || who["203.0.113.6"] != 3 || who["2001:db8::1"] != 2 || who["2001:db8::2"] != 1 {
		t.Errorf("kept %v", who)
	}
	ask("203.0.113.8", "old.example.com", 10)
	v.now += 10
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.8/32"); b != nil {
		t.Error("the day was read again after ten seconds")
	}
	v.now += 20
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.8/32"); b == nil {
		t.Error("not read again after half a minute")
	}
}
