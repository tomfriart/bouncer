package learn

import (
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"bouncer/detect"
	"bouncer/event"
)

const (
	today   = 20000
	now     = today*86400 + 4*3600 // four in the morning
	noon    = now - 16*3600        // yesterday
	person  = "203.0.113.5"
	other   = "203.0.113.99" // nobody we know
	scanner = "198.51.100.9"
)

// journal is what the log kept: one line a call.
type journal struct{ evs []detect.Stored }

func (j *journal) add(ip string, at int64, kind event.Kind, detail, host, page string) {
	j.evs = append(j.evs, detect.Stored{ID: int64(len(j.evs) + 1), Event: event.Event{Time: at, Kind: kind, IP: ip, Detail: detail, Host: host, Page: page, Source: "traefik"}})
}

// refused is a page a site of ours refused.
func (j *journal) refused(ip string, at int64, host, page string) {
	j.add(ip, at, event.Web, "404 "+page, host, page)
}

// unknown is a request for a name no site here has.
func (j *journal) unknown(ip string, at int64, host, page string) {
	j.add(ip, at, event.NoHost, host, host, page)
}

func (j *journal) probe(ip string, at int64, host, page string) {
	j.add(ip, at, event.Probe, page, host, page)
}

func on(ip string, at int64) Day {
	return Day{detect.Key(netip.MustParseAddr(ip)), at / 86400}
}

// input: person was at home yesterday. example.com is ours, and so is the site
// shop.example.net.
func input(j *journal) Input {
	st := detect.DefaultSettings
	st.OwnDomains = []string{"example.com"}
	return Input{
		In: detect.Input{Now: now, Events: j.evs, Settings: st, Seen: func(host string) int64 {
			if host == "chat.example.com" || host == "shop.example.net" {
				return now
			}
			return 0
		}},
		People: map[Day]string{on(person, noon): "home"},
	}
}

func names(fs []Found) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Host+" "+f.Page)
	}
	return out
}

func learns(t *testing.T, in Input, want ...string) {
	t.Helper()
	fresh, _, _ := Requests(in)
	if got := names(fresh); !slices.Equal(got, append([]string{}, want...)) {
		t.Fatalf("learned %q, want %q", got, want)
	}
}

// What people's own apps and bookmarks ask for in vain is normal here.
func TestTeachesRefusedPages(t *testing.T) {
	j := &journal{}
	j.refused(person, noon, "chat.example.com", "/api/ios/config")
	j.refused(person, noon+60, "chat.example.com", "/rooms/!abc:example.com/keys/12")
	j.refused(person, noon+90, "chat.example.com", "/api/ios/config") // again
	j.unknown(person, noon+100, "wiki.example.com", "/favicon.ico")   // an old bookmark
	j.refused(person, noon+110, "shop.example.net", "/legacy")
	j.refused(other, noon, "chat.example.com", "/not/theirs")
	j.refused(person, noon-86400, "chat.example.com", "/another/day") // not known to be a person then
	in := input(j)
	learns(t, in, "chat.example.com /api/ios/config", "chat.example.com /rooms/*/keys/*", "shop.example.net /legacy", "wiki.example.com /")
	fresh, _, _ := Requests(in)
	if f := fresh[0]; f.Who != "home" || f.Last != noon+90 {
		t.Fatalf("%+v", f)
	}

	// once on the list they are only used
	in.In.Normal = func(a detect.Asked) bool { return a.Host == "chat.example.com" }
	learns(t, in, "shop.example.net /legacy", "wiki.example.com /")
	if _, used, _ := Requests(in); !slices.Equal(names(used), []string{"chat.example.com /api/ios/config", "chat.example.com /rooms/*/keys/*"}) || used[0].Last != noon+90 {
		t.Fatalf("used %+v", used)
	}
}

// An IPv6 household is one group, whatever address its devices take.
func TestTeachesByGroup(t *testing.T) {
	j := &journal{}
	j.refused("2001:db8:1:2::a", noon, "chat.example.com", "/one")
	j.refused("2001:db8:1:2::b", noon, "chat.example.com", "/two")
	j.refused("2001:db8:1:3::a", noon, "chat.example.com", "/neighbour")
	in := input(j)
	in.People = map[Day]string{on("2001:db8:1:2::ffff", noon): "login"}
	learns(t, in, "chat.example.com /one", "chat.example.com /two")
}

func TestNeverLearns(t *testing.T) {
	for name, c := range map[string]struct {
		ask   func(j *journal)
		setup func(in *Input)
	}{
		"a hidden file":       {ask: func(j *journal) { j.refused(person, noon, "chat.example.com", "/.config/app") }},
		"someone else's name": {ask: func(j *journal) { j.unknown(person, noon, "other.example.org", "/") }},
		"the bare address":    {ask: func(j *journal) { j.unknown(person, noon, "192.0.2.1", "/") }},
		"no name at all":      {ask: func(j *journal) { j.unknown(person, noon, "", "/") }},
		"what a scanner asked for too": {ask: func(j *journal) {
			j.unknown(person, noon, "old.example.com", "/")
			j.unknown(scanner, noon-10*86400, "old.example.com", "/robots.txt")
			j.probe(scanner, noon-9*86400, "chat.example.com", "/.env")
		}},
		"a file of a page":     {ask: func(j *journal) { j.refused(person, noon, "chat.example.com", "/app.js.map") }},
		"a mail program's own": {ask: func(j *journal) { j.unknown(person, noon, "autodiscover.example.com", "/") }},
		"what the site has": {ask: func(j *journal) { j.refused(person, noon, "chat.example.com", "/settings") },
			setup: func(in *Input) {
				in.In.ServedPage = func(host, page string) bool { return host == "chat.example.com" && page == "/settings" }
			}},
		"what the owner forgot": {ask: func(j *journal) { j.refused(person, noon, "chat.example.com", "/settings") },
			setup: func(in *Input) {
				in.Never = func(a detect.Asked) bool { return a == detect.Asked{Host: "chat.example.com", Page: "/settings"} }
			}},
		"a failed login": {ask: func(j *journal) {
			j.add(person, noon, event.Login, "Immich: wrong password", "chat.example.com", "/api/auth/login")
		}},
	} {
		j := &journal{}
		c.ask(j)
		in := input(j)
		if c.setup != nil {
			c.setup(&in)
		}
		if fresh, used, wrong := Requests(in); len(fresh)+len(used)+len(wrong) != 0 {
			t.Errorf("%s: %+v %+v %+v", name, fresh, used, wrong)
		}
	}
	// the same name, another page: a scanner's visit to one doesn't spoil the other
	j := &journal{}
	j.unknown(person, noon, "old.example.com", "/login")
	j.unknown(scanner, noon, "old.example.com", "/")
	j.probe(scanner, noon, "chat.example.com", "/.env")
	learns(t, input(j), "old.example.com /login")
}

// The owner trying out an attack from home teaches nothing that day, and the
// day before still does.
func TestADayOfTestsTeachesNothing(t *testing.T) {
	for name, test := range map[string]func(j *journal){
		"probe":     func(j *journal) { j.probe(person, noon+5, "chat.example.com", "/.env") },
		"method":    func(j *journal) { j.add(person, noon+5, event.Probe, "method FOO", "chat.example.com", "/") },
		"exploit":   func(j *journal) { j.add(person, noon+5, event.Exploit, "${jndi: in /", "chat.example.com", "/") },
		"agent":     func(j *journal) { j.add(person, noon+5, event.Agent, "sqlmap/1.8", "chat.example.com", "/") },
		"trap name": func(j *journal) { j.add(person, noon+5, event.TrapName, "vpn.example.com", "vpn.example.com", "/") },
		"trap port": func(j *journal) { j.add(person, noon+5, event.Scan, "tcp/23", "", "") },
		"ssh user":  func(j *journal) { j.add(person, noon+5, event.SSH, "invalid user oracle", "", "") },
		"stray":     func(j *journal) { j.unknown(person, noon+5, "192.0.2.1", "/admin/index.html") },
	} {
		j := &journal{}
		j.refused(person, noon, "chat.example.com", "/api/ios/config")
		j.refused(person, noon-86400, "chat.example.com", "/the/day/before")
		test(j)
		in := input(j)
		in.People[on(person, noon-86400)] = "home"
		if got := Clean(in); !reflect.DeepEqual(got, map[Day]string{on(person, noon-86400): "home"}) {
			t.Errorf("%s: clean days %v", name, got)
		}
		if fresh, _, _ := Requests(in); !slices.Equal(names(fresh), []string{"chat.example.com /the/day/before"}) {
			t.Errorf("%s: learned %+v", name, fresh)
		}
	}
}

// Someone's tests don't make them a scanner: what they asked for that day can
// still be learned from others.
func TestOwnersTestsSpoilNothing(t *testing.T) {
	j := &journal{}
	j.refused(person, noon, "chat.example.com", "/api/ios/config")
	j.probe(person, noon, "chat.example.com", "/.env")
	j.refused("203.0.113.6", noon, "chat.example.com", "/api/ios/config")
	in := input(j)
	in.People[on("203.0.113.6", noon)] = "login"
	learns(t, in, "chat.example.com /api/ios/config")
}

// More than fifty new requests in a day is somebody testing.
func TestFiftyOneNewTeachNothing(t *testing.T) {
	for n, want := range map[int]int{50: 50, 51: 0} {
		j := &journal{}
		for i := 0; i < n; i++ {
			j.refused(person, noon+int64(i), "chat.example.com", fmt.Sprintf("/page%c%c", 'a'+i%26, 'a'+i/26))
		}
		in := input(j)
		if fresh, _, _ := Requests(in); len(fresh) != want {
			t.Errorf("%d new: learned %d", n, len(fresh))
		}
		// what is on the list already isn't new
		in.In.Normal = func(a detect.Asked) bool { return a.Page == "/pageaa" }
		if fresh, _, _ := Requests(in); len(fresh) != n-1 && n == 51 {
			t.Errorf("%d, one known: learned %d", n, len(fresh))
		}
	}
}

// A visitor who comes every day may be a patient bot: nothing is learned from
// anyone who isn't provably a person.
func TestRegularsTeachNothing(t *testing.T) {
	j := &journal{}
	for d := int64(0); d < 20; d++ {
		j.refused(other, noon-d*86400, "chat.example.com", "/api/ios/config")
	}
	learns(t, input(j))
}

// A pattern the pattern finder put on the probe list goes when a person asks a
// site of ours for something it matches.
func TestWrongPattern(t *testing.T) {
	j := &journal{}
	j.probe(person, noon, "chat.example.com", "/config.json")
	j.refused(person, noon+1, "chat.example.com", "/api/ios/config")
	with := func(probe, learned []string) Input {
		in := input(j)
		in.In.Settings.ProbePaths, in.Learned = probe, learned
		return in
	}
	in := with([]string{"/.env", "/config.js"}, []string{"/config.js", "/gone"})
	fresh, _, wrong := Requests(in)
	if len(wrong) != 1 || wrong[0].Pattern != "/config.js" || wrong[0].Asked != (detect.Asked{Host: "chat.example.com", Page: "/config.json"}) || wrong[0].Who != "home" || wrong[0].Last != noon {
		t.Fatalf("wrong %+v", wrong)
	}
	if !slices.Equal(names(fresh), []string{"chat.example.com /api/ios/config"}) { // it is no attack: the day teaches
		t.Fatalf("learned %+v", fresh)
	}
	// the owner's own pattern matches it too: then it is an attack
	fresh, _, wrong = Requests(with([]string{"/config", "/config.js"}, []string{"/config.js"}))
	if len(wrong)+len(fresh) != 0 {
		t.Fatalf("against the owner's pattern: %+v %+v", wrong, fresh)
	}
	// off the list already: nothing to drop, and no attack
	fresh, _, wrong = Requests(with([]string{"/.env"}, []string{"/config.js"}))
	if len(wrong) != 0 || len(fresh) != 1 {
		t.Fatalf("off the list: %+v %+v", wrong, fresh)
	}
	// nobody we know, or not on a site of ours
	in.People = nil
	if _, _, wrong := Requests(in); len(wrong) != 0 {
		t.Fatalf("a stranger's: %+v", wrong)
	}
	j = &journal{}
	j.probe(person, noon, "192.0.2.1", "/config.json")
	if _, _, wrong := Requests(with([]string{"/config.js"}, []string{"/config.js"})); len(wrong) != 0 {
		t.Fatalf("on the bare address: %+v", wrong)
	}
}

// Without the pattern a refused page is just that: it is learned with it, or it
// would count from then on.
func TestWrongPatternTeachesItsPage(t *testing.T) {
	j := &journal{}
	j.probe(person, noon, "chat.example.com", "/api/ios/config")
	in := input(j)
	in.In.Settings.ProbePaths, in.Learned = []string{"/api/ios/"}, []string{"/api/ios/"}
	fresh, _, wrong := Requests(in)
	if len(wrong) != 1 || !slices.Equal(names(fresh), []string{"chat.example.com /api/ios/config"}) {
		t.Fatalf("wrong %+v, learned %+v", wrong, fresh)
	}
}

// Someone only a found pattern ever banned is no proven scanner.
func TestFoundPatternProvesNoScanner(t *testing.T) {
	j := &journal{}
	j.probe(other, noon, "chat.example.com", "/config.json")
	j.refused(other, noon, "chat.example.com", "/api/ios/config")
	j.refused(person, noon, "chat.example.com", "/api/ios/config")
	in := input(j)
	in.In.Settings.ProbePaths, in.Learned = []string{"/config.js"}, []string{"/config.js"}
	learns(t, in, "chat.example.com /api/ios/config")
	in.In.Settings.ProbePaths = []string{"/config.js", "/config.json"} // the owner's word
	learns(t, in)
}
