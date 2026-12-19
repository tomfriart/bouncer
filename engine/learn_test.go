package engine

import (
	"reflect"
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

type learnCase struct {
	evs  []detect.Stored
	bans []store.Ban
}

func (c *learnCase) ask(ip, detail string) {
	c.evs = append(c.evs, detect.Stored{ID: int64(len(c.evs) + 1), Event: event.Event{Time: 1_800_000_000 + int64(len(c.evs)), Kind: event.Web, IP: ip, Detail: detail}})
}

func (c *learnCase) ban(network, rule string) {
	c.bans = append(c.bans, store.Ban{Network: network, Source: "rule", Rule: rule})
}

// three scanners from three networks, banned by strong rules
var scanners = []string{"203.0.113.1", "198.51.100.1", "192.0.2.1"}

func (c *learnCase) scanners(detail string) {
	for _, ip := range scanners {
		c.ask(ip, detail)
	}
}

func patterns(s []Suggestion) []string {
	var out []string
	for _, x := range s {
		out = append(out, x.Pattern)
	}
	return out
}

func TestSuggest(t *testing.T) {
	var c learnCase
	c.ban("203.0.113.1/32", "probe")
	c.ban("198.51.100.1/32", "ssh")
	c.ban("192.0.2.1/32", "exploit")
	c.ban("203.0.113.9/32", "web")    // a weak rule: neither scanner nor user
	c.ban("198.51.100.9/32", "probe") // same /24 as a scanner

	c.scanners("404 /env.js")                                // suggested
	c.scanners("404 /Env.JS")                                // the same, in other case
	c.scanners("404 /.config/gcloud/a.db")                   // three in one folder:
	c.scanners("404 /.config/gcloud/b.json")                 // the folder is suggested
	c.scanners("404 /.config/gcloud/c.json")                 //
	c.scanners("404 /config.json")                           // a user asked too
	c.ask("2001:db8::77", "404 /config.json")                //
	c.scanners("404 /api/health")                            // answered for a user
	c.scanners("403 /admin")                                 // not a 404
	c.scanners("404 /.env")                                  // on the probe list already
	c.scanners("404 /robots.txt")                            // ignored
	c.scanners("404 /never.js")                              // owner said never
	c.scanners("404 /")                                      // too broad
	c.ask("203.0.113.1", "404 /two.js")                      // two networks only
	c.ask("198.51.100.1", "404 /two.js")                     //
	c.ask("198.51.100.9", "404 /two.js")                     //
	c.ask("203.0.113.1", "404 /weak.js")                     // a weak ban is not bad
	c.ask("198.51.100.1", "404 /weak.js")                    //
	c.ask("203.0.113.9", "404 /weak.js")                     //
	c.scanners("404 /gone.php?x=" + strings.Repeat("a", 10)) // query dropped

	c.scanners("404 /api")                 // no file, no hidden folder: too broad
	c.scanners("404 /a.b")                 // too short
	c.scanners("404 /site.js")             // a path that starts with it was answered
	c.scanners("404 /lib.js")              // a user got an error on a path that starts with it
	c.ask("2001:db8::77", "404 /lib.json") //
	c.scanners("404 /app/x/a.js")          // a folder two deep may be suggested,
	c.scanners("404 /app/x/b.js")          //
	c.scanners("404 /app/x/c.js")          //
	c.scanners("404 /top/a.js")            // one level deep may not: its files are
	c.scanners("404 /top/b.js")            //
	c.scanners("404 /top/c.js")            //

	ix := PathIndex{"/api/health", "/site.json"}
	got := Suggest(LearnInput{Events: c.evs, Bans: c.bans, Probe: []string{"/.env"}, Ignore: []string{"/robots.txt"}, Never: []string{"/never.js"},
		Answered: ix.Covers})
	if want := []string{"/.config/gcloud/", "/app/x/", "/env.js", "/gone.php", "/top/a.js", "/top/b.js", "/top/c.js"}; !reflect.DeepEqual(patterns(got), want) {
		t.Fatalf("got %q, want %q", patterns(got), want)
	}
	for _, s := range got {
		if s.Addresses != 3 || s.Networks != 3 || len(s.Examples) == 0 || s.Last == 0 {
			t.Fatalf("%+v", s)
		}
	}
	if ex := got[0].Examples; len(ex) != 3 || ex[0] != "/.config/gcloud/a.db" {
		t.Fatalf("examples %q", ex)
	}
}

// A folder is never suggested when one of your sites answered something in
// it, or a user got an error in it; its files may still be.
func TestSuggestFolderGuarded(t *testing.T) {
	var c learnCase
	for i, ip := range scanners {
		c.ban(ip+"/32", []string{"probe", "scan", "trapname"}[i])
	}
	c.scanners("404 /app/x/a.js")
	c.scanners("404 /app/x/b.js")
	c.scanners("404 /app/x/c.js")
	got := Suggest(LearnInput{Events: c.evs, Bans: c.bans, Answered: PathIndex{"/app/x/index.html"}.Covers})
	if want := []string{"/app/x/a.js", "/app/x/b.js", "/app/x/c.js"}; !reflect.DeepEqual(patterns(got), want) {
		t.Fatalf("got %q", patterns(got))
	}
	// never suggest a folder: its files aren't suggested either
	got = Suggest(LearnInput{Events: c.evs, Bans: c.bans, Never: []string{"/app/"}})
	if len(got) != 0 {
		t.Fatalf("got %q", patterns(got))
	}
}

// A probe ban that rests only on learned patterns is not evidence: learning
// must not feed on its own results.
func TestSuggestIgnoresLearnedBans(t *testing.T) {
	var c learnCase
	for i, ip := range scanners {
		c.bans = append(c.bans, store.Ban{Network: ip + "/32", Source: "rule", Rule: "probe", EvidenceIDs: []int64{int64(100 + i)}})
	}
	c.scanners("404 /next.js")
	evidence := map[int64]string{100: "/learned.js", 101: "/learned.js", 102: "/learned.js"}
	in := LearnInput{Events: c.evs, Bans: c.bans, Learned: []string{"/learned.js"}, Evidence: evidence}
	if got := Suggest(in); len(got) != 0 {
		t.Fatalf("learned from its own bans: %q", patterns(got))
	}
	// caught by what the probe list had besides learned patterns: evidence
	c2 := in
	c2.Evidence = map[int64]string{100: "/.env", 101: "/.git/config", 102: "/wp-login.php"}
	if got := Suggest(c2); len(got) != 1 {
		t.Fatalf("got %q", patterns(got))
	}
}

func TestScannerLike(t *testing.T) {
	for p, want := range map[string]bool{"/.env.local": true, "/.config/gcloud/": true, "/backup.sql": true, "/x/site.zip": true,
		"/wp/x.php": true, "/env.js": false, "/app/x/": false, "/config.json": false} {
		if scannerLike(p) != want {
			t.Errorf("%s: want %v", p, want)
		}
	}
}
