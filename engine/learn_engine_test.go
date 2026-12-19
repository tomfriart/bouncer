package engine

import (
	"slices"
	"testing"

	"bouncer/event"
	"bouncer/store"
)

func learnSetup(t *testing.T, auto bool, path string) *env {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.LearnAuto = auto
	v.st.SaveSettings(s)
	var evs []event.Event
	for _, ip := range scanners {
		v.st.PutBan(&store.Ban{Network: ip + "/32", Source: "rule", Rule: "probe", Created: v.now, Active: true})
		evs = append(evs, event.Event{Time: v.now - 60, Kind: event.Web, IP: ip, Detail: "404 " + path, Source: "traefik"})
	}
	v.st.AddEvents("traefik", "1", evs)
	if err := v.e.Learn(); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestLearnSuggests(t *testing.T) {
	v := learnSetup(t, false, "/env.js")
	if got := patterns(v.e.Suggestions()); !slices.Equal(got, []string{"/env.js"}) {
		t.Fatalf("got %q", got)
	}
	if err := v.e.ActOnSuggestion("/nope.js", "add"); err == nil {
		t.Fatal("added a pattern that wasn't suggested")
	}
	if err := v.e.ActOnSuggestion("/env.js", "add"); err != nil {
		t.Fatal(err)
	}
	if s, _ := v.st.Settings(); !slices.Contains(s.ProbePaths, "/env.js") {
		t.Fatal("not on the probe list")
	}
	if got := v.e.Suggestions(); len(got) != 0 {
		t.Fatalf("still suggested: %q", patterns(got))
	}
}

func TestLearnNever(t *testing.T) {
	v := learnSetup(t, false, "/env.js")
	if err := v.e.ActOnSuggestion("/env.js", "never"); err != nil {
		t.Fatal(err)
	}
	v.now += 3600 // the next learning
	v.e.Learn()
	if got := v.e.Suggestions(); len(got) != 0 {
		t.Fatalf("suggested again: %q", patterns(got))
	}
	if s, _ := v.st.Settings(); slices.Contains(s.ProbePaths, "/env.js") {
		t.Fatal("added")
	}
}

func TestLearnAuto(t *testing.T) {
	v := learnSetup(t, true, "/db.dump")
	if s, _ := v.st.Settings(); !slices.Contains(s.ProbePaths, "/db.dump") {
		t.Fatal("not added by itself")
	}
	if got := v.e.Suggestions(); len(got) != 0 {
		t.Fatalf("%q", patterns(got))
	}
	if l := v.e.Learned(); len(l) != 1 || l[0].Pattern != "/db.dump" || l[0].Time == 0 {
		t.Fatalf("%+v", l)
	}
}

// Adding by themselves takes only what looks like a scanner target; the rest
// waits for the owner.
func TestLearnAutoOnlyScannerTargets(t *testing.T) {
	v := learnSetup(t, true, "/env.js")
	if s, _ := v.st.Settings(); slices.Contains(s.ProbePaths, "/env.js") {
		t.Fatal("added by itself")
	}
	if got := patterns(v.e.Suggestions()); !slices.Equal(got, []string{"/env.js"}) {
		t.Fatalf("got %q", got)
	}
}

// Learning runs at most every learnEvery seconds.
func TestLearnInterval(t *testing.T) {
	v := learnSetup(t, false, "/env.js")
	v.st.AddEvents("traefik", "2", []event.Event{{Time: v.now - 30, Kind: event.Web, IP: "203.0.113.1", Detail: "404 /other.js", Source: "traefik"},
		{Time: v.now - 30, Kind: event.Web, IP: "198.51.100.1", Detail: "404 /other.js", Source: "traefik"},
		{Time: v.now - 30, Kind: event.Web, IP: "192.0.2.1", Detail: "404 /other.js", Source: "traefik"}})
	v.now += 60
	v.e.Learn()
	if len(v.e.Suggestions()) != 1 {
		t.Fatal("learned again too soon")
	}
	v.now += learnEvery
	v.e.Learn()
	if len(v.e.Suggestions()) != 2 {
		t.Fatalf("%q", patterns(v.e.Suggestions()))
	}
}
