package engine

import (
	"errors"
	"slices"
	"testing"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

// An undone limit is the owner's at once, and stays so through the nights until
// it may learn again.
func TestUndoSurvivesTheNight(t *testing.T) {
	v := nights(t)
	v.night(t)
	if got := v.inForce(t); got != [4]int{15, 12, 40, 15} {
		t.Fatalf("first night %v", got)
	}
	if err := v.e.UndoLimit("nohost"); err != nil {
		t.Fatal(err)
	}
	if got := v.inForce(t); got != [4]int{20, 12, 40, 15} {
		t.Fatalf("after undo %v", got)
	}
	if cs, _ := v.st.LimitChanges(0); !cs[0].Undone || cs[0].Rule != "nohost" || cs[0].Was != 15 || cs[0].Now != 20 || cs[0].At != v.now {
		t.Fatalf("written down: %+v", cs[0])
	}
	for i := 0; i < 2; i++ {
		v.now += days
		v.night(t)
	}
	if got := v.inForce(t); got != [4]int{20, 7, 40, 15} {
		t.Fatalf("two nights later %v", got)
	}
	if err := v.e.LetLearn("nohost"); err != nil {
		t.Fatal(err)
	}
	if got := v.inForce(t); got[0] != 20 {
		t.Fatalf("moved before the night: %v", got)
	}
	v.now += days
	v.night(t)
	if got := v.inForce(t); got[0] != 15 {
		t.Fatalf("learning again: %v", got)
	}
	for _, rule := range []string{"ssh", "", "nothing"} {
		if err := v.e.UndoLimit(rule); !errors.Is(err, ErrNotLearned) {
			t.Fatalf("%q: %v", rule, err)
		}
		if err := v.e.LetLearn(rule); !errors.Is(err, ErrNotLearned) {
			t.Fatalf("%q: %v", rule, err)
		}
	}
}

// One can say so before the first night too, and it isn't a change.
func TestUndoBeforeTheFirstNight(t *testing.T) {
	v := nights(t)
	if err := v.e.UndoLimit("nohostOwn"); err != nil {
		t.Fatal(err)
	}
	if cs, _ := v.st.LimitChanges(0); len(cs) != 0 {
		t.Fatalf("%+v", cs)
	}
	v.night(t)
	if got := v.inForce(t); got != [4]int{15, 15, 40, 15} {
		t.Fatalf("%v", got)
	}
	ls, err := v.e.LimitsNow()
	if err != nil || len(ls) != 4 || !ls[1].Held || ls[0].Held || ls[0].Value != 15 || ls[0].Base != 20 {
		t.Fatalf("%+v %v", ls, err)
	}
}

// What the owner takes off the list counts again at once, and isn't learned
// again: not at night, not by a yes.
func TestForgottenStaysForgotten(t *testing.T) {
	v := nights(t)
	v.logged(t, v.now-3600, tripIP, event.Web, chat, "/api/ios/config")
	v.logged(t, v.now-3600, tripIP, event.Web, chat, "/api/ios/keys")
	v.st.AddPersonDays([]store.PersonDay{{Network: tripNet, Day: v.now / 86400, Why: "home"}})
	v.night(t)
	if len(v.normals(t)) != 2 {
		t.Fatalf("%q", v.normals(t))
	}
	v.e.normal() // read once: what is forgotten counts from now on, not from the next night
	if err := v.e.ForgetNormal(chat, "/api/ios/config"); err != nil {
		t.Fatal(err)
	}
	if v.e.normal()(detect.Asked{Host: chat, Page: "/api/ios/config"}) || !v.e.normal()(detect.Asked{Host: chat, Page: "/api/ios/keys"}) {
		t.Fatal("the wrong one is in force")
	}
	v.now += days
	v.night(t)
	v.ask(20)
	v.round(t)
	if !v.banned(t, tripIP) {
		t.Fatal("no ban")
	}
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	if got := v.normals(t); slices.Contains(got, chat+" /api/ios/config") || !slices.Contains(got, chat+" /api/ios/keys") {
		t.Fatalf("%q", got)
	}
	if err := v.e.ForgetNormal(chat, "/nothing"); !errors.Is(err, ErrNotLearned) {
		t.Fatal(err)
	}
	if err := v.e.ForgetNormal(chat, "/api/ios/config"); !errors.Is(err, ErrNotLearned) { // twice
		t.Fatal(err)
	}
}

// A pattern put back is the owner's own from then on.
func TestPutBackStays(t *testing.T) {
	v := nights(t)
	if _, err := v.e.addPatterns([]Suggestion{{Pattern: "/config.js", Addresses: 3}}, v.now, true); err != nil {
		t.Fatal(err)
	}
	v.logged(t, v.now-3600, tripIP, event.Probe, chat, "/config.json")
	v.st.AddPersonDays([]store.PersonDay{{Network: tripNet, Day: v.now / 86400, Why: "home"}})
	v.night(t)
	has := func() bool { s, _ := v.st.Settings(); return slices.Contains(s.ProbePaths, "/config.js") }
	if has() {
		t.Fatal("not dropped")
	}
	if err := v.e.PutBackPattern("/config.js"); err != nil {
		t.Fatal(err)
	}
	if err := v.e.PutBackPattern("/config.js"); !errors.Is(err, ErrNotLearned) { // twice
		t.Fatal(err)
	}
	if ps, _ := v.st.WrongPatterns(); !has() || len(ps) != 1 || !ps[0].Back {
		t.Fatalf("not back: %+v", ps)
	}
	v.now += days
	v.night(t)
	if !has() {
		t.Fatal("dropped again")
	}
	if err := v.e.PutBackPattern("/env.js"); !errors.Is(err, ErrNotLearned) {
		t.Fatal(err)
	}
	var never []string
	v.e.kvList(neverKey, &never)
	if slices.Contains(never, "/config.js") {
		t.Fatal("still on the never list")
	}
}

// The owner typed it back in before: still one line on the probe list.
func TestPutBackIsNotTwiceOnTheList(t *testing.T) {
	v := nights(t)
	v.st.AddWrongPattern(store.WrongPattern{Pattern: "/config.js", Page: "/config.json", Host: chat, Who: "home", At: v.now})
	s, _ := v.st.Settings()
	s.ProbePaths = []string{"/.env", "/config.js"}
	v.st.SaveSettings(s)
	if err := v.e.PutBackPattern("/config.js"); err != nil {
		t.Fatal(err)
	}
	if s, _ := v.st.Settings(); !slices.Equal(s.ProbePaths, []string{"/.env", "/config.js"}) {
		t.Fatalf("%q", s.ProbePaths)
	}
}
