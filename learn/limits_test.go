package learn

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"bouncer/detect"
	"bouncer/event"
)

// The six nights a limit takes from the owner's 20 to 5, and the others.
func TestNextLimit(t *testing.T) {
	for _, c := range []struct {
		what             string
		base, most, days int
		tight            bool
		want             []int // night by night, from base
	}{
		{"names, people do 2", 20, 2, 3, true, []int{15, 12, 9, 7, 6, 5, 5}},
		{"names, people do nothing", 20, 0, 30, true, []int{15, 12, 9, 7, 6, 5, 5}},
		{"own names, people do 4", 15, 4, 10, true, []int{12, 9, 8, 8}},
		{"two person-days are too few", 20, 2, 2, true, []int{20, 20}},
		{"people do more: at once", 20, 12, 1, true, []int{24, 24}},
		{"never above three times", 20, 40, 9, true, []int{60, 60}},
		{"a setting of 2 stays 2", 2, 1, 9, true, []int{2, 2}},
		{"a setting of 2, people do 2", 2, 2, 9, true, []int{4, 4}},
		{"a setting of 2, people do much", 2, 50, 9, true, []int{6, 6}},
		{"pages never below the owner's", 40, 12, 30, false, []int{40, 40}},
		{"pages, a busy app", 40, 25, 1, false, []int{50, 50}},
		{"pages, at most three times", 40, 90, 1, false, []int{120}},
	} {
		value := c.base
		for i, want := range c.want {
			if value = Next(c.base, value, c.most, c.days, c.tight); value != want {
				t.Errorf("%s, night %d: %d, want %d", c.what, i+1, value, want)
				break
			}
		}
	}
	// what loosened it is over 30 days ago: back down, a quarter a night
	if v := Next(40, 60, 12, 5, false); v != 45 {
		t.Errorf("pages back down: %d", v)
	}
}

// Most is what the busiest person did in any one window, whatever is on the
// "Normal here" list and whether a site answered in between. Days of tests are
// left out.
func TestMost(t *testing.T) {
	j := &journal{}
	for i := 0; i < 4; i++ { // four old names within ten minutes, and later one more
		j.unknown(person, noon+int64(i)*60, fmt.Sprintf("old%d.example.com", i), "/")
	}
	j.unknown(person, noon+7200, "old9.example.com", "/")
	for i := 0; i < 12; i++ {
		j.refused(person, noon+int64(i)*30, "chat.example.com", fmt.Sprintf("/page/%c", 'a'+i))
	}
	for i := 0; i < 5; i++ { // five at once
		j.refused("203.0.113.6", noon, "chat.example.com", fmt.Sprintf("/part/%c", 'a'+i))
	}
	for i := 0; i < 30; i++ { // a test from home, the day before
		j.unknown(person, noon-86400, fmt.Sprintf("try%d.example.com", i), "/")
		j.refused(other, noon, "chat.example.com", fmt.Sprintf("/theirs/%d-%c", i, 'a'+i%26))
	}
	j.probe(person, noon-86400, "chat.example.com", "/.env")
	in := input(j)
	in.People[on("203.0.113.6", noon)], in.People[on(person, noon-86400)] = "login", "home"
	in.In.Normal = func(detect.Asked) bool { return true }
	in.In.Settings.OwnDomains = []string{"example.com"}
	if got := Most(in, Clean(in)); !reflect.DeepEqual(got, map[string]int{"nohost": 0, "nohostOwn": 4, "web": 12, "burst": 5}) {
		t.Fatalf("%v", got)
	}
}

func limitsOf(ls []Limit) map[string]int {
	out := map[string]int{}
	for _, l := range ls {
		out[l.Rule] = l.Value
	}
	return out
}

func TestLimitsNightByNight(t *testing.T) {
	j := &journal{}
	for i := 0; i < 4; i++ {
		j.unknown(person, noon+int64(i), fmt.Sprintf("old%d.example.com", i), "/")
	}
	in := input(j)
	in.In.Settings.NoHost.Count, in.In.Settings.NoHostOwn.Count = 20, 15
	in.In.Settings.LearnLimits = true
	in.People[on("203.0.113.7", noon)], in.People[on("203.0.113.8", noon)] = "login", "login"
	ls := Limits(in, nil)
	if got := limitsOf(ls); !reflect.DeepEqual(got, map[string]int{"nohost": 15, "nohostOwn": 12, "web": 40, "burst": 10}) {
		t.Fatalf("first night %v", got)
	}
	if l := ls[1]; l != (Limit{Rule: "nohostOwn", Base: 15, Win: 600, Value: 12, Most: 4, Days: 3}) {
		t.Fatalf("%+v", l)
	}
	if l := ls[2]; l != (Limit{Rule: "web", Base: 40, Win: 600, Value: 40, Most: 0, Days: 3}) {
		t.Fatalf("%+v", l)
	}
	in.In.Now += 86400
	ls = Limits(in, ls)
	if l := ls[1]; l.Value != 9 {
		t.Fatalf("second night %+v", l)
	}
	if got, _ := Apply(in.In.Settings, ls); got.NoHost.Count != 12 || got.NoHostOwn.Count != 9 || got.Web.Count != 40 || got.Burst.Count != 10 {
		t.Fatalf("in force %+v %+v %+v %+v", got.NoHost, got.NoHostOwn, got.Web, got.Burst)
	}
	if in.In.Settings.NoHost.Count != 20 {
		t.Fatal("the owner's own number changed")
	}
}

// A number the owner changes by hand is the new starting point.
func TestHandChangeStartsOver(t *testing.T) {
	in := input(&journal{})
	in.In.Settings.LearnLimits = true
	for _, ip := range []string{"203.0.113.7", "203.0.113.8"} {
		in.People[on(ip, noon)] = "login"
	}
	in.In.Settings.NoHost.Count = 30 // it was 20, and had come down to 9
	old := []Limit{{Rule: "nohost", Base: 20, Win: 3600, Value: 9, Most: 2, Days: 9}}
	if got, most := Apply(in.In.Settings, old); got.NoHost.Count != 30 || most["nohost"] != 2 { // what people do in an hour is still true
		t.Fatalf("in force right after the change: %d, most %v", got.NoHost.Count, most)
	}
	if l := Limits(in, old)[0]; l.Base != 30 || l.Value != 23 {
		t.Fatalf("that night: %+v", l)
	}
	// so is a window: 9 in an hour says nothing about 9 in a day
	in.In.Settings.NoHost = detect.Threshold{Count: 20, Minutes: 1440}
	if got, most := Apply(in.In.Settings, old); got.NoHost.Count != 20 || len(most) != 0 {
		t.Fatalf("in force after the window changed: %d, most %v", got.NoHost.Count, most)
	}
	if l := Limits(in, old)[0]; l.Win != 86400 || l.Value != 15 {
		t.Fatalf("that night: %+v", l)
	}
}

// Unticked, or held after an Undo: the value stays, what people do is still
// worked out.
func TestHeldLimitsStay(t *testing.T) {
	j := &journal{}
	j.unknown(person, noon, "old.example.com", "/")
	in := input(j)
	in.In.Settings.NoHostOwn.Count, in.In.Settings.LearnLimits = 15, true
	in.People[on("203.0.113.7", noon)], in.People[on("203.0.113.8", noon)] = "login", "login"
	old := []Limit{{Rule: "nohostOwn", Base: 15, Win: 600, Value: 15, Held: true}}
	if l := Limits(in, old)[1]; l != (Limit{Rule: "nohostOwn", Base: 15, Win: 600, Value: 15, Most: 1, Days: 3, Held: true}) {
		t.Fatalf("held: %+v", l)
	}
	in.In.Settings.NoHostOwn.Count = 12 // their number again, and still theirs
	if l := Limits(in, old)[1]; l != (Limit{Rule: "nohostOwn", Base: 12, Win: 600, Value: 12, Most: 1, Days: 3, Held: true}) {
		t.Fatalf("held, then changed by hand: %+v", l)
	}
	in.In.Settings.NoHostOwn.Count, in.In.Settings.LearnLimits = 15, false
	old = []Limit{{Rule: "nohostOwn", Base: 15, Win: 600, Value: 9}}
	if l := Limits(in, old)[1]; l != (Limit{Rule: "nohostOwn", Base: 15, Win: 600, Value: 9, Most: 1, Days: 3}) {
		t.Fatalf("unticked: %+v", l)
	}
}

// Counting passwords and closed ports never changes, and neither does a rule
// that is off.
func TestLoginsAndSSHNeverLearn(t *testing.T) {
	j := &journal{}
	for i := 0; i < 9; i++ {
		j.add(person, noon+int64(i), event.Login, "Immich: wrong password", "chat.example.com", "/api/auth/login")
		j.add(person, noon+int64(i), event.SSH, "root", "", "")
	}
	in := input(j)
	in.In.Settings.LearnLimits = true
	in.In.Settings.RulesOff = []string{"burst"}
	in.In.Settings.Web.Count = 0 // off the old way
	var rules []string
	for _, l := range Limits(in, nil) {
		rules = append(rules, l.Rule)
	}
	if !slices.Equal(rules, []string{"nohost", "nohostOwn"}) {
		t.Fatalf("learned %q", rules)
	}
	// one that was learned before stays as it was, for when the rule is on again
	off := Limit{Rule: "burst", Base: 10, Win: 2, Value: 14, Most: 7, Days: 5, Held: true}
	if ls := Limits(in, []Limit{off}); len(ls) != 3 || ls[2] != off {
		t.Fatalf("a rule that is off: %+v", ls)
	}
	was := in.In.Settings
	got, _ := Apply(was, []Limit{{Rule: "ssh", Base: was.SSH.Count, Win: was.SSH.Minutes * 60, Value: 99}, {Rule: "login", Base: was.Login.Count, Win: was.Login.Minutes * 60, Value: 99}, {Rule: "scanPorts", Base: was.ScanPorts.Count, Win: was.ScanPorts.Minutes * 60, Value: 99}})
	if !reflect.DeepEqual(got, was) {
		t.Fatal("a login, SSH or port limit moved")
	}
}

// What people did at most is told once three person-days show it.
func TestMostIsToldOnceKnown(t *testing.T) {
	st := detect.DefaultSettings
	ls := []Limit{{Rule: "nohost", Base: 2, Win: 3600, Value: 4, Most: 2, Days: 3}, {Rule: "web", Base: 40, Win: 600, Value: 40, Most: 0, Days: 2}}
	got, most := Apply(st, ls)
	if got.NoHost.Count != 4 || !reflect.DeepEqual(most, map[string]int{"nohost": 2}) {
		t.Fatalf("%+v %v", got.NoHost, most)
	}
}

// Traefik without its routes at four in the morning hides nothing people did.
func TestOutageDoesNotTighten(t *testing.T) {
	j := &journal{}
	for i := 0; i < 4; i++ {
		j.unknown(person, noon+int64(i), fmt.Sprintf("old%d.example.com", i), "/")
	}
	j.unknown("203.0.113.31", now-60, "chat.example.com", "/")
	j.unknown("203.0.113.32", now-60, "chat.example.com", "/")
	in := input(j)
	seen := in.In.Seen
	in.In.Seen = func(host string) int64 { return min(seen(host), now-120) }
	if detect.RoutingDown(in.In.Events, in.In.Seen, in.In.Now) == 0 {
		t.Fatal("no outage in this test")
	}
	if got := Most(in, Clean(in)); got["nohostOwn"] != 4 {
		t.Fatalf("%v", got)
	}
}

// What people do at most depends on the minutes alone: another count of the
// owner's doesn't make us forget it.
func TestCurrentKeepsTheMost(t *testing.T) {
	st := detect.DefaultSettings
	st.NoHost = detect.Threshold{Count: 30, Minutes: 60}
	old := []Limit{{Rule: "nohost", Base: 20, Win: 3600, Value: 8, Most: 2, Days: 9}}
	if got := Current(st, old)[0]; got != (Limit{Rule: "nohost", Base: 30, Win: 3600, Value: 30, Most: 2, Days: 9}) {
		t.Errorf("another count: %+v", got)
	}
	st.NoHost.Minutes = 10
	if got := Current(st, old)[0]; got != (Limit{Rule: "nohost", Base: 30, Win: 600, Value: 30}) {
		t.Errorf("other minutes: %+v", got)
	}
}

// An undo leaves what was learned for a rule that is off now as it was.
func TestHoldKeepsWhatIsOff(t *testing.T) {
	st := detect.DefaultSettings
	st.NoHost, st.NoHostOwn = detect.Threshold{Count: 20, Minutes: 60}, detect.Threshold{}
	old := []Limit{{Rule: "nohost", Base: 20, Win: 3600, Value: 8}, {Rule: "nohostOwn", Base: 15, Win: 600, Value: 9, Most: 4, Days: 5}}
	ls, ok := Hold(st, old, "nohost", true)
	if !ok || ls[0].Value != 20 || !slices.Contains(ls, old[1]) {
		t.Fatalf("%v %+v", ok, ls)
	}
	if _, ok := Hold(st, old, "nohostOwn", true); ok {
		t.Fatal("a rule that is off")
	}
}

// The count for unknown names under your domains is also what makes a day of
// them too many, at twice as many: a person who does a few an hour all day
// keeps it up as well.
func TestLimitFollowsAWholeDay(t *testing.T) {
	j := &journal{}
	for i := range int64(11) { // 11 different ones, one an hour
		j.unknown(person, noon-6*3600+i*3600, "old.example.com", fmt.Sprintf("/part/%c", 'a'+i))
	}
	in := input(j)
	in.In.Settings.NoHostOwn.Count, in.In.Settings.LearnLimits = 15, true
	if got := Most(in, Clean(in))["nohostOwn"]; got != 6 {
		t.Errorf("most %d, want half of 11", got)
	}
	in.People[on("203.0.113.7", noon)], in.People[on("203.0.113.8", noon)] = "login", "login"
	var ls []Limit
	for range 12 {
		ls = Limits(in, ls)
	}
	if got := limitsOf(ls)["nohostOwn"]; got != 12 {
		t.Errorf("came down to %d", got)
	}
}
