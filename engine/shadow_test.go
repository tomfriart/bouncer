package engine

import (
	"testing"

	"bouncer/event"
)

func (v *env) probe(ip string) {
	v.src.queue = append(v.src.queue, event.Event{Time: v.now - 5, Kind: event.Probe, IP: ip, Detail: "/.env", Source: "sshd"})
}

func shadowDiffs(t *testing.T, v *env) map[string][2]string {
	t.Helper()
	ds, err := v.st.ShadowDiffs(0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][2]string{}
	for _, d := range ds {
		out[d.Network] = [2]string{d.Old, d.New}
	}
	return out
}

// Both ban a plain SSH guesser: nothing to report.
func TestShadowAgrees(t *testing.T) {
	v := setup(t, false)
	v.ssh("203.0.113.5", 5)
	v.probe("198.51.100.7")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil {
		t.Fatal("the old engine didn't ban")
	}
	if d := shadowDiffs(t, v); len(d) != 0 {
		t.Fatalf("disagreements %v", d)
	}
}

// The new engine sends a marked person with certain evidence to review; the
// old one bans. With the rules deciding, the old engine's ban stands.
func TestShadowCertainWithStrongSign(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "rules")
	v.st.MarkPerson("203.0.113.7/32", "you marked it as a person", v.now+86400)
	v.probe("203.0.113.7")
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.7/32"); b == nil || !b.Active {
		t.Fatal("the old engine's ban didn't stand")
	}
	if d := shadowDiffs(t, v); d["203.0.113.7/32"] != [2]string{"ban", "review"} {
		t.Fatalf("disagreements %v", d)
	}
}

// Bot signs push uncertain evidence over 100 before the rule's count.
func TestShadowSignsBanEarlier(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "rules")
	v.e.Hosting = func(string) bool { return true }
	v.ssh("203.0.113.9", 4) // 4 of 5: 80 × 1.5 for the hosting network
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.9/32"); b != nil {
		t.Fatal("the old engine banned under its count")
	}
	d, _ := v.st.ShadowDiffs(0)
	if len(d) != 1 || d[0].Old != "leave" || d[0].New != "ban" || d[0].Score != 120 {
		t.Fatalf("disagreements %+v", d)
	}
}

// An address on the never-ban list: neither acts.
func TestShadowNeverBan(t *testing.T) {
	v := setup(t, false)
	v.probe("192.0.2.77") // home
	v.round(t)
	if d := shadowDiffs(t, v); len(d) != 0 {
		t.Fatalf("disagreements %v", d)
	}
}

// A fault in the new engine never stops the old one.
func TestShadowFaultContained(t *testing.T) {
	v := setup(t, false)
	v.e.Owner = func(string) string { panic("boom") }
	v.ssh("203.0.113.5", 5)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil || !b.Active {
		t.Fatal("the old engine stopped")
	}
}

// With the new engine deciding, the disagreements are kept the other way
// round: the rules would have banned, the new engine reviews.
func TestShadowReversed(t *testing.T) {
	v := setup(t, false)
	useEngine(t, v, "new")
	v.st.MarkPerson("203.0.113.7/32", "you marked it as a person", v.now+86400)
	v.probe("203.0.113.7")
	v.round(t)
	if d := shadowDiffs(t, v); d["203.0.113.7/32"] != [2]string{"ban", "review"} {
		t.Fatalf("disagreements %v", d)
	}
}
