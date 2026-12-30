package engine

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"bouncer/store"
)

type heldRunner struct {
	*fakeRunner
	during func()
}

func (r *heldRunner) Apply(script string) error {
	if f := r.during; f != nil {
		r.during = nil
		f()
	}
	return r.fakeRunner.Apply(script)
}

// What changes while the table is being written is in the next write, also a
// full write asked for meanwhile.
func TestChangeDuringTableWrite(t *testing.T) {
	v := setup(t, false)
	v.now = time.Now().Unix()
	ban := func(n string) {
		if err := v.st.PutBan(&store.Ban{Network: n, Created: v.now, Active: true, Source: "manual"}); err != nil {
			t.Error(err)
		}
	}
	has := func(n string) {
		t.Helper()
		if !strings.Contains(v.fw.applied[len(v.fw.applied)-1], n) {
			t.Fatalf("%s is not in the last write", n)
		}
	}
	h := &heldRunner{fakeRunner: v.fw}
	v.e.Table.R = h
	h.during = func() {
		v.e.Lock()
		ban("203.0.113.9/32")
		v.e.Unlock()
		v.e.Rewrite()
	}
	ban("203.0.113.8/32")
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
	has("203.0.113.8")
	n := len(v.fw.applied)
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
	has("203.0.113.9")
	if len(v.fw.applied) != n+1 || !strings.Contains(v.fw.applied[n], "table inet bouncer {") {
		t.Fatalf("the full write asked for during the first one didn't come")
	}
	if err := v.e.Reconcile(v.ctx); err != nil || len(v.fw.applied) != n+1 {
		t.Fatalf("written again for nothing: %v", err)
	}
}

type nets []netip.Prefix

func (n nets) Networks() []netip.Prefix { return n }

// Attackers come through Cloudflare too. While it is allowed they get no ban,
// one from before isn't applied, and its networks pass country and list blocks.
func TestCloudflareAllowed(t *testing.T) {
	v := setup(t, false)
	v.now = time.Now().Unix()
	v.st.PutBan(&store.Ban{Network: "198.51.100.7/32", Created: v.now, Active: true, Source: "manual"})
	v.e.Cloudflare = nets{netip.MustParsePrefix("198.51.100.0/24")}
	v.probe("198.51.100.8")
	v.probe("203.0.113.8")
	v.round(t)
	act, _ := v.st.ActiveBans()
	if len(act) != 2 || act[0].Network == "198.51.100.8/32" || act[1].Network == "198.51.100.8/32" {
		t.Fatalf("bans %+v", act)
	}
	last := v.fw.applied[len(v.fw.applied)-1]
	if strings.Contains(last, "198.51.100.7") || !strings.Contains(last, "198.51.100.0/24") || !strings.Contains(last, "203.0.113.8") {
		t.Fatalf("table:\n%s", last)
	}
	if h, ok := v.e.NeverBan("198.51.100.8", v.now); !ok || h.Kind != "allowed" || !strings.Contains(h.Why, "Cloudflare") {
		t.Errorf("never ban: %+v %v", h, ok)
	}
	v.e.Cloudflare = nets(nil) // off again: the old ban counts again
	v.e.Reconcile(v.ctx)
	if !strings.Contains(v.fw.applied[len(v.fw.applied)-1], "198.51.100.7") {
		t.Error("the old ban didn't come back")
	}
}
