package engine

import (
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
