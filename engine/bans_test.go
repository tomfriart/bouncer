package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"bouncer/store"
)

func isFull(script string) bool { return strings.HasPrefix(script, "table inet bouncer\n") }

// A ban added or lifted changes only the ban sets, not the whole table.
func TestBanOnlyChangeNoFullWrite(t *testing.T) {
	v := setup(t, false)
	if err := v.e.Reconcile(v.ctx); err != nil || !isFull(v.fw.last()) {
		t.Fatalf("first write: %v %q", err, v.fw.last())
	}
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	v.e.Reconcile(v.ctx)
	if got := v.fw.last(); got != "add element inet bouncer ban4 { 198.51.100.0/24 }\n" {
		t.Fatalf("got %q", got)
	}
	n := len(v.fw.applied)
	v.e.Reconcile(v.ctx) // nothing changed
	if len(v.fw.applied) != n {
		t.Fatalf("wrote %q", v.fw.applied[n:])
	}
	v.st.Unban("198.51.100.0/24", v.now)
	v.e.Reconcile(v.ctx)
	if got := v.fw.last(); got != "delete element inet bouncer ban4 { 198.51.100.0/24 }\n" {
		t.Fatalf("got %q", got)
	}
}

// Anything else than bans changed: the whole table, as before.
func TestOtherChangeWritesAll(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.st.SetAllow("192.0.2.88/32", "", true)
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	v.e.Reconcile(v.ctx)
	if !isFull(v.fw.last()) || !strings.Contains(v.fw.last(), "192.0.2.88") || !strings.Contains(banSet(v.fw.last()), "198.51.100.0/24") {
		t.Fatalf("got %q", v.fw.last())
	}
}

// When the sets can't be changed in place the whole table is written.
func TestBanChangeFailsWritesAll(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.fw.elemErr = errors.New("element does not exist")
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
	if !isFull(v.fw.last()) || !strings.Contains(banSet(v.fw.last()), "198.51.100.0/24") {
		t.Fatalf("got %q", v.fw.last())
	}
}

// A quick add the rules made just before an unban is taken out again.
func TestQuickAddThenUnbanRemoved(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.ssh("203.0.113.10", 6)
	v.e.step(v.ctx, 1)
	if !strings.HasPrefix(v.fw.last(), "add element") {
		t.Fatalf("no quick add: %q", v.fw.last())
	}
	v.st.Unban("203.0.113.10/32", v.now)
	v.e.Reconcile(v.ctx)
	if got := v.fw.last(); got != "delete element inet bouncer ban4 { 203.0.113.10/32 }\n" {
		t.Fatalf("got %q", got)
	}
}

// Every 10 minutes the whole table is written anyway.
func TestFullWriteEveryTenMinutes(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	v.e.Reconcile(v.ctx)
	v.now += 601
	v.e.Reconcile(v.ctx)
	if !isFull(v.fw.last()) {
		t.Fatalf("got %q", v.fw.last())
	}
}

// Turned off and on again, or Rewrite: the whole table.
func TestRewriteWritesAll(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.e.Rewrite()
	n := len(v.fw.applied)
	v.e.Reconcile(v.ctx)
	if len(v.fw.applied) != n+1 || !isFull(v.fw.last()) {
		t.Fatalf("got %q", v.fw.applied[n:])
	}
}

// A change on the page kicks the loop: the table follows at once, and many
// kicks in a row make one write, not one goroutine each.
func TestKickWritesSoon(t *testing.T) {
	v := setup(t, false)
	ctx, cancel := context.WithCancel(v.ctx)
	defer cancel()
	go v.e.Run(ctx)
	waitApplied := func(ok func(string) bool) string {
		for i := 0; i < 100; i++ {
			v.e.writes.Lock()
			last := v.fw.last()
			v.e.writes.Unlock()
			if ok(last) {
				return last
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("not written")
		return ""
	}
	waitApplied(isFull) // the first step
	v.e.Lock()
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Created: v.now, Active: true})
	v.e.Unlock()
	for i := 0; i < 50; i++ {
		v.e.Kick() // never waits
	}
	waitApplied(func(s string) bool { return strings.Contains(s, "add element inet bouncer ban4 { 198.51.100.0/24 }") })
}
