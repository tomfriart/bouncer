package engine

import (
	"errors"

	"bouncer/store"
	"strings"
	"testing"
)

// A ban reaches the live table in the same step its events are read, as a
// quick add, not a rewrite of the whole table.
func TestStepBansAtOnce(t *testing.T) {
	v := setup(t, false)
	if err := v.e.Reconcile(v.ctx); err != nil {
		t.Fatal(err)
	}
	n := len(v.fw.applied)
	v.ssh("203.0.113.10", 6)
	v.e.step(v.ctx, 1) // not a full-write step
	if len(v.fw.applied) != n+1 || v.fw.applied[n] != "add element inet bouncer ban4 { 203.0.113.10/32 }\n" {
		t.Fatalf("applied %q", v.fw.applied[n:])
	}
	v.e.step(v.ctx, 2) // nothing new: nothing written
	if len(v.fw.applied) != n+1 {
		t.Fatalf("applied %q", v.fw.applied[n+1:])
	}
	v.e.step(v.ctx, 30) // the ban is live already: no full write for it
	if len(v.fw.applied) != n+1 {
		t.Fatalf("applied %q", v.fw.applied[n+1:])
	}
}

func TestStepDryRunAddsNothing(t *testing.T) {
	v := setup(t, true)
	v.e.Reconcile(v.ctx)
	n := len(v.fw.applied)
	v.ssh("203.0.113.11", 6)
	v.e.step(v.ctx, 1)
	if len(v.fw.applied) != n {
		t.Fatalf("applied %q", v.fw.applied[n:])
	}
}

func TestStepOffAddsNothing(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	if err := v.e.SetOff(v.ctx, true); err != nil {
		t.Fatal(err)
	}
	n := len(v.fw.applied)
	v.ssh("203.0.113.12", 6)
	v.e.step(v.ctx, 1)
	if len(v.fw.applied) != n {
		t.Fatalf("applied %q", v.fw.applied[n:])
	}
}

// A failed quick add is not lost: the next step writes the bans again.
func TestStepAddFailsFullWriteNext(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.fw.applyErr = errTest
	v.ssh("203.0.113.13", 6)
	v.e.step(v.ctx, 1)
	v.fw.applyErr = nil
	n := len(v.fw.applied)
	v.e.step(v.ctx, 2)
	if len(v.fw.applied) != n+1 || !strings.Contains(v.fw.applied[n], "203.0.113.13") {
		t.Fatalf("not written after a failed add: %q", v.fw.applied[n:])
	}
}

var errTest = errors.New("test failure")

// A quick add changes the live table behind the full write's back (an unban
// may have raced it), so the next full write must not be skipped as unchanged:
// it puts the table back in line with the store.
func TestQuickAddForcesNextFullWrite(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	n := len(v.fw.applied)
	v.e.Reconcile(v.ctx)
	if len(v.fw.applied) != n {
		t.Fatal("unchanged table written again")
	}
	var d store.Decision
	d.Network, d.Applied = "203.0.113.14/32", true // decided, then unbanned before the add
	v.e.addBans([]store.Decision{d})
	n = len(v.fw.applied)
	v.e.Reconcile(v.ctx)
	if len(v.fw.applied) != n+1 || strings.Contains(banSet(v.fw.applied[n]), "203.0.113.14") {
		t.Fatalf("stale add not overwritten: %q", v.fw.applied[n:])
	}
}

// The page shows a stopped loop from this heartbeat.
func TestStepHeartbeat(t *testing.T) {
	v := setup(t, false)
	if v.e.LoopAt() != 0 {
		t.Fatal("heartbeat before a step")
	}
	v.e.step(v.ctx, 1)
	if v.e.LoopAt() != v.now {
		t.Fatalf("loopAt %d, now %d", v.e.LoopAt(), v.now)
	}
}
