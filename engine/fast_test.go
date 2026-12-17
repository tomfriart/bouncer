package engine

import (
	"errors"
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
	v.e.step(v.ctx, 30) // the full write still comes, and holds the ban
	if last := v.fw.applied[len(v.fw.applied)-1]; !strings.Contains(banSet(last), "203.0.113.10") {
		t.Fatal("full write lost the ban")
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

// A failed quick add is not lost: the next step writes the whole table.
func TestStepAddFailsFullWriteNext(t *testing.T) {
	v := setup(t, false)
	v.e.Reconcile(v.ctx)
	v.fw.applyErr = errTest
	v.ssh("203.0.113.13", 6)
	v.e.step(v.ctx, 1)
	v.fw.applyErr = nil
	n := len(v.fw.applied)
	v.e.step(v.ctx, 2)
	if len(v.fw.applied) != n+1 || !strings.Contains(banSet(v.fw.applied[n]), "203.0.113.13") {
		t.Fatalf("no full write after a failed add: %q", v.fw.applied[n:])
	}
}

var errTest = errors.New("test failure")
