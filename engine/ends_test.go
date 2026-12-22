package engine

import (
	"testing"

	"bouncer/firewall"
	"bouncer/store"
)

// second runs the loop's step for one second, never one of the full ones.
func (v *env) second() {
	v.now++
	v.e.step(v.ctx, 1)
}

// A ban of a minute ends after a minute, not at the next half-minute check.
func TestShortBanEndsOnTime(t *testing.T) {
	v := unsure(t, true)
	v.e.step(v.ctx, 0)
	v.ask(2)
	v.e.step(v.ctx, 1)
	start := v.now
	if b := v.ban(t); b == nil || !b.Active || *b.Expires != start+minute || !v.fw.drops(tripNet) {
		t.Fatalf("%+v", b)
	}
	for v.now < start+minute+3 {
		v.second()
		on := v.now < start+minute
		if v.fw.drops(tripNet) != on || v.ban(t).Active != on {
			t.Fatalf("after %d s: in the table %v, ban %+v", v.now-start, v.fw.drops(tripNet), v.ban(t))
		}
	}
	if b := v.ban(t); *b.Unbanned != start+minute {
		t.Fatalf("ended at %d", *b.Unbanned-start)
	}
}

// The end of a ban by hand is on the second too.
func TestHandBanEndsOnTime(t *testing.T) {
	v := setup(t, false)
	v.e.step(v.ctx, 0)
	end := v.now + 5
	v.st.PutBan(&store.Ban{Network: tripNet, Source: "manual", Created: v.now, Expires: &end, Active: true})
	v.e.Reconcile(v.ctx)
	for v.now < end+2 {
		if on := v.now < end; v.fw.drops(tripNet) != on {
			t.Fatalf("%d s before its end: in the table %v", end-v.now, !on)
		}
		v.second()
	}
}

// A ban that came due while bouncer was down ends at its first step, and counts:
// the next one is the second.
func TestEndsAfterDowntime(t *testing.T) {
	v := unsure(t, true)
	v.e.step(v.ctx, 0)
	v.trip(t, 1, minute)
	v.now += 2 * hour
	v.e.Table = &firewall.Table{R: v.fw} // the new process hasn't written a table yet
	v.e.lastRest, v.e.liveBans, v.e.lastApply, v.e.lastPrune = [32]byte{}, nil, 0, 0
	v.e.step(v.ctx, 0)
	if v.ban(t).Active || v.fw.drops(tripNet) {
		t.Fatalf("still banned: %+v", v.ban(t))
	}
	v.now += hour
	v.trip(t, 2, 5*minute)
}

// Turned off: nothing is written for a ban that comes due, and it ends when
// bouncer is on again.
func TestTurnedOffDoesNothing(t *testing.T) {
	v := unsure(t, true)
	v.e.step(v.ctx, 0)
	v.trip(t, 1, minute)
	if err := v.e.SetOff(v.ctx, true); err != nil {
		t.Fatal(err)
	}
	writes, deletes := len(v.fw.applied), v.fw.deleted
	v.now += 2 * minute
	for i := 0; i < 3; i++ {
		v.second()
	}
	if len(v.fw.applied) != writes || v.fw.deleted != deletes {
		t.Fatalf("wrote %q, deleted %d times", v.fw.applied[writes:], v.fw.deleted-deletes)
	}
	v.e.SetOff(v.ctx, false)
	if v.ban(t).Active || v.fw.drops(tripNet) {
		t.Fatalf("still banned: %+v", v.ban(t))
	}
}
