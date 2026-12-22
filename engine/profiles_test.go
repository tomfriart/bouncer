package engine

import (
	"context"
	"testing"

	"bouncer/readers"
	"bouncer/triage"
)

func (v *env) savedProfiles(t *testing.T, since int64) []triage.Saved {
	t.Helper()
	ps, err := v.st.Profiles(since)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// What each address did is saved every half minute, and gone after 24 hours.
func TestProfilesSavedAsWeGo(t *testing.T) {
	v := unsure(t, false)
	saw := func(ip string) {
		v.e.Triage.Saw(readers.Request{IP: ip, Site: true, Answered: true, Status: 200, Path: "/", Time: v.now})
	}
	saw(tripIP)
	v.e.step(v.ctx, 1)
	if n := len(v.savedProfiles(t, 0)); n != 0 {
		t.Fatalf("saved %d in a quick step", n)
	}
	v.e.step(v.ctx, 30)
	if ps := v.savedProfiles(t, 0); len(ps) != 1 || ps[0].Network.String() != tripNet || ps[0].Last != v.now {
		t.Fatalf("saved %+v", ps)
	}
	v.now += triage.Window - 60
	saw("203.0.113.6")
	v.e.step(v.ctx, 60)
	if n := len(v.savedProfiles(t, 0)); n != 2 {
		t.Fatalf("%d kept within a day", n)
	}
	v.now += 120
	v.e.step(v.ctx, 90)
	if ps := v.savedProfiles(t, 0); len(ps) != 1 || ps[0].Network.String() != "203.0.113.6/32" {
		t.Fatalf("after a day %+v", ps)
	}
}

// A stop saves once more: nothing since the last half minute is lost.
func TestSavedAtTheEnd(t *testing.T) {
	v := unsure(t, false)
	ctx, stop := context.WithCancel(v.ctx)
	v.e.step(v.ctx, 0)
	v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Status: 200, Path: "/", Time: v.now})
	stop()
	v.e.Run(ctx) // a stop in its first step
	if n := len(v.savedProfiles(t, 0)); n != 1 {
		t.Fatalf("saved %d", n)
	}
	v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Status: 200, Path: "/", Time: v.now + 5})
	v.e.save()
	if ps := v.savedProfiles(t, 0); len(ps) != 1 || ps[0].Last != v.now+5 {
		t.Fatalf("saved %+v", ps)
	}
}
