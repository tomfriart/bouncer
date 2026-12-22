package store

import (
	"testing"

	"bouncer/detect"
)

func unsureBan(net string, step int, from, end int64) *Ban {
	return &Ban{Network: net, Source: "rule", Rule: "nohost", Created: from, Started: from, Expires: &end, Active: true, Step: step}
}

func wantStep(t *testing.T, s *Store, net string, step int, until int64) {
	t.Helper()
	if st, at, err := s.Step(net); err != nil || st != step || at != until {
		t.Errorf("%s: step %d until %d (%v), want %d until %d", net, st, at, err, step, until)
	}
}

// The step of an address outlives its ban, with when that ban ended.
func TestStepOutlivesTheBan(t *testing.T) {
	s := open(t)
	const n = "203.0.113.5/32"
	wantStep(t, s, n, 0, 0)
	if err := s.PutUnsure(unsureBan(n, 1, 100, 160), true); err != nil {
		t.Fatal(err)
	}
	wantStep(t, s, n, 1, 160)
	if b, _ := s.BanByNetwork(n); b == nil || !b.Active || b.Step != 1 || b.Strikes != 0 {
		t.Fatalf("ban %+v", b)
	}
	s.Unban(n, 161)
	wantStep(t, s, n, 1, 161)
	if got := caseState(t, s, n); got != "ended" { // served, though it has no strike
		t.Errorf("state %q", got)
	}
	if c, _ := s.Case(n); c.Length != "short" {
		t.Errorf("length %q", c.Length)
	}
	// a ban that doesn't climb keeps the step, and still says when it ends
	s.PutUnsure(unsureBan(n, 1, 200, 800), false)
	wantStep(t, s, n, 1, 800)
	s.PutUnsure(unsureBan(n, 2, 900, 1200), true)
	wantStep(t, s, n, 2, 1200)
	if err := s.SayPerson(n, "r", 9000, 950, true); err != nil {
		t.Fatal(err)
	}
	wantStep(t, s, n, 0, 0)
	// without a step yet there is nothing to keep
	s.PutUnsure(unsureBan("203.0.113.6/32", 1, 200, 800), false)
	wantStep(t, s, "203.0.113.6/32", 0, 0)
}

// An unban by the owner pardons the ban, not the step: that takes "yes, a person".
func TestUnbanKeepsTheStep(t *testing.T) {
	s := open(t)
	one, many := "203.0.113.5/32", "203.0.113.6/32"
	for _, n := range []string{one, many} {
		s.PutUnsure(unsureBan(n, 4, 100, 86500), true)
	}
	s.Pardon(one, 3700, "unbanned")
	if n, err := s.LiftMany([]string{many}, 3700, "unbanned"); n != 1 || err != nil {
		t.Fatalf("lifted %d %v", n, err)
	}
	for _, n := range []string{one, many} {
		wantStep(t, s, n, 4, 3700) // counted from the lift, not from when it would have ended
		if b, _ := s.BanByNetwork(n); b.Active || b.Step != 0 || b.Strikes != 0 {
			t.Errorf("%s: %+v", n, b)
		}
		if got := caseState(t, s, n); got != "pardoned" {
			t.Errorf("%s: %q", n, got)
		}
	}
}

// Hard proof has its own strikes: its ban and that ban's end leave the step alone.
func TestHardProofLeavesTheStep(t *testing.T) {
	s := open(t)
	const n = "203.0.113.5/32"
	s.PutUnsure(unsureBan(n, 2, 100, 400), true)
	end := int64(90000)
	s.PutBan(&Ban{Network: n, Source: "rule", Rule: "probe", Created: 200, Started: 200, Expires: &end, Active: true, Strikes: 1})
	s.Unban(n, 90001)
	wantStep(t, s, n, 2, 400)
	if b, _ := s.BanByNetwork(n); b.Step != 0 || b.Strikes != 1 {
		t.Errorf("ban %+v", b)
	}
}

func TestPruneSteps(t *testing.T) {
	s := open(t)
	s.PutUnsure(unsureBan("203.0.113.5/32", 1, 100, 160), true)
	s.PutUnsure(unsureBan("203.0.113.6/32", 1, 100, 500), true)
	if err := s.PruneSteps(200); err != nil {
		t.Fatal(err)
	}
	wantStep(t, s, "203.0.113.5/32", 0, 0)
	wantStep(t, s, "203.0.113.6/32", 1, 500)
}

// A decision remembers which step its ban was and how long it was to last.
func TestDecisionKeepsTheLength(t *testing.T) {
	s := open(t)
	s.AddDecision(Decision{Decision: detect.Decision{Time: 5, Network: "203.0.113.5/32", Rule: "nohost", Reason: "r", Step: 2, Secs: 300}, Applied: true})
	ds, err := s.DecisionsFor("203.0.113.5/32")
	if err != nil || len(ds) != 1 || ds[0].Step != 2 || ds[0].Secs != 300 {
		t.Fatalf("%+v %v", ds, err)
	}
}

func TestDue(t *testing.T) {
	st := open(t)
	end, later := int64(100), int64(200)
	st.PutBan(&Ban{Network: "203.0.113.1/32", Source: "manual", Created: 1, Active: true}) // for good
	st.PutBan(&Ban{Network: "203.0.113.2/32", Source: "manual", Created: 1, Expires: &later, Active: true})
	st.PutBan(&Ban{Network: "203.0.113.3/32", Source: "manual", Created: 1, Expires: &end, Active: false}) // ended
	for at, want := range map[int64]bool{100: false, 199: false, 200: true, 201: true} {
		if st.Due(at) != want {
			t.Errorf("at %d: %v", at, !want)
		}
	}
}
