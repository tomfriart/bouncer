package engine

import (
	"strings"
	"testing"

	"bouncer/event"
)

func protectedNets(e *Engine) []string {
	var out []string
	for _, d := range e.ProtectedHits() {
		out = append(out, d.Network)
	}
	return out
}

// A dismissed protected hit stays hidden, also after the rules run again and
// after a restart, until the address logs something new.
func TestDismissProtected(t *testing.T) {
	v := setup(t, false)
	v.ssh("192.0.2.77", 5) // the home address: protected
	v.round(t)
	if got := protectedNets(v.e); len(got) != 1 || got[0] != "192.0.2.77/32" {
		t.Fatalf("before: %q", got)
	}
	if err := v.e.DismissProtected("192.0.2.77/32"); err != nil {
		t.Fatal(err)
	}
	if got := protectedNets(v.e); len(got) != 0 {
		t.Fatalf("right after: %q", got)
	}
	v.now += 30
	v.round(t)
	if got := protectedNets(v.e); len(got) != 0 {
		t.Fatalf("next run: %q", got)
	}
	// kept in the database, so a restart keeps it hidden
	if s, _ := v.st.Get("dismissed"); !strings.Contains(s, "192.0.2.77/32") {
		t.Fatalf("not stored: %q", s)
	}
	// something new brings it back
	v.now += 60
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.SSH, IP: "192.0.2.77", Detail: "root", Source: "sshd"})
	v.round(t)
	if got := protectedNets(v.e); len(got) != 1 {
		t.Fatalf("new event: %q", got)
	}
}

// Saved dismissals that can't be read are never overwritten by a new one.
func TestDismissKeepsUnreadable(t *testing.T) {
	v := setup(t, false)
	v.ssh("192.0.2.77", 5)
	v.round(t)
	v.st.Put("dismissed", "{broken")
	if err := v.e.DismissProtected("192.0.2.77/32"); err == nil {
		t.Fatal("no error")
	}
	if s, _ := v.st.Get("dismissed"); s != "{broken" {
		t.Fatalf("overwritten: %q", s)
	}
}
