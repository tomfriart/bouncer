package engine

import (
	"testing"

	"bouncer/event"
)

func (v *env) probe(ip string) {
	v.src.queue = append(v.src.queue, event.Event{Time: v.now - 5, Kind: event.Probe, IP: ip, Detail: "/.env", Source: "sshd"})
}

// A fault in the engine bans nothing that round, and bouncer goes on.
func TestEngineFaultBansNothing(t *testing.T) {
	v := setup(t, false)
	v.e.Owner = func(string) string { panic("boom") }
	v.ssh("203.0.113.5", 5)
	v.probe("198.51.100.7")
	v.round(t)
	for _, n := range []string{"203.0.113.5/32", "198.51.100.7/32"} {
		if b, _ := v.st.BanByNetwork(n); b != nil {
			t.Errorf("%s banned while the engine failed", n)
		}
	}
	v.e.Owner = nil
	v.now += 10
	v.round(t)
	if b, _ := v.st.BanByNetwork("198.51.100.7/32"); b == nil || !b.Active {
		t.Error("the next good round bans nothing")
	}
}
