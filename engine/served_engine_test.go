package engine

import (
	"testing"

	"bouncer/event"
)

// A viewer whose site answers most of their requests isn't banned for the
// 404s in between; the same refusals alone still ban.
func TestEngineKeepsBusyUsers(t *testing.T) {
	v := setup(t, false)
	v.e.Served = &Served{Now: func() int64 { return v.now }}
	v.e.Hosting = func(string) bool { return true } // a bot sign: with none either way, refusals go to review
	v.src.name = "traefik"
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		for i := 0; i < 40; i++ {
			v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(40-i)*10, Kind: event.Web, IP: ip, Detail: "404 /media/providers", Source: "traefik"})
		}
	}
	for i := 0; i < 200; i++ {
		v.e.Served.Saw("203.0.113.5", v.now-int64(i))
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("viewer banned: %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || b.Rule != "web" {
		t.Fatalf("scanner not banned: %+v", b)
	}
}
