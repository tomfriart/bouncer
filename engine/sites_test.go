package engine

import (
	"testing"

	"bouncer/event"
)

// Sites Traefik served are remembered across restarts; their visitors are
// never banned for unknown names, and the page hears that routing is down.
func TestKnownSitesNoBan(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.OwnDomains = []string{"example.com"}
	v.st.SaveSettings(s)
	v.e.Sites = &Sites{Now: v.e.now}
	v.e.Sites.Saw("cloud.example.com", v.now-3600)
	v.e.Sites.Saw("old.example.com", v.now-40*86400) // older than 30 days: not kept
	if err := v.e.Sites.Flush(v.st); err != nil {
		t.Fatal(err)
	}
	// a restart: a fresh Sites reads the names back
	v.e.Sites = &Sites{Now: v.e.now}
	if err := v.e.Sites.Load(v.st); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(12-i)*10, Kind: event.NoHost, IP: "203.0.113.5", Detail: "cloud.example.com", Source: "traefik"})
	}
	v.src.queue = append(v.src.queue, event.Event{Time: v.now - 5, Kind: event.NoHost, IP: "203.0.113.7", Detail: "cloud.example.com", Source: "traefik"})
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 0 {
		t.Fatalf("a visitor of a known site was banned: %+v", bans)
	}
	if at := v.e.RoutingDown(); at != v.now-5 {
		t.Fatalf("routing down %d, want %d", at, v.now-5)
	}
	if v.e.Sites.Known("old.example.com") {
		t.Fatal("a name older than 30 days was learned")
	}
	// names not served for 30 days are forgotten
	v.now += 31 * 86400
	if v.e.Sites.Known("cloud.example.com") {
		t.Fatal("still known after 30 days")
	}
}
