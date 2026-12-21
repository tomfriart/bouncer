package engine

import (
	"testing"

	"bouncer/event"
	"bouncer/modes"
	"bouncer/readers"
	"bouncer/services"
)

// offSetup: SSH in Watch (listed, not banned) and the web Off (neither).
func offSetup(t *testing.T) *env {
	v := triageSetup(t, "")
	ssh := services.Service{Name: "SSH", Ports: []services.Port{{Proto: "tcp", From: 22, To: 22}}, Country: true, Lists: true}
	web := services.Service{Name: "Web", Ports: []services.Port{{Proto: "tcp", From: 443, To: 443}}, Country: true, Lists: true}
	for _, sv := range []*services.Service{&ssh, &web} {
		if err := v.st.PutService(sv); err != nil {
			t.Fatal(err)
		}
	}
	v.e.SourcePorts = map[string][]services.Port{"sshd": ssh.Ports, "traefik": web.Ports}
	v.st.SetMode("port:22/tcp", modes.Watch, v.now-600)
	v.st.SetMode("port:443/tcp", modes.Off, v.now-600)
	return v
}

// A stray page from a service that is Off is neither judged nor listed.
func TestOffHitsNoStrayFromOff(t *testing.T) {
	v := offSetup(t)
	v.ssh("203.0.113.9", 6) // listed: SSH is in Watch
	v.st.AddEvents("traefik", "1", []event.Event{{Time: v.now - 10, Kind: event.NoHost, IP: "198.51.100.50", Detail: "192.0.2.1", Source: "traefik"}})
	v.e.Triage.Saw(readers.Request{IP: "198.51.100.50", Host: "192.0.2.1", Path: "/wp-login.php", Status: 404, Time: v.now - 10})
	v.round(t)
	hits := v.e.OffHits()
	if len(hits) != 1 || hits[0].Network != "203.0.113.9/32" {
		t.Fatalf("would ban %+v", hits)
	}
}

// What would only go to review isn't listed as a ban.
func TestOffHitsNoReviews(t *testing.T) {
	v := offSetup(t)
	v.e.Triage.Saw(readers.Request{IP: "203.0.113.20", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.src.queue = append(v.src.queue, event.Event{Time: v.now - 4, Kind: event.SSH, IP: "203.0.113.20", Detail: "invalid user admin", Source: "sshd"})
	v.ssh("203.0.113.9", 6)
	v.round(t)
	for _, h := range v.e.OffHits() {
		if h.Network == "203.0.113.20/32" {
			t.Fatalf("a review listed as a ban: %+v", h)
		}
	}
}
