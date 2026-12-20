package engine

import (
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/modes"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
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

// Sites without routes for 5 minutes send one alert; a site answering again
// resolves it.
func TestRoutingAlert(t *testing.T) {
	v := setup(t, false)
	v.e.Sites = &Sites{Now: v.e.now}
	v.e.Sites.Saw("cloud.example.com", v.now-3600)
	miss := func() {
		for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
			v.src.queue = append(v.src.queue, event.Event{Time: v.now - 1, Kind: event.NoHost, IP: ip, Detail: "cloud.example.com", Source: "traefik"})
		}
		v.round(t)
		v.e.RunChecks(v.ctx)
	}
	titles := func() string {
		var s []string
		for _, m := range *v.sent {
			s = append(s, m.title)
		}
		return strings.Join(s, "|")
	}
	miss()
	v.now += 4 * 60
	miss()
	if strings.Contains(titles(), "no route") {
		t.Fatalf("alert after 4 minutes: %s", titles())
	}
	v.now += 60
	miss()
	v.now += 60
	miss()
	if n := strings.Count(titles(), "Your sites have no route"); n != 1 {
		t.Fatalf("want one alert: %s", titles())
	}
	v.now += 30
	v.e.Sites.Saw("cloud.example.com", v.now)
	v.round(t)
	v.e.RunChecks(v.ctx)
	if !strings.Contains(titles(), "Resolved") {
		t.Fatalf("no resolve: %s", titles())
	}
}

// A short restart (2 minutes of misses) sends no alert, even though the rules
// keep waiting for 15 minutes after it.
func TestRoutingAlertShortRestart(t *testing.T) {
	v := setup(t, false)
	v.e.Sites = &Sites{Now: v.e.now}
	v.e.Sites.Saw("cloud.example.com", v.now-3600)
	for m := 0; m < 12; m++ {
		if m < 2 {
			for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
				v.src.queue = append(v.src.queue, event.Event{Time: v.now - 1, Kind: event.NoHost, IP: ip, Detail: "cloud.example.com", Source: "traefik"})
			}
		}
		v.round(t)
		v.e.RunChecks(v.ctx)
		v.now += 60
	}
	if v.e.RoutingDown() == 0 {
		t.Fatal("the rules stopped waiting early")
	}
	for _, m := range *v.sent {
		if strings.Contains(m.title, "no route") {
			t.Fatalf("alert for a 2-minute restart: %v", *v.sent)
		}
	}
}

// With bouncer off for SSH, failed logins only show as "would ban"; turned on
// again, the earlier ones still never ban, new ones do.
func TestServiceOffWouldBan(t *testing.T) {
	v := setup(t, false)
	sv := services.Service{Name: "SSH", Ports: []services.Port{{Proto: "tcp", From: 22, To: 22}}, Country: true, Lists: true}
	if err := v.st.PutService(&sv); err != nil {
		t.Fatal(err)
	}
	v.e.SourcePorts = map[string][]services.Port{"sshd": sv.Ports}
	v.st.SavePortOff(map[string]services.Off{"22/tcp": {Off: true, Since: v.now - 600}})
	v.ssh("203.0.113.9", 6)
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned while off: %+v", bans)
	}
	hits := v.e.OffHits()
	if len(hits) != 1 || hits[0].Network != "203.0.113.9/32" || strings.Join(hits[0].Services, ",") != "SSH" {
		t.Fatalf("would ban %+v", hits)
	}
	// on again: the logins from while it was off still don't ban
	v.st.SavePortOff(map[string]services.Off{"22/tcp": {OnSince: v.now}})
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned for traffic from while off: %+v", bans)
	}
	v.now += 60
	v.ssh("203.0.113.9", 6)
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 1 {
		t.Fatalf("new logins not banned: %+v", bans)
	}
	if len(v.e.OffHits()) != 0 {
		t.Fatalf("still listed after the ban: %+v", v.e.OffHits())
	}
}

// The table accepts the ports of a service with bouncer off, logging to the
// group what it would have dropped.
func TestServiceOffInTable(t *testing.T) {
	v := setup(t, false)
	v.e.OffLogGroup = 9
	sv := services.Service{Name: "Mail", Ports: []services.Port{{Proto: "tcp", From: 25, To: 25}}, Country: true, Lists: true}
	v.st.PutService(&sv)
	v.st.SavePortOff(map[string]services.Off{"25/tcp": {Off: true, Since: v.now}})
	v.round(t)
	s := v.fw.last()
	if !strings.Contains(s, "set off_tcp { type inet_service; flags interval; auto-merge; elements = { 25 } }") || !strings.Contains(s, `log prefix "bouncer-wb ban" group 9`) {
		t.Fatalf("table:\n%s", s)
	}
}

// What the separate reader received is stored as events.
func TestOffLogStored(t *testing.T) {
	v := setup(t, false)
	v.e.OffLog = &readers.NFLog{}
	v.e.OffLog.Push(event.Event{Time: v.now, Kind: event.WouldBlock, IP: "203.0.113.70", Detail: "ban tcp/25", Source: "firewall"})
	v.round(t)
	evs, _ := v.st.Events(store.EventQuery{Since: v.now - 10})
	if len(evs) != 1 || evs[0].Kind != event.WouldBlock {
		t.Fatalf("%+v", evs)
	}
}

// Firewall log events have no cursor to read again: when storing them fails,
// they wait for the next collect instead of being lost.
func TestFirewallLogKeptOnStoreError(t *testing.T) {
	v := setup(t, false)
	nfl := &readers.NFLog{}
	v.e.OffLog = &readers.NFLog{}
	v.e.Sources = append(v.e.Sources, NFLogSource(nfl))
	nfl.Push(event.Event{Time: v.now, Kind: event.Scan, IP: "203.0.113.71", Detail: "tcp/23", Source: "nflog"})
	v.e.OffLog.Push(event.Event{Time: v.now, Kind: event.WouldBlock, IP: "203.0.113.70", Detail: "ban tcp/25", Source: "firewall"})
	db := v.st.DB()
	if _, err := db.Exec(`ALTER TABLE events RENAME TO events_away`); err != nil {
		t.Fatal(err)
	}
	if err := v.e.Collect(v.ctx); err == nil {
		t.Fatal("storing worked without the events table")
	}
	if _, err := db.Exec(`ALTER TABLE events_away RENAME TO events`); err != nil {
		t.Fatal(err)
	}
	v.e.Collect(v.ctx)
	evs, _ := v.st.Events(store.EventQuery{Since: v.now - 10})
	if len(evs) != 2 {
		t.Fatalf("%d of 2 kept: %+v", len(evs), evs)
	}
}

// With a service Off, its traffic is neither judged nor listed; back to
// Watch, it is listed again; a page switch turned on brings it to Enforce.
func TestServiceOffNotJudged(t *testing.T) {
	v := setup(t, false)
	sv := services.Service{Name: "SSH", Ports: []services.Port{{Proto: "tcp", From: 22, To: 22}}, Country: true, Lists: true}
	if err := v.st.PutService(&sv); err != nil {
		t.Fatal(err)
	}
	v.e.SourcePorts = map[string][]services.Port{"sshd": sv.Ports}
	if err := v.st.SetMode("port:22/tcp", modes.Off, v.now-600); err != nil {
		t.Fatal(err)
	}
	v.ssh("203.0.113.9", 6)
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned while off: %+v", bans)
	}
	if hits := v.e.OffHits(); len(hits) != 0 {
		t.Fatalf("listed while off: %+v", hits)
	}
	if p, _ := v.st.PortOff(); !p["22/tcp"].Off || !p["22/tcp"].Silent {
		t.Fatalf("switch %+v", p)
	}
	v.st.SetMode("port:22/tcp", modes.Watch, v.now)
	v.round(t)
	if hits := v.e.OffHits(); len(hits) != 1 {
		t.Fatalf("not listed in Watch: %+v", hits)
	}
}
