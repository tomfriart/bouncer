package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"bouncer/event"
)

type svcOffList struct {
	Services []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Bouncer  bool   `json:"bouncer"`
		OffSince int64  `json:"offSince"`
		OnSince  int64  `json:"onSince"`
	} `json:"services"`
}

// Bouncer can be turned off and on again per service; the switch is kept and
// the other switches stay as they were.
func TestServiceBouncerSwitch(t *testing.T) {
	v := setup(t)
	if w := v.do("POST", "/api/v1/services", `{"name":"Mail","ports":"25/tcp","country":true,"lists":true}`, lan, nil); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var l svcOffList
	v.get(t, "/api/v1/services", &l)
	id := l.Services[0].ID
	if !l.Services[0].Bouncer {
		t.Fatal("a new service starts with bouncer off")
	}
	if w := v.do("PUT", "/api/v1/services", `{"id":"`+id+`","name":"Mail","country":true,"lists":true,"bouncer":false}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	v.get(t, "/api/v1/services", &l)
	if s := l.Services[0]; s.Bouncer || s.OffSince == 0 {
		t.Fatalf("not off: %+v", s)
	}
	// a change of name keeps it off
	v.do("PUT", "/api/v1/services", `{"id":"`+id+`","name":"Mail 2","country":true,"lists":true}`, lan, nil)
	v.get(t, "/api/v1/services", &l)
	if l.Services[0].Bouncer {
		t.Fatal("renaming turned bouncer on")
	}
	before := time.Now().Unix()
	v.do("PUT", "/api/v1/services", `{"id":"`+id+`","name":"Mail 2","country":true,"lists":true,"bouncer":true}`, lan, nil)
	v.get(t, "/api/v1/services", &l)
	if s := l.Services[0]; !s.Bouncer || s.OnSince < before {
		t.Fatalf("not on again: %+v", s)
	}
	if !strings.Contains(l.Services[0].Name, "Mail 2") {
		t.Fatalf("%+v", l.Services[0])
	}
}

// The page's view of services with bouncer off: which they are, and who got
// through that a ban or a blocklist would have stopped.
func TestOffReport(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/v1/services", `{"name":"Mail","ports":"25/tcp","country":true,"lists":true,"bouncer":false}`, lan, nil)
	bl, _ := v.st.Blocklists()
	evs := []event.Event{
		{Time: now() - 60, Kind: event.WouldBlock, IP: "203.0.113.70", Detail: "ban tcp/25", Source: "firewall"},
		{Time: now() - 30, Kind: event.WouldBlock, IP: "203.0.113.70", Detail: fmt.Sprintf("l%d tcp/25", bl[0].ID), Source: "firewall"},
		{Time: now() - 20, Kind: event.WouldBlock, IP: "198.51.100.4", Detail: "country tcp/25", Source: "firewall"},
		{Time: now() - 90000, Kind: event.WouldBlock, IP: "198.51.100.99", Detail: "ban tcp/25", Source: "firewall"}, // older than a day
	}
	if _, err := v.st.AddEvents("firewall", "", evs); err != nil {
		t.Fatal(err)
	}
	var r struct {
		Services []struct {
			Name     string   `json:"name"`
			Ports    []string `json:"ports"`
			OffSince int64    `json:"offSince"`
		} `json:"services"`
		WouldBlock []struct {
			IP       string   `json:"ip"`
			By       []string `json:"by"`
			Services []string `json:"services"`
			Count    int      `json:"count"`
			Last     int64    `json:"last"`
		} `json:"wouldBlock"`
		WouldBan []any `json:"wouldBan"`
		Logging  bool  `json:"logging"`
	}
	v.get(t, "/api/v1/off", &r)
	if len(r.Services) != 1 || r.Services[0].Name != "Mail" || r.Services[0].OffSince == 0 || strings.Join(r.Services[0].Ports, ",") != "25/tcp" {
		t.Fatalf("services %+v", r.Services)
	}
	if len(r.WouldBlock) != 2 {
		t.Fatalf("would block %+v", r.WouldBlock)
	}
	a := r.WouldBlock[0] // the most recent first
	b := r.WouldBlock[1]
	if a.IP != "198.51.100.4" || strings.Join(a.By, ",") != "country blocking" {
		t.Fatalf("%+v", a)
	}
	if b.IP != "203.0.113.70" || b.Count != 2 || strings.Join(b.By, ",") != "its ban,"+bl[0].Name || strings.Join(b.Services, ",") != "Mail" {
		t.Fatalf("%+v", b)
	}
	if r.WouldBan == nil {
		t.Fatal("wouldBan is null")
	}
}

// Connections let through to a service with bouncer off aren't attempts.
func TestStatsLeaveOutWouldBlock(t *testing.T) {
	v := setup(t)
	v.st.AddEvents("firewall", "", []event.Event{{Time: now() - 60, Kind: event.WouldBlock, IP: "203.0.113.70", Detail: "ban tcp/25", Source: "firewall"}})
	w := v.do("GET", "/api/v1/stats?days=7", "", lan, nil)
	if strings.Contains(w.Body.String(), "wouldblock") || strings.Contains(w.Body.String(), "203.0.113.70") {
		t.Fatalf("%s", w.Body)
	}
}

// A port's off switch goes with the service: removing the service, or the
// port from it, doesn't leave the next service on that port off.
func TestBouncerOffForgotten(t *testing.T) {
	v := setup(t)
	add := func(body string) string {
		var r struct {
			Service struct {
				ID string `json:"id"`
			} `json:"service"`
		}
		w := v.do("POST", "/api/v1/services", body, lan, nil)
		json.Unmarshal(w.Body.Bytes(), &r)
		return r.Service.ID
	}
	bouncer := func(name string) bool {
		var l svcOffList
		v.get(t, "/api/v1/services", &l)
		for _, s := range l.Services {
			if s.Name == name {
				return s.Bouncer
			}
		}
		t.Fatalf("no %s in %+v", name, l)
		return false
	}
	id := add(`{"name":"Old","ports":"2525/tcp, 2600/tcp","country":true,"lists":true,"bouncer":false}`)
	v.do("PUT", "/api/v1/services", `{"id":"`+id+`","name":"Old","ports":"2600/tcp","country":true,"lists":true}`, lan, nil)
	if bouncer("Old") {
		t.Fatal("kept port lost its off switch")
	}
	add(`{"name":"A","ports":"2525/tcp","country":true,"lists":true}`)
	if !bouncer("A") {
		t.Fatal("a port taken off a service stayed off")
	}
	v.do("DELETE", "/api/v1/services?id="+id, "", lan, nil)
	add(`{"name":"B","ports":"2600/tcp","country":true,"lists":true}`)
	if !bouncer("B") {
		t.Fatal("a removed service's port stayed off")
	}
}
