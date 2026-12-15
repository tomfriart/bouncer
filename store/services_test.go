package store

import (
	"testing"

	"bouncer/event"
	"bouncer/services"
)

func TestManualServices(t *testing.T) {
	s := open(t)
	sv := services.Service{Name: "Mail", Ports: []services.Port{{Proto: "tcp", From: 25, To: 25}, {Proto: "tcp", From: 8000, To: 8010}}, Country: false, Lists: true}
	if err := s.PutService(&sv); err != nil || sv.ID == "" {
		t.Fatalf("put: %v %q", err, sv.ID)
	}
	got, err := s.ManualServices()
	if err != nil || len(got) != 1 || got[0].ID != sv.ID || got[0].Source != "manual" || got[0].Name != "Mail" ||
		len(got[0].Ports) != 2 || got[0].Ports[1].To != 8010 || got[0].Country || !got[0].Lists {
		t.Fatalf("list: %+v %v", got, err)
	}
	sv.Name, sv.Country = "Mail server", true
	if err := s.PutService(&sv); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ManualServices(); len(got) != 1 || got[0].Name != "Mail server" || !got[0].Country {
		t.Fatalf("update: %+v", got)
	}
	if err := s.DeleteService(sv.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ManualServices(); len(got) != 0 {
		t.Fatalf("after delete: %+v", got)
	}
	if err := s.DeleteService("fwd:10.9.0.2"); err == nil {
		t.Fatal("found service deleted")
	}
}

func TestPortPrefs(t *testing.T) {
	s := open(t)
	if p, err := s.PortPrefs(); err != nil || len(p) != 0 {
		t.Fatalf("empty: %v %v", p, err)
	}
	in := map[string]services.Pref{"25/tcp": {Country: false, Lists: true, Answered: true, Name: "Mail"}}
	if err := s.SavePortPrefs(in); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.PortPrefs(); p["25/tcp"] != in["25/tcp"] {
		t.Fatalf("got %+v", p)
	}
}

func TestPortSeen(t *testing.T) {
	s := open(t)
	in := map[string]services.Seen{"25/tcp": {At: 1_800_000_000, Source: "forward", Dest: "10.9.0.2"}}
	if err := s.SavePortSeen(in); err != nil {
		t.Fatal(err)
	}
	if p, err := s.PortSeen(); err != nil || p["25/tcp"] != in["25/tcp"] {
		t.Fatalf("got %+v %v", p, err)
	}
}

func TestEventsAfterID(t *testing.T) {
	s := open(t)
	var evs []event.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, event.Event{Time: 1_800_000_000 + int64(i), Kind: event.SSH, IP: "203.0.113.5", Source: "sshd"})
	}
	if _, err := s.AddEvents("sshd", "", evs); err != nil {
		t.Fatal(err)
	}
	all, _ := s.Events(EventQuery{})
	first := all[len(all)-1].ID
	got, err := s.Events(EventQuery{AfterID: first, Limit: 2})
	if err != nil || len(got) != 2 || got[0].ID != first+1 || got[1].ID != first+2 {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestExtraBlocklistsOff(t *testing.T) {
	s := open(t)
	bls, err := s.Blocklists()
	if err != nil {
		t.Fatal(err)
	}
	on := map[string]bool{}
	for _, b := range bls {
		on[b.Name] = b.On
	}
	for _, n := range []string{"FireHOL level 1", "CINS Army", "Emerging Threats compromised"} {
		if v, ok := on[n]; !ok || v {
			t.Errorf("%s: present %v on %v", n, ok, v)
		}
	}
	if !on["Spamhaus DROP (IPv4)"] {
		t.Error("Spamhaus switched off")
	}
}

func TestOldSettingsGetNewDefaults(t *testing.T) {
	s := open(t)
	if _, err := s.DB().Exec(`INSERT INTO settings(id,json) VALUES(1,'{"dryRun":false,"ssh":{"count":7,"minutes":10}}')`); err != nil {
		t.Fatal(err)
	}
	st, err := s.Settings()
	if err != nil || st.SSH.Count != 7 || st.Trap.Count != 1 || st.Trap.Minutes != 60 || len(st.TrapPorts) != 16 || st.ScanRate != 10 {
		t.Fatalf("got %+v %v", st, err)
	}
}
