package engine

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/store"
)

// Answered days are kept 30 days and survive a restart; 3 days make a regular.
func TestRegularDays(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := int64(1800000000)
	s := &Served{Now: func() int64 { return now }}
	k := netip.MustParsePrefix("203.0.113.5/32")
	for _, d := range []int64{40, 20, 10, 10} { // 40 days ago is too old
		s.Saw("203.0.113.5", "/library", now-d*86400)
	}
	if why, ok := s.Regular(k); ok {
		t.Fatalf("two days made a regular: %q", why)
	}
	s.Saw("203.0.113.5", "/library", now-3600)
	if why, ok := s.Regular(k); !ok || why != "regular visitor (answered on 3 days)" {
		t.Fatalf("%q %v", why, ok)
	}
	if err := s.FlushDays(st); err != nil {
		t.Fatal(err)
	}
	s2 := &Served{Now: s.Now}
	if err := s2.LoadDays(st); err != nil {
		t.Fatal(err)
	}
	if _, ok := s2.Regular(k); !ok {
		t.Fatal("forgotten after a restart")
	}
	if _, ok := s2.Regular(netip.MustParsePrefix("203.0.113.0/24")); ok {
		t.Fatal("a range is no visitor")
	}
}

// A regular visitor that sets off an uncertain rule isn't banned; an alert says so.
func TestRegularVisitorAlert(t *testing.T) {
	v := setup(t, false)
	v.e.Served = &Served{Now: func() int64 { return v.now }}
	for d := int64(1); d <= 3; d++ {
		v.e.Served.Saw("203.0.113.5", "/library", v.now-d*86400)
	}
	var evs []event.Event
	for i := int64(0); i < 3; i++ {
		evs = append(evs, event.Event{Time: v.now - 30 + i, Kind: event.NoHost, IP: "203.0.113.5", Detail: fmt.Sprintf("old%d.example.org", i), Source: "traefik"})
	}
	v.st.AddEvents("traefik", "1", evs)
	if _, err := v.e.Evaluate(v.ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("regular visitor banned: %+v", b)
	}
	var found bool
	for _, m := range *v.sent {
		found = found || strings.Contains(m.title, "203.0.113.5") && strings.Contains(m.text, "regular visitor")
	}
	if !found {
		t.Fatalf("no alert: %+v", *v.sent)
	}
	n := len(*v.sent)
	v.e.Evaluate(v.ctx) // the same decision: no second alert
	if len(*v.sent) != n {
		t.Fatalf("alerted twice: %+v", *v.sent)
	}
}
