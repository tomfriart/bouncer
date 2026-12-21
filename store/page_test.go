package store

import (
	"fmt"
	"testing"
	"time"

	"bouncer/event"
)

// 100,000 events: a page from an offset, searched, counted, within a second.
func TestEventsPaged(t *testing.T) {
	s := open(t)
	var evs []event.Event
	for i := 0; i < 100000; i++ {
		k := event.Web
		if i%10 == 0 {
			k = event.Probe
		}
		evs = append(evs, event.Event{Time: int64(1000000 + i), Kind: k, IP: fmt.Sprintf("2001:db8::%x", i%5000+1), Detail: fmt.Sprintf("/page%d", i), Source: "traefik"})
	}
	if _, err := s.AddEvents("traefik", "", evs); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	q := EventQuery{Limit: 25, Offset: 50, Kind: event.Probe}
	got, err := s.Events(q)
	if err != nil || len(got) != 25 || got[0].Time != 1000000+99990-500 {
		t.Fatalf("page: %d %v first %+v", len(got), err, got[0])
	}
	if n, err := s.CountEvents(q); err != nil || n != 10000 {
		t.Errorf("count %d %v", n, err)
	}
	q = EventQuery{Limit: 25, Search: "/page4242"} // /page4242 and /page42420..42429
	if n, _ := s.CountEvents(q); n != 11 {
		t.Errorf("search count %d", n)
	}
	q = EventQuery{Limit: 25, Search: "2001:db8::1"} // addresses ::1, ::1x, ::1xx, ::1xxx
	if n, _ := s.CountEvents(q); n == 0 {
		t.Error("search by address found nothing")
	}
	q = EventQuery{Network: "2001:db8::/64", Limit: 25, Offset: 99990}
	if got, _ := s.Events(q); len(got) != 10 {
		t.Errorf("range page: %d", len(got))
	}
	if n, _ := s.CountEvents(q); n != 100000 {
		t.Errorf("range count %d", n)
	}
	if d := time.Since(start); !raceOn && d > 6*time.Second { // 6 queries, a second each at most
		t.Errorf("took %v", d)
	}
}
