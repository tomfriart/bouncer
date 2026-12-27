package engine

import (
	"net/netip"
	"testing"
)

func TestServedCounts(t *testing.T) {
	now := int64(1_800_000_000)
	s := &Served{Now: func() int64 { return now }}
	for i := int64(0); i < 5; i++ {
		s.Saw("203.0.113.5", "/library", now-i*30)
	}
	s.Saw("2001:db8:1:2::5", "/library", now)
	s.Saw("2001:db8:1:2::6", "/library", now)
	s.Saw("not an address", "/library", now)
	s.Saw("203.0.113.5", "/library", now-8*86400) // older than kept
	v4, v6 := netip.MustParsePrefix("203.0.113.5/32"), netip.MustParsePrefix("2001:db8:1:2::/64")
	if n := s.Count(v4, now-600, now); n != 5 {
		t.Fatalf("v4 %d", n)
	}
	if n := s.Count(v4, now-60, now); n < 2 || n > 3 { // minute buckets: edges may count whole
		t.Fatalf("v4 last minute %d", n)
	}
	if n := s.Count(v6, now-60, now); n != 2 {
		t.Fatalf("v6 /64 %d", n)
	}
	if n := s.Count(v4, now-9*86400, now-7*86400); n != 0 {
		t.Fatalf("kept too long: %d", n)
	}
	var nilServed *Served
	if nilServed.Count(v4, 0, now) != 0 {
		t.Fatal("nil")
	}
}

// Old minutes are dropped, and so are groups with nothing left.
func TestServedPrunes(t *testing.T) {
	now := int64(1_800_000_000)
	s := &Served{Now: func() int64 { return now }}
	s.Saw("203.0.113.5", "/library", now)
	now += ServedDays*86400 + 3600
	s.Saw("203.0.113.6", "/library", now)
	if len(s.m) != 1 {
		t.Fatalf("groups kept: %d", len(s.m))
	}
}
