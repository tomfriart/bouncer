package home

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type memKV map[string]string

func (m memKV) Get(k string) (string, error) { return m[k], nil }
func (m memKV) Put(k, v string) error        { m[k] = v; return nil }

type fakeDNS struct {
	addrs []netip.Addr
	err   error
}

func (f *fakeDNS) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return f.addrs, f.err
}

func newRes(kv KV, dns *fakeDNS, now *int64) *Resolver {
	return &Resolver{Names: []string{"home.example.net"}, Lookup: dns.lookup, KV: kv, Now: func() int64 { return *now }}
}

func has(ps []netip.Prefix, s string) bool {
	return slices.Contains(ps, netip.MustParsePrefix(s))
}

func TestResolves(t *testing.T) {
	now := int64(1000)
	r := newRes(memKV{}, &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}, &now)
	r.Refresh(context.Background())
	if ps := r.Prefixes(); !has(ps, "203.0.113.5/32") || len(ps) != 1 {
		t.Fatalf("prefixes %v", ps)
	}
	st := r.Status()
	if len(st) != 1 || st[0].Name != "home.example.net" || st[0].LastOK != 1000 || st[0].Error != "" {
		t.Fatalf("status %+v", st)
	}
}

func TestStartsFromStoredAddress(t *testing.T) {
	kv := memKV{}
	now := int64(1000)
	r := newRes(kv, &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}, &now)
	r.Refresh(context.Background())
	// restart with DNS down
	r2 := newRes(kv, &fakeDNS{err: errors.New("no route")}, &now)
	if !has(r2.Prefixes(), "203.0.113.5/32") {
		t.Fatal("stored address not protected before the first lookup")
	}
	r2.Refresh(context.Background())
	if !has(r2.Prefixes(), "203.0.113.5/32") {
		t.Fatal("stored address dropped after a failed lookup")
	}
}

func TestChangeKeepsPrevious24h(t *testing.T) {
	now := int64(1000)
	dns := &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	r := newRes(memKV{}, dns, &now)
	r.Refresh(context.Background())
	dns.addrs = []netip.Addr{netip.MustParseAddr("198.51.100.9")}
	r.Refresh(context.Background())
	now += 23 * 3600
	if ps := r.Prefixes(); !has(ps, "203.0.113.5/32") || !has(ps, "198.51.100.9/32") {
		t.Fatalf("at 23 h: %v", ps)
	}
	now += 2 * 3600
	if ps := r.Prefixes(); has(ps, "203.0.113.5/32") || !has(ps, "198.51.100.9/32") {
		t.Fatalf("at 25 h: %v", ps)
	}
}

func TestEmptyAnswerKeeps(t *testing.T) {
	now := int64(1000)
	dns := &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	r := newRes(memKV{}, dns, &now)
	r.Refresh(context.Background())
	dns.addrs = nil
	r.Refresh(context.Background())
	if !has(r.Prefixes(), "203.0.113.5/32") {
		t.Fatal("empty answer dropped the address")
	}
}

func TestIPv6Is64(t *testing.T) {
	now := int64(1000)
	r := newRes(memKV{}, &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("2001:db8:1:2:3:4:5:6")}}, &now)
	r.Refresh(context.Background())
	if !has(r.Prefixes(), "2001:db8:1:2::/64") {
		t.Fatalf("prefixes %v", r.Prefixes())
	}
}

func TestFailingSince(t *testing.T) {
	now := int64(1000)
	dns := &fakeDNS{err: errors.New("timeout")}
	r := newRes(memKV{}, dns, &now)
	r.Refresh(context.Background())
	now = 1300
	r.Refresh(context.Background())
	if st := r.Status()[0]; st.FailingSince != 1000 || st.Error == "" {
		t.Fatalf("status %+v", st)
	}
	dns.err, dns.addrs = nil, []netip.Addr{netip.MustParseAddr("203.0.113.5")}
	r.Refresh(context.Background())
	if st := r.Status()[0]; st.FailingSince != 0 || st.Error != "" {
		t.Fatalf("not cleared: %+v", st)
	}
}

func TestSetNamesKeepsState(t *testing.T) {
	now := int64(1000)
	dns := &fakeDNS{addrs: []netip.Addr{netip.MustParseAddr("203.0.113.5")}}
	r := newRes(memKV{}, dns, &now)
	r.Refresh(context.Background())
	dns.err = errors.New("down")
	r.SetNames([]string{"home.example.net", "other.example.net"})
	if ps := r.Prefixes(); !has(ps, "203.0.113.5/32") {
		t.Fatalf("state lost: %v", ps)
	}
	if st := r.Status(); len(st) != 2 || st[1].Name != "other.example.net" {
		t.Fatalf("status %+v", st)
	}
	r.SetNames([]string{"other.example.net"})
	if ps := r.Prefixes(); len(ps) != 0 {
		t.Fatalf("removed name still protects: %v", ps)
	}
}

// A name that moves twice in a day: the first address keeps its day too.
func TestTwoMovesInADay(t *testing.T) {
	now := int64(1000)
	dns := &fakeDNS{}
	r := newRes(memKV{}, dns, &now)
	for _, a := range []string{"203.0.113.5", "203.0.113.6", "203.0.113.7"} {
		dns.addrs = []netip.Addr{netip.MustParseAddr(a)}
		r.Refresh(context.Background())
		now += 3600
	}
	if ps := r.Prefixes(); !has(ps, "203.0.113.5/32") || !has(ps, "203.0.113.6/32") || !has(ps, "203.0.113.7/32") {
		t.Fatalf("%v", ps)
	}
}
