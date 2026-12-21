package spf

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func fake(records map[string]string) Lookup {
	return func(ctx context.Context, name string) ([]string, error) {
		r, ok := records[name]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []string{"some other text", r}, nil
	}
}

func strs(t *testing.T, ps []string) string { return strings.Join(ps, ",") }

func TestNetworksFollowsIncludes(t *testing.T) {
	look := fake(map[string]string{
		"_spf.example.com":  "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/48 include:_spf2.example.com redirect=_spf3.example.com",
		"_spf2.example.com": "V=SPF1 ip4:198.51.100.7 ~all",
		"_spf3.example.com": "v=spf1 ip4:203.0.113.0/25 a mx ptr:example.com -all",
	})
	got, err := Networks(context.Background(), "_spf.example.com", look)
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, p := range got {
		s = append(s, p.String())
	}
	if strs(t, s) != "192.0.2.0/24,198.51.100.7/32,203.0.113.0/25,2001:db8::/48" {
		t.Fatalf("got %v", s)
	}
}

// A record must never allowlist the internet: "+all", 0.0.0.0/0 and other very
// wide networks are refused; loops and too many lookups end.
func TestNetworksRefusesWide(t *testing.T) {
	look := fake(map[string]string{
		"wide.example":  "v=spf1 +all ip4:0.0.0.0/0 ip4:10.0.0.0/8 ip6:::/0 ip6:2001:db8::/16 ip4:192.0.2.0/24",
		"loop.example":  "v=spf1 include:loop2.example ip4:192.0.2.1",
		"loop2.example": "v=spf1 include:loop.example",
	})
	got, _ := Networks(context.Background(), "wide.example", look)
	if len(got) != 1 || got[0].String() != "192.0.2.0/24" {
		t.Fatalf("wide: %v", got)
	}
	got, err := Networks(context.Background(), "loop.example", look)
	if err != nil || len(got) != 1 {
		t.Fatalf("loop: %v %v", got, err)
	}
	deep := map[string]string{}
	for i := 0; i < 30; i++ {
		deep["d"+string(rune('a'+i))+".example"] = "v=spf1 ip4:192.0.2." + string(rune('1'+i%9)) + " include:d" + string(rune('a'+i+1)) + ".example"
	}
	if _, err := Networks(context.Background(), "da.example", fake(deep)); err == nil {
		t.Fatal("no limit on lookups")
	}
}

func TestNetworksNone(t *testing.T) {
	if _, err := Networks(context.Background(), "missing.example", fake(nil)); err == nil {
		t.Fatal("missing record accepted")
	}
	if _, err := Networks(context.Background(), "x.example", fake(map[string]string{"x.example": "v=spf1 -all"})); err == nil {
		t.Fatal("a record without networks gives no error")
	}
}

// Many networks that are each narrow enough must not add up to a big part of
// the internet: past the cap the whole answer is refused (the last good list
// stays).
func TestNetworksCapsTotal(t *testing.T) {
	var wide []string
	for i := 0; i < 256; i++ {
		wide = append(wide, "ip4:"+strconv.Itoa(i)+".16.0.0/12")
	}
	if _, err := Networks(context.Background(), "x.example", fake(map[string]string{"x.example": "v=spf1 " + strings.Join(wide, " ")})); err == nil {
		t.Fatal("256 /12 networks accepted")
	}
	var many []string
	for i := 0; i < 300; i++ {
		many = append(many, "ip4:192.0."+strconv.Itoa(i%256)+"."+strconv.Itoa(i/256+1))
	}
	if _, err := Networks(context.Background(), "y.example", fake(map[string]string{"y.example": "v=spf1 " + strings.Join(many, " ")})); err == nil {
		t.Fatal("300 networks accepted")
	}
}

// An IPv4 range written as IPv6-mapped is held to the IPv4 limit: ::ffff:0:0/96 is all of IPv4.
func TestNetworkMappedTooWide(t *testing.T) {
	for _, s := range []string{"::ffff:0:0/96", "::ffff:0.0.0.0/100"} {
		if p, ok := network(s); ok {
			t.Errorf("%s accepted as %s", s, p)
		}
	}
	if p, ok := network("::ffff:203.0.113.0/120"); !ok || p.String() != "203.0.113.0/24" {
		t.Errorf("mapped /24: %v %v", p, ok)
	}
}
