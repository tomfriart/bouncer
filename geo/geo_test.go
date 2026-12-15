package geo

import (
	"fmt"
	"net/netip"
	"testing"
)

func TestPick(t *testing.T) {
	nets := func(yield func(netip.Prefix, string) bool) {
		for _, x := range []struct{ p, c string }{
			{"192.0.2.0/24", "NL"}, {"198.51.100.0/24", "US"}, {"2001:db8::/32", "NL"}, {"::ffff:203.0.113.0/120", "NL"},
		} {
			if !yield(netip.MustParsePrefix(x.p), x.c) {
				return
			}
		}
	}
	v4, v6 := pick(nets, map[string]bool{"NL": true})
	if fmt.Sprint(v4) != "[192.0.2.0/24 203.0.113.0/24]" || fmt.Sprint(v6) != "[2001:db8::/32]" {
		t.Fatalf("v4 %v v6 %v", v4, v6)
	}
}

func TestNetworksWithoutDB(t *testing.T) {
	_, _, err := (&DB{}).Networks([]string{"NL"})
	if err == nil || err.Error() != "the country database isn't downloaded yet" {
		t.Fatalf("err %v", err)
	}
}

func TestCountriesWithoutDB(t *testing.T) {
	if c := (&DB{}).Countries(); len(c) != 0 {
		t.Fatalf("got %v", c)
	}
}
