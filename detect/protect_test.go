package detect

import (
	"net/netip"
	"strings"
	"testing"
)

func TestProtected(t *testing.T) {
	SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { SetProtected(nil) })
	if _, p := Protected("8.8.8.8/32", nil); p {
		t.Fatal("8.8.8.8 protected")
	}
	for _, n := range []string{"10.20.30.0/24", "10.1.2.3/32", "198.18.200.0/24", "127.0.0.1/32", "fe80::1/128"} {
		if why, p := Protected(n, nil); !p || why == "" {
			t.Errorf("%s not protected", n)
		}
	}
	if _, p := Protected("9.9.9.9/32", []string{"9.9.0.0/16"}); !p {
		t.Fatal("allowlist ignored")
	}
}

func TestSetProtected(t *testing.T) {
	t.Cleanup(func() { SetProtected(nil) })
	if err := SetProtected([]string{"192.0.2.10", "nonsense"}); err == nil {
		t.Fatal("bad entry accepted")
	}
	if err := SetProtected([]string{"192.0.2.10", " 2001:db8:5::/48 "}); err != nil {
		t.Fatal(err)
	}
	if why, p := Protected("192.0.2.0/24", nil); !p || !strings.Contains(why, "PROTECT") {
		t.Fatalf("got %q %v", why, p)
	}
	if _, p := Protected("2001:db8:5::1/128", nil); !p {
		t.Fatal("ipv6 entry ignored")
	}
}

func TestHomeProtected(t *testing.T) {
	SetHome(func(p netip.Prefix) (string, bool) {
		return "home.example.net", p.Contains(netip.MustParseAddr("203.0.113.5"))
	})
	t.Cleanup(func() { SetHome(nil) })
	if why, p := Protected("203.0.113.5/32", nil); !p || why != "home connection (home.example.net)" {
		t.Fatalf("got %q %v", why, p)
	}
	if _, p := Protected("203.0.113.6/32", nil); p {
		t.Fatal("neighbour protected")
	}
}

func TestNormalize(t *testing.T) {
	if n, err := Normalize(" 203.0.113.5 "); err != nil || n != "203.0.113.5/32" {
		t.Fatalf("%q %v", n, err)
	}
	if _, err := Normalize("10.0.0.0/8"); err == nil {
		t.Fatal("/8 accepted")
	}
	if n, err := Normalize("::ffff:203.0.113.5"); err != nil || n != "203.0.113.5/32" {
		t.Fatalf("mapped: %q %v", n, err)
	}
}

// A reason names one address without /32, a range with its size.
func TestProtectedReasonShowsAddress(t *testing.T) {
	SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { SetProtected(nil) })
	if why, _ := Protected("198.18.200.1/32", nil); why != "protected by the PROTECT setting (198.18.200.1)" {
		t.Errorf("got %q", why)
	}
	if why, _ := Protected("203.0.113.5/32", []string{"203.0.113.5"}); why != "on the allowlist (203.0.113.5)" {
		t.Errorf("got %q", why)
	}
	if why, _ := Protected("203.0.113.5/32", []string{"203.0.113.0/24"}); why != "on the allowlist (203.0.113.0/24)" {
		t.Errorf("got %q", why)
	}
}

// IPv4-mapped IPv6 networks can't become IPv4 ones: refused, never a zero prefix.
func TestParsePrefixMapped(t *testing.T) {
	for _, s := range []string{"::ffff:0:0/96", "::ffff:1.2.3.0/120"} {
		if p, err := ParsePrefix(s); err == nil {
			t.Fatalf("%s accepted as %v", s, p)
		}
	}
	if p, err := ParsePrefix("::ffff:1.2.3.4"); err != nil || p.String() != "1.2.3.4/32" {
		t.Fatalf("%v %v", p, err)
	}
}

func TestPrefixSetInvalid(t *testing.T) {
	s := NewPrefixSet([]netip.Prefix{{}, netip.MustParsePrefix("192.0.2.0/24")})
	if s.Overlaps(netip.Prefix{}) || !s.Overlaps(netip.MustParsePrefix("192.0.2.1/32")) {
		t.Fatal("wrong answer")
	}
}
