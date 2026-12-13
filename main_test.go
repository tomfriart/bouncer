package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestParseOpenPorts(t *testing.T) {
	tcp, udp, err := parseOpenPorts("22/tcp, 443/tcp,51820/udp")
	if err != nil || !slices.Equal(tcp, []uint16{22, 443}) || !slices.Equal(udp, []uint16{51820}) {
		t.Fatalf("got %v %v %v", tcp, udp, err)
	}
	for _, bad := range []string{"x", "22", "22/icmp", "0/tcp", "70000/tcp", "a/tcp"} {
		if _, _, err := parseOpenPorts(bad); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestSplitProtect(t *testing.T) {
	nets, hosts, err := splitProtect([]string{"198.51.100.4", "203.0.113.0/24", "2001:db8::/48", "home.example.net", "Other.Example.org."})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(nets, []string{"198.51.100.4", "203.0.113.0/24", "2001:db8::/48"}) {
		t.Fatalf("nets %v", nets)
	}
	if !slices.Equal(hosts, []string{"home.example.net", "other.example.org"}) {
		t.Fatalf("hosts %v", hosts)
	}
	for _, bad := range []string{"not a host", "203.0.113.0/33", "-x.example.net", "a..b"} {
		if _, _, err := splitProtect([]string{bad}); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

// A Pangolin log glob follows the newest match.
func TestNewestMatch(t *testing.T) {
	dir := t.TempDir()
	old, cur := filepath.Join(dir, "pangolin-1.log"), filepath.Join(dir, "pangolin-2.log")
	os.WriteFile(old, []byte("a\n"), 0o644)
	os.WriteFile(cur, []byte("b\n"), 0o644)
	os.Chtimes(old, time.Now().Add(-time.Hour), time.Now().Add(-time.Hour))
	if got := newestMatch(filepath.Join(dir, "pangolin-*.log")); got != cur {
		t.Fatalf("got %q", got)
	}
	if got := newestMatch(filepath.Join(dir, "plain.log")); got != filepath.Join(dir, "plain.log") {
		t.Fatalf("a path without a match is kept as it is: %q", got)
	}
}
