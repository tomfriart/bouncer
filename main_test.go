package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"bouncer/store"
)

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

func TestTokenFromFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "token")
	os.WriteFile(f, []byte("from-file\n"), 0o600)
	envOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if tok, err := apiToken(envOf(map[string]string{"API_TOKEN": " plain ", "API_TOKEN_FILE": f})); err != nil || tok != "from-file" {
		t.Fatalf("file should win: %q %v", tok, err)
	}
	if tok, _ := apiToken(envOf(map[string]string{"API_TOKEN": " plain "})); tok != "plain" {
		t.Fatalf("env: %q", tok)
	}
	if tok, _ := apiToken(envOf(nil)); tok != "" {
		t.Fatalf("none: %q", tok)
	}
	if _, err := apiToken(envOf(map[string]string{"API_TOKEN_FILE": filepath.Join(dir, "missing")})); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestSeedOpenPorts(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := seedOpenPorts(st, "22/tcp, 51820/udp"); err != nil {
		t.Fatal(err)
	}
	if err := seedOpenPorts(st, "22/tcp, 51820/udp"); err != nil {
		t.Fatal(err)
	}
	m, _ := st.ManualServices()
	if len(m) != 1 || m[0].Name != "From OPEN_PORTS" || len(m[0].Ports) != 2 || !m[0].Country || !m[0].Lists {
		t.Fatalf("got %+v", m)
	}
	st.DeleteService(m[0].ID)
	seedOpenPorts(st, "22/tcp")
	if m, _ := st.ManualServices(); len(m) != 0 {
		t.Fatalf("seeded again after the owner removed it: %+v", m)
	}
	if err := seedOpenPorts(st, "22"); err == nil {
		t.Fatal("bad OPEN_PORTS accepted")
	}
}

func TestPageURL(t *testing.T) {
	for listen, want := range map[string]string{
		"10.0.0.1:47233": "http://10.0.0.1:47233/", "[fd00::1]:47233": "http://[fd00::1]:47233/",
		":47233": "", "0.0.0.0:47233": "", "[::]:47233": "", "nonsense": "",
	} {
		if got := pageURL(listen); got != want {
			t.Errorf("%q: got %q want %q", listen, got, want)
		}
	}
}
