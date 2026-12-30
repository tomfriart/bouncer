package cloudflare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"bouncer/geo"
)

type kv map[string]string

func (k kv) Get(key string) (string, error) { return k[key], nil }
func (k kv) Put(key, v string) error        { k[key] = v; return nil }

func TestList(t *testing.T) {
	answer, code, asked := "198.51.100.0/24\n", 200, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(code)
		w.Write([]byte(answer))
	}))
	defer srv.Close()
	now := int64(1_800_000_000)
	l := &List{KV: kv{}, Client: srv.Client(), Now: func() int64 { return now }, URLs: []string{srv.URL}}
	ctx := context.Background()
	if l.Refresh(ctx); asked != 0 || l.On() || l.Networks() != nil {
		t.Fatal("off: nothing is asked or allowed")
	}
	l.Set(true)
	if n := l.Networks(); len(n) != len(builtin) { // at once, before any lookup
		t.Fatalf("built in: %d", len(n))
	}
	if !l.Refresh(ctx) || len(l.Networks()) != 1 || l.Status().Updated != now {
		t.Fatalf("%+v", l.Status())
	}
	if l.Refresh(ctx); asked != 1 {
		t.Error("asked again within a day")
	}
	now += day
	for _, bad := range []string{"", "<html>sign in</html>", "0.0.0.0/0", "::/0", "8.0.0.0/8", "10.0.0.0/16", "198.51.100.0/24 nonsense"} {
		answer = bad
		if l.Refresh(ctx) || len(l.Networks()) != 1 || l.Status().Error == "" {
			t.Errorf("%q was taken: %+v", bad, l.Status())
		}
	}
	answer, code = "198.51.100.0/24", 503
	if l.Refresh(ctx); l.Status().Error == "" {
		t.Error("a 503 was taken")
	}
	code = 200
	if l.Refresh(ctx) || l.Status().Error != "" { // well again, and nothing new
		t.Errorf("%+v", l.Status())
	}
}

// People browse from WARP: an address there can still be banned.
func TestNoWarp(t *testing.T) {
	for _, n := range builtin {
		p := netip.MustParsePrefix(n)
		for _, warp := range []string{"104.28.0.1", "104.30.128.1", "2606:54c0::1", "2a09:bac0::1"} {
			if !geo.IsShared(warp) || p.Contains(netip.MustParseAddr(warp)) {
				t.Errorf("%s holds %s", n, warp)
			}
		}
	}
}
