package web

import (
	"testing"

	"bouncer/cloudflare"
	"bouncer/engine"
	"bouncer/store"
)

func TestCloudflareSwitch(t *testing.T) {
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras {
		cf := &cloudflare.List{KV: st, Now: now, URLs: []string{}} // no lookup in a test
		eng.Cloudflare = cf
		return Extras{Sync: true, Cloudflare: cf}
	})
	var s cloudflare.Status
	v.get(t, "/api/v1/cloudflare", &s)
	if s.On {
		t.Fatal("on by itself")
	}
	if w := v.do("PUT", "/api/v1/cloudflare", `{"on":true}`, lan, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	var n struct {
		Listed bool
		Kind   string
	}
	v.get(t, "/api/v1/neverban?network=172.64.0.1", &n)
	if !n.Listed || n.Kind != "allowed" {
		t.Errorf("%+v", n)
	}
	if w := v.do("POST", "/api/v1/bans", `{"network":"172.64.0.1"}`, lan, nil); w.Code != 400 {
		t.Errorf("banned by hand: %d %s", w.Code, w.Body)
	}
	if w := setup(t).do("GET", "/api/v1/cloudflare", "", lan, nil); w.Code != 404 {
		t.Errorf("without it: %d", w.Code)
	}
}
