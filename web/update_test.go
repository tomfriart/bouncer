package web

import (
	"testing"

	"bouncer/engine"
	"bouncer/store"
	"bouncer/update"
)

// The summary carries what the update check found; the check can be switched off.
func TestUpdateAvailable(t *testing.T) {
	var chk *update.Checker
	v := setupX(t, func(st *store.Store, e *engine.Engine) Extras {
		st.Put("update", `{"latest": "0.18.0", "url": "https://example.com/r", "checked": 5}`)
		chk = &update.Checker{Current: "0.17.0", KV: st}
		return Extras{Update: chk}
	})
	var sum struct {
		Update *update.State `json:"update"`
	}
	v.get(t, "/api/v1/summary", &sum)
	if sum.Update == nil || !sum.Update.Available || sum.Update.Latest != "0.18.0" || sum.Update.URL != "https://example.com/r" {
		t.Fatalf("summary update %+v", sum.Update)
	}
	if r := v.do("PUT", "/api/v1/settings", `{"noUpdateCheck": true}`, lan, nil); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	st, _ := v.st.Settings()
	if !st.NoUpdateCheck {
		t.Fatal("switch not saved")
	}
	sum.Update = nil
	v.get(t, "/api/v1/summary", &sum)
	if sum.Update != nil {
		t.Fatalf("switched off, still shown: %+v", sum.Update)
	}
}
