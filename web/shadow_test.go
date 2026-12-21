package web

import (
	"testing"

	"bouncer/store"
)

func TestShadowAPI(t *testing.T) {
	v := setup(t)
	v.st.SaveShadow([]store.ShadowDiff{
		{Day: "d", Network: "203.0.113.5/32", Old: "ban", New: "review", Score: 100, First: now() - 100, Last: now() - 100},
		{Day: "d", Network: "198.51.100.7/32", Old: "leave", New: "ban", Score: 120, First: now() - 3*86400, Last: now() - 3*86400},
	})
	var out struct {
		Diffs []store.ShadowDiff `json:"diffs"`
	}
	v.get(t, "/api/v1/shadow", &out)
	if len(out.Diffs) != 1 || out.Diffs[0].Network != "203.0.113.5/32" {
		t.Fatalf("24 hours: %+v", out.Diffs)
	}
	v.get(t, "/api/v1/shadow?days=7", &out)
	if len(out.Diffs) != 2 {
		t.Fatalf("7 days: %+v", out.Diffs)
	}
	for _, q := range []string{"?days=0", "?days=31", "?days=x"} {
		if w := v.do("GET", "/api/v1/shadow"+q, "", lan, nil); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

func TestEngineSetting(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"engine":"bogus"}`, lan, nil); w.Code != 400 {
		t.Errorf("bogus: %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"engine":"rules"}`, lan, nil); w.Code != 200 {
		t.Fatalf("rules: %d", w.Code)
	}
	if s, _ := v.st.Settings(); !s.RulesDecide() {
		t.Error("the rules don't decide")
	}
}

func TestBotSignsSetting(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"botSigns":"lots"}`, lan, nil); w.Code != 400 {
		t.Errorf("lots: %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"botSigns":"more"}`, lan, nil); w.Code != 200 {
		t.Fatalf("more: %d", w.Code)
	}
	if s, _ := v.st.Settings(); s.BotSigns != "more" {
		t.Errorf("saved %q", s.BotSigns)
	}
}
