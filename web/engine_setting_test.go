package web

import "testing"

func TestEngineSetting(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"engine":"bogus"}`, lan, nil); w.Code != 400 {
		t.Errorf("bogus: %d", w.Code)
	}
	// the rules engine is gone: only the new engine decides
	if w := v.do("PUT", "/api/v1/settings", `{"engine":"rules"}`, lan, nil); w.Code != 400 {
		t.Errorf("rules: %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"engine":"new"}`, lan, nil); w.Code != 200 {
		t.Errorf("new: %d", w.Code)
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

// The disagreements between the engines went with the rules engine.
func TestShadowGone(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/v1/shadow", "", lan, nil); w.Code != 404 {
		t.Errorf("shadow: %d", w.Code)
	}
}
