package web

import "testing"

func TestSettingsLevels(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings/levels", `{"web":"strict","firewall":"careful"}`, lan, nil); w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	var got []struct{ ID, Name, Level string }
	v.get(t, "/api/v1/settings/levels", &got)
	lv := map[string]string{}
	for _, c := range got {
		lv[c.ID] = c.Level
	}
	if lv["web"] != "strict" || lv["firewall"] != "careful" || lv["ssh"] != "normal" || lv["logins"] != "normal" {
		t.Errorf("levels %v", lv)
	}
	if s, _ := v.st.Settings(); s.Web.Count != 20 {
		t.Errorf("web count %d", s.Web.Count)
	}
	if w := v.do("PUT", "/api/v1/settings/levels", `{"web":"wild"}`, lan, nil); w.Code != 400 {
		t.Errorf("wild: %d", w.Code)
	}
}
