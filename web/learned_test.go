package web

import (
	"encoding/json"
	"slices"
	"testing"

	"bouncer/detect"
	"bouncer/learn"
	"bouncer/store"
)

type learnedResp struct {
	Limits   []learn.Limit
	Normal   []store.Normal
	Patterns []store.WrongPattern
	Changes  []store.LimitChange
}

// What was learned, and undoing each kind of it.
func TestLearnedAPI(t *testing.T) {
	v := setup(t)
	s, _ := v.st.Settings()
	s.NoHost = detect.Threshold{Count: 20, Minutes: 60}
	v.st.SaveSettings(s)
	var got learnedResp
	w := v.do("GET", "/api/v1/learned", "", lan, nil)
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || len(got.Limits) != 4 || got.Limits[0] != (learn.Limit{Rule: "nohost", Base: 20, Win: 3600, Value: 20}) || got.Normal == nil || got.Patterns == nil || got.Changes == nil {
		t.Fatalf("nothing learned yet: %d %s", w.Code, w.Body)
	}

	v.st.SaveLimits([]learn.Limit{{Rule: "nohost", Base: 20, Win: 3600, Value: 6, Most: 2, Days: 8}}, []learn.Change{{Rule: "nohost", Was: 7, Now: 6}}, now()-31*86400)
	v.st.SaveLimits([]learn.Limit{{Rule: "nohost", Base: 20, Win: 3600, Value: 5, Most: 2, Days: 9}}, []learn.Change{{Rule: "nohost", Was: 6, Now: 5, Most: 2}}, now()-3600)
	v.st.LearnNormal([]store.Normal{{Asked: detect.Asked{Host: "chat.example.com", Page: "/api/ios/config"}, Who: "home", Added: now() - 60, Used: now() - 60}}, 10)
	v.st.AddWrongPattern(store.WrongPattern{Pattern: "/config.js", Page: "/config.json", Host: "chat.example.com", Who: "login", At: now() - 60})
	v.get(t, "/api/v1/learned", &got)
	if got.Limits[0].Value != 5 || got.Limits[0].Most != 2 || len(got.Normal) != 1 || got.Normal[0].Page != "/api/ios/config" || got.Normal[0].Who != "home" ||
		len(got.Patterns) != 1 || got.Patterns[0].Page != "/config.json" || len(got.Changes) != 1 || got.Changes[0].Now != 5 {
		t.Fatalf("%+v", got)
	}

	post := func(code int, body string) learnedResp {
		t.Helper()
		w := v.do("POST", "/api/v1/learned", body, lan, nil)
		if w.Code != code {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		var r learnedResp
		json.Unmarshal(w.Body.Bytes(), &r)
		return r
	}
	r := post(200, `{"action":"undo","rule":"nohost"}`)
	if l := r.Limits[0]; !l.Held || l.Value != 20 || l.Most != 2 || len(r.Changes) != 2 || !r.Changes[0].Undone || r.Changes[0].Was != 5 {
		t.Fatalf("undone: %+v", r)
	}
	if r = post(200, `{"action":"learn","rule":"nohost"}`); r.Limits[0].Held {
		t.Fatalf("learning again: %+v", r)
	}
	if r = post(200, `{"action":"forget","host":"chat.example.com","page":"/api/ios/config"}`); len(r.Normal) != 0 {
		t.Fatalf("forgotten: %+v", r)
	}
	if r = post(200, `{"action":"back","pattern":"/config.js"}`); len(r.Patterns) != 0 {
		t.Fatalf("put back: %+v", r)
	}
	if s, _ := v.st.Settings(); !slices.Contains(s.ProbePaths, "/config.js") {
		t.Fatal("not on the list")
	}
	for _, body := range []string{`{"action":"undo","rule":"ssh"}`, `{"action":"forget","host":"chat.example.com","page":"/api/ios/config"}`, `{"action":"back","pattern":"/config.js"}`} {
		post(404, body)
	}
	post(400, `{"action":"burn","rule":"nohost"}`)
	post(400, `{}`)
}
