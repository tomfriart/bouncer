package web

import (
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/store"
)

// The statistics period is kept by bouncer, so every browser opens on it.
func TestPrefsStatsPeriod(t *testing.T) {
	v := setup(t)
	var p map[string]string
	v.get(t, "/api/v1/prefs", &p)
	if p["statsPeriod"] != "90" {
		t.Fatalf("default %v", p)
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"statsPeriod":"24h"}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	v.get(t, "/api/v1/prefs", &p)
	if p["statsPeriod"] != "24h" {
		t.Fatalf("not kept: %v", p)
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"statsPeriod":"12"}`, lan, nil); w.Code != 400 || !strings.Contains(w.Body.String(), "period") {
		t.Fatalf("a period the page doesn't offer: %d %s", w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"statsPeriod":"7"}`, lan, map[string]string{"Origin": "http://evil.example"}); w.Code != 403 {
		t.Fatalf("another site changed it: %d", w.Code)
	}
}

// The Activity filter and the log last opened are kept too; a log bouncer
// doesn't read or a filter the page doesn't offer is refused.
func TestPrefsActivityAndLog(t *testing.T) {
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "traefik", Path: "/nonexistent"}}}
	})
	if w := v.do("PUT", "/api/v1/prefs", `{"activityKind":"ssh","logName":"traefik"}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var p map[string]string
	v.get(t, "/api/v1/prefs", &p)
	if p["activityKind"] != "ssh" || p["logName"] != "traefik" || p["statsPeriod"] != "90" {
		t.Fatalf("%v", p)
	}
	for _, bad := range []string{`{"activityKind":"nope"}`, `{"logName":"secrets"}`} {
		if w := v.do("PUT", "/api/v1/prefs", bad, lan, nil); w.Code != 400 {
			t.Fatalf("%s: %d", bad, w.Code)
		}
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"activityKind":""}`, lan, nil); w.Code != 200 {
		t.Fatalf("everything refused: %d", w.Code)
	}
}

// The page can read the current defaults, to offer what an older install lacks.
func TestSettingsDefaults(t *testing.T) {
	v := setup(t)
	var d struct {
		Probe struct {
			Count int `json:"count"`
		} `json:"probe"`
		ProbePaths []string `json:"probePaths"`
		WebIgnore  []string `json:"webIgnore"`
	}
	v.get(t, "/api/v1/settings/defaults", &d)
	if d.Probe.Count != detect.DefaultSettings.Probe.Count || len(d.ProbePaths) != len(detect.DefaultSettings.ProbePaths) || len(d.WebIgnore) == 0 {
		t.Fatalf("%+v", d)
	}
}

// Plain or raw log lines: plain until the owner picks raw.
func TestPrefsLogView(t *testing.T) {
	v := setup(t)
	var p map[string]string
	v.get(t, "/api/v1/prefs", &p)
	if p["logView"] != "plain" {
		t.Fatalf("default %q", p["logView"])
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"logView":"raw"}`, lan, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"logView":"fancy"}`, lan, nil); w.Code != 400 {
		t.Fatal(w.Code)
	}
	v.get(t, "/api/v1/prefs", &p)
	if p["logView"] != "raw" {
		t.Fatalf("saved %q", p["logView"])
	}
}

// The Activity tab's view is kept the same way, on its own.
func TestPrefsActivityView(t *testing.T) {
	v := setup(t)
	var p map[string]string
	v.get(t, "/api/v1/prefs", &p)
	if p["activityView"] != "plain" {
		t.Fatalf("default %q", p["activityView"])
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"activityView":"raw"}`, lan, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/prefs", `{"activityView":"fancy"}`, lan, nil); w.Code != 400 {
		t.Fatal(w.Code)
	}
	v.get(t, "/api/v1/prefs", &p)
	if p["activityView"] != "raw" || p["logView"] != "plain" {
		t.Fatalf("saved %q %q", p["activityView"], p["logView"])
	}
}

// The new page keeps its theme and rows per list.
func TestPrefsThemeRows(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/prefs", `{"theme":"dark","rowsBans":"100","rowsActivity":"200"}`, lan, nil); w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	var p map[string]string
	v.get(t, "/api/v1/prefs", &p)
	if p["theme"] != "dark" || p["rowsBans"] != "100" || p["rowsActivity"] != "200" || p["rowsReview"] != "" {
		t.Errorf("prefs %v", p)
	}
	for _, bad := range []string{`{"theme":"pink"}`, `{"rowsBans":"500"}`, `{"rowsBans":"30"}`} {
		if w := v.do("PUT", "/api/v1/prefs", bad, lan, nil); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}
