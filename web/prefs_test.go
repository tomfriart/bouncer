package web

import (
	"strings"
	"testing"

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
