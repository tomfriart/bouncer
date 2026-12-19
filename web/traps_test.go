package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bouncer/ctlog"
	"bouncer/engine"
	"bouncer/store"
)

// Names from the certificate logs: only one whose certificates all expired,
// that Traefik hasn't served lately, that isn't a trap already or the home
// connection's name, is suggested as a trap.
func TestTrapSuggestions(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		json.NewEncoder(w).Encode([]map[string]any{
			{"name_value": "old.example.com\nserved.example.com\nvalid.example.com\ntrap.example.com\nhome.example.com", "not_after": "2020-01-01T00:00:00"},
			{"name_value": "valid.example.com", "not_after": "2099-01-01T00:00:00"},
		})
	}))
	defer srv.Close()
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras {
		return Extras{Sync: true, CTLog: &ctlog.Client{URL: srv.URL + "/"}}
	})
	// no domains yet: nothing is asked
	if w := v.do("POST", "/api/v1/traps/suggest", "{}", lan, nil); w.Code != 400 || !strings.Contains(errMsg(w), "domains") || asked != 0 {
		t.Fatalf("%d %s, asked %d", w.Code, w.Body, asked)
	}
	v.eng.Sites = &engine.Sites{}
	v.eng.Sites.Saw("served.example.com", time.Now().Unix()-86400)
	v.eng.EnvProtectHosts = []string{"home.example.com"}
	st, _ := v.st.Settings()
	st.OwnDomains, st.TrapNames = []string{"example.com"}, []string{"trap.example.com"}
	v.st.SaveSettings(st)
	w := v.do("POST", "/api/v1/traps/suggest", "{}", lan, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var out struct {
		Names []struct {
			Name, Why string
			Suggest   bool
		} `json:"names"`
	}
	json.Unmarshal(w.Body.Bytes(), &out)
	got := map[string]string{}
	for _, n := range out.Names {
		if n.Suggest {
			got[n.Name] = "suggest"
		} else {
			got[n.Name] = n.Why
		}
	}
	want := map[string]string{"old.example.com": "suggest", "served.example.com": "served", "valid.example.com": "valid certificate",
		"trap.example.com": "trap", "home.example.com": "home connection"}
	for k, x := range want {
		if got[k] != x {
			t.Errorf("%s: %q, want %q (all %q)", k, got[k], x, got)
		}
	}
}
