package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bouncer/blocklist"
	"bouncer/engine"
	"bouncer/notify"
	"bouncer/store"
)

// remote serves a blocklist and an ntfy topic.
func remote(t *testing.T, pushes *[]string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/list.txt":
			w.Write([]byte("203.0.113.0/24\n"))
		case "/topic":
			*pushes = append(*pushes, r.Header.Get("Title")+": "+string(b))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func extras(srv *httptest.Server) func(*store.Store, *engine.Engine) Extras {
	return func(st *store.Store, eng *engine.Engine) Extras {
		for _, b := range mustLists(st) {
			st.SetBlocklistOn(b.ID, false)
		}
		m := &blocklist.Manager{St: st, Client: srv.Client(), Now: func() int64 { return 1000 }, Log: quiet}
		eng.Lists = m.Lists
		return Extras{Sync: true, Client: srv.Client(), Blocklists: m}
	}
}

func mustLists(st *store.Store) []store.Blocklist {
	ls, _ := st.Blocklists()
	return ls
}

func TestBlocklistsAPI(t *testing.T) {
	var pushes []string
	srv := remote(t, &pushes)
	v := setupX(t, extras(srv))
	if w := v.do("POST", "/api/v1/blocklists", `{"name":"mine","url":"ftp://x/y"}`, lan, nil); w.Code != 400 {
		t.Fatalf("ftp got %d", w.Code)
	}
	w := v.do("POST", "/api/v1/blocklists", `{"name":"mine","url":"`+srv.URL+`/list.txt"}`, lan, nil)
	if w.Code != 201 {
		t.Fatalf("add got %d %s", w.Code, w.Body)
	}
	if !strings.Contains(v.fw.last(), "203.0.113.0/24") {
		t.Fatalf("not applied:\n%s", v.fw.last())
	}
	var got struct {
		Lists    []store.Blocklist `json:"lists"`
		Firewall struct {
			Entries int    `json:"entries"`
			Error   string `json:"error"`
		} `json:"firewall"`
	}
	v.get(t, "/api/v1/blocklists", &got)
	if len(got.Lists) != 7 || got.Lists[6].Entries != 1 || got.Firewall.Entries != 1 {
		t.Fatalf("got %+v", got)
	}
	id := got.Lists[6].ID
	if w := v.do("PUT", "/api/v1/blocklists", `{"id":`+itoa(id)+`,"on":false}`, lan, nil); w.Code != 200 {
		t.Fatalf("switch got %d %s", w.Code, w.Body)
	}
	if strings.Contains(v.fw.last(), "203.0.113.0/24") {
		t.Fatal("switched-off list still applied")
	}
	if w := v.do("DELETE", "/api/v1/blocklists?id="+itoa(got.Lists[0].ID), "", lan, nil); w.Code != 400 {
		t.Fatalf("deleting a built-in list got %d", w.Code)
	}
	if w := v.do("DELETE", "/api/v1/blocklists?id="+itoa(id), "", lan, nil); w.Code != 200 {
		t.Fatalf("delete got %d %s", w.Code, w.Body)
	}
	if w := v.do("POST", "/api/v1/blocklists/refresh", "", lan, nil); w.Code != 200 {
		t.Fatalf("refresh got %d", w.Code)
	}
}

func TestNotifyAPI(t *testing.T) {
	var pushes []string
	srv := remote(t, &pushes)
	v := setupX(t, extras(srv))
	if w := v.do("PUT", "/api/v1/notify", `{"discordURL":"https://evil.example/hook"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad discord got %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/notify", `{"ntfyURL":"`+srv.URL+`/topic","ntfyToken":"tk_secret"}`, lan, nil); w.Code != 200 {
		t.Fatalf("save got %d %s", w.Code, w.Body)
	}
	body := v.do("GET", "/api/v1/notify", "", lan, nil).Body.String()
	if strings.Contains(body, "tk_secret") || strings.Contains(body, "/topic") || !strings.Contains(body, `"ntfy":true`) {
		t.Fatalf("GET shows %s", body)
	}
	if w := v.do("POST", "/api/v1/notify/test", `{"channel":"ntfy"}`, lan, nil); w.Code != 200 || len(pushes) != 1 || !strings.Contains(pushes[0], "bouncer") {
		t.Fatalf("test got %d %s, pushes %v", w.Code, w.Body, pushes)
	}
	if w := v.do("POST", "/api/v1/notify/test", `{"channel":"discord"}`, lan, nil); w.Code != 400 {
		t.Fatalf("unset discord got %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/notify/summary", `{"channel":"ntfy"}`, lan, nil); w.Code != 200 || len(pushes) != 2 || !strings.Contains(pushes[1], "bouncer: ") {
		t.Fatalf("summary got %d %s, pushes %v", w.Code, w.Body, pushes)
	}
	if w := v.do("POST", "/api/v1/notify/summary", `{"channel":"discord"}`, lan, nil); w.Code != 400 {
		t.Fatalf("unset discord summary got %d", w.Code)
	}
	v.do("PUT", "/api/v1/notify", `{"discordURL":""}`, lan, nil)
	if c := notify.Load(v.st); c.NtfyToken != "tk_secret" {
		t.Fatalf("config %+v", c)
	}
	v.do("PUT", "/api/v1/notify", `{"ntfyURL":"","ntfyToken":""}`, lan, nil)
	if c := notify.Load(v.st); c != (notify.Config{}) {
		t.Fatalf("not cleared %+v", c)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }
