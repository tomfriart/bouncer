package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bouncer/pangolin"
)

// The key is saved but never shown again; a save without a key keeps it;
// Test reads Pangolin now; an empty address disconnects.
func TestPangolinAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k.secret" {
			w.WriteHeader(401)
			return
		}
		var data any
		switch r.URL.Path {
		case "/v1/org/home/public-resources":
			data = map[string]any{"resources": []map[string]any{{"resourceId": 1, "name": "Docs", "fullDomain": "docs.example.com", "enabled": true}}, "pagination": map[string]any{"total": 1}}
		case "/v1/org/home/sites":
			data = map[string]any{"sites": []map[string]any{}, "pagination": map[string]any{"total": 0}}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	defer srv.Close()
	v := setup(t)
	if w := v.do("PUT", "/api/v1/pangolin", `{"url":"ftp://x","key":"k"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad url got %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/pangolin", `{"url":"`+srv.URL+`/v1","key":"k.secret","org":"home"}`, lan, nil); w.Code != 200 || strings.Contains(w.Body.String(), "k.secret") {
		t.Fatalf("save got %d %s", w.Code, w.Body)
	}
	var got struct {
		URL    string `json:"url"`
		Org    string `json:"org"`
		KeySet bool   `json:"keySet"`
		State  struct {
			Configured bool   `json:"configured"`
			Error      string `json:"error"`
			Snapshot   struct {
				Resources []struct{ Domain string } `json:"resources"`
			} `json:"snapshot"`
		} `json:"state"`
	}
	w := v.do("POST", "/api/v1/pangolin/test", `{}`, lan, nil)
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || !got.KeySet || got.Org != "home" || !got.State.Configured || got.State.Error != "" || len(got.State.Snapshot.Resources) != 1 ||
		strings.Contains(w.Body.String(), "k.secret") {
		t.Fatalf("test got %d %s", w.Code, w.Body)
	}
	// a save that leaves the key out keeps it
	v.do("PUT", "/api/v1/pangolin", `{"url":"`+srv.URL+`/v1","org":"home"}`, lan, nil)
	if c := pangolin.Load(v.st); c.Key != "k.secret" {
		t.Fatalf("key lost: %+v", c)
	}
	// disconnect
	if w := v.do("PUT", "/api/v1/pangolin", `{"url":"","key":"","org":""}`, lan, nil); w.Code != 200 {
		t.Fatalf("disconnect got %d %s", w.Code, w.Body)
	}
	if c := pangolin.Load(v.st); c != (pangolin.Config{}) {
		t.Fatalf("still %+v", c)
	}
}
