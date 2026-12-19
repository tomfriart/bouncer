package pangolin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// fake answers like Pangolin's Integration API: {"data": ..., "success": true}.
func fake(t *testing.T, legacy bool, orgs []string) *httptest.Server {
	t.Helper()
	ok := func(w http.ResponseWriter, data any) {
		json.NewEncoder(w).Encode(map[string]any{"data": data, "success": true, "error": false, "status": 200})
	}
	resources := []map[string]any{}
	for i := 1; i <= 23; i++ {
		resources = append(resources, map[string]any{"resourceId": i, "name": fmt.Sprintf("App %d", i),
			"fullDomain": fmt.Sprintf("app%d.example.com", i), "enabled": i != 2, "health": map[bool]string{true: "offline", false: "healthy"}[i == 3],
			"sites": []map[string]any{{"siteId": 1, "siteName": "home", "online": true}}})
	}
	resources = append(resources, map[string]any{"resourceId": 99, "name": "TCP", "fullDomain": nil, "enabled": true})
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k.secret" {
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]any{"data": nil, "success": false, "message": "Unauthorized", "status": 401})
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		size, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
		if page < 1 {
			page = 1
		}
		if size < 1 {
			size = 20
		}
		paged := func(key string, all []map[string]any) {
			lo, hi := min((page-1)*size, len(all)), min(page*size, len(all))
			ok(w, map[string]any{key: all[lo:hi], "pagination": map[string]any{"total": len(all), "page": page, "pageSize": size}})
		}
		switch p := strings.TrimPrefix(r.URL.Path, "/v1"); {
		case p == "/orgs":
			if orgs == nil {
				w.WriteHeader(403)
				return
			}
			var list []map[string]any
			for _, o := range orgs {
				list = append(list, map[string]any{"orgId": o, "name": o})
			}
			ok(w, map[string]any{"orgs": list})
		case p == "/org/home/public-resources" && !legacy, p == "/org/home/resources" && legacy:
			paged("resources", resources)
		case p == "/org/home/sites":
			paged("sites", []map[string]any{{"siteId": 1, "name": "home", "online": true}, {"siteId": 2, "name": "cabin", "online": false}})
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestFetch(t *testing.T) {
	pageSize = 10 // three pages of resources
	defer func() { pageSize = 100 }()
	for _, legacy := range []bool{false, true} {
		srv := fake(t, legacy, []string{"home"})
		c := Client{Config: Config{URL: srv.URL + "/v1/", Key: "k.secret"}}
		s, err := c.Fetch(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if s.Org != "home" || len(s.Resources) != 24 || len(s.Sites) != 2 {
			t.Fatalf("legacy %v: %+v", legacy, s)
		}
		r := s.Resources[1]
		if r.Name != "App 2" || r.Domain != "app2.example.com" || r.Enabled || len(r.Sites) != 1 || !r.Sites[0].Online {
			t.Fatalf("resource %+v", r)
		}
		if got := s.Domains(); len(got) != 23 || got[0] != "app1.example.com" {
			t.Fatalf("domains %q", got)
		}
		if p := s.Problems(); len(p) != 2 || !strings.Contains(p[0], "cabin") || !strings.Contains(p[1], "App 3 (app3.example.com)") {
			t.Fatalf("problems %q", p)
		}
	}
}

func TestFetchOrg(t *testing.T) {
	// a key that may not list orgs needs the org named
	srv := fake(t, false, nil)
	c := Client{Config: Config{URL: srv.URL + "/v1", Key: "k.secret"}}
	if _, err := c.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "organization") {
		t.Fatalf("err %v", err)
	}
	c.Config.Org = "home"
	if s, err := c.Fetch(context.Background()); err != nil || len(s.Resources) != 24 {
		t.Fatalf("%v %+v", err, s)
	}
	// several orgs: name one
	srv = fake(t, false, []string{"home", "work"})
	c = Client{Config: Config{URL: srv.URL + "/v1", Key: "k.secret"}}
	if _, err := c.Fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "home, work") {
		t.Fatalf("err %v", err)
	}
}

func TestFetchBadKey(t *testing.T) {
	srv := fake(t, false, []string{"home"})
	c := Client{Config: Config{URL: srv.URL + "/v1", Key: "wrong", Org: "home"}}
	_, err := c.Fetch(context.Background())
	if err == nil || !strings.Contains(err.Error(), "key") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("err %v", err)
	}
}

func TestValidate(t *testing.T) {
	for _, c := range []Config{{URL: "ftp://x/v1", Key: "k"}, {URL: "http:///v1", Key: "k"}, {URL: "http://x/v1"}, {URL: "http://x/v1", Key: "k", Org: "a b"}} {
		if c.Validate() == nil {
			t.Errorf("%+v passed", c)
		}
	}
	for _, c := range []Config{{}, {URL: "http://127.0.0.1:3003/v1", Key: "k"}, {URL: "https://api.example.com/v1", Key: "k", Org: "my-org_1"}} {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
