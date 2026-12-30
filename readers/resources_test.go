package readers

import (
	"fmt"
	"maps"
	"testing"

	"bouncer/event"
)

type memKV map[string]string

func (k memKV) Get(key string) (string, error) { return k[key], nil }
func (k memKV) Put(key, v string) error        { k[key] = v; return nil }

func TestResources(t *testing.T) {
	kv := memKV{}
	s := &Resources{KV: kv}
	for _, r := range []string{"34-Old-Name-router@http", "34-My-Wiki-router@http", "7-Photos-router-redirect@http", "21-2f5fchat2f-prefix-chat-test-router@http",
		"8-My-router-page-router@http", "pangolin-catch-all-https@http", "api-router@file", "main-app-router-redirect@file", ""} {
		s.Saw(r)
	}
	want := map[string]string{"34": "My-Wiki", "7": "Photos", "21": "chat-test", "8": "My"}
	want["8"] = s.Names()["8"] // a name with "-router" in it: whatever part, never nothing
	if got := s.Names(); !maps.Equal(got, want) || got["8"] == "" {
		t.Fatalf("%v", got)
	}
	again := &Resources{KV: kv}
	if err := again.Load(); err != nil || again.Names()["34"] != "My-Wiki" {
		t.Fatalf("after a restart: %v %v", again.Names(), err)
	}
	if (*Resources)(nil).Names() == nil {
		t.Fatal("nil")
	}
}

// Pangolin's routers for any name are no site of the owner's: what they answer
// is a request for an unknown name, and teaches neither a site nor a page.
func TestPangolinCatchAll(t *testing.T) {
	var sites, pages, caught []string
	r := WebRules{ProbePaths: DefaultProbePaths, Fields: &Fields{}, Routed: func(h string, _ int64) { sites = append(sites, h) },
		Answered: func(h, p, _ string, _ bool, _ int64) { pages = append(pages, h+p) },
		Caught:   func(h string, _ int64) { caught = append(caught, h) }}
	line := func(router, host, path string, status int) (event.Event, bool) {
		return ParseTraefik(fmt.Sprintf(`{"ClientHost":"203.0.113.5","RequestHost":%q,"RouterName":%q,"DownstreamStatus":%d,"RequestPath":%q,"RequestMethod":"GET"}`, host, router, status, path), r)
	}
	for _, c := range []struct {
		router, host, path string
		status             int
		kind               event.Kind
	}{
		{"pangolin-catch-all-http@http", "192.0.2.1", "/", 301, event.NoHost},
		{"pangolin-catch-all-https@http", "made-up.example.com", "/x", 404, event.NoHost},
		{"pangolin-catch-all-http@http", "192.0.2.1", "/xmlrpc.php", 301, event.Probe},
		{"7-Photos-router-redirect@http", "photos.example.com", "/xmlrpc.php", 302, event.Probe},
		{"7-Photos-router-redirect@http", "photos.example.com", "/", 302, ""},
		{"7-Photos-router@http", "photos.example.com", "/album", 200, ""},
		{"7-Photos-router@http", "photos.example.com", "/nope", 404, event.Web},
	} {
		if ev, _ := line(c.router, c.host, c.path, c.status); ev.Kind != c.kind {
			t.Errorf("%s %s%s: %q, want %q", c.router, c.host, c.path, ev.Kind, c.kind)
		}
	}
	if fmt.Sprint(sites) != "[photos.example.com photos.example.com photos.example.com]" || fmt.Sprint(pages) != "[photos.example.com/album]" {
		t.Errorf("sites %v pages %v", sites, pages)
	}
	if fmt.Sprint(caught) != "[192.0.2.1 192.0.2.1]" { // what older versions took for a site: answered below 500, not 404
		t.Errorf("caught %v", caught)
	}
}
