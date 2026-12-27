package engine

import (
	"fmt"
	"testing"

	"bouncer/event"
)

// A viewer whose site answers most of their requests isn't banned for the
// 404s in between; the same refusals alone still ban.
func TestEngineKeepsBusyUsers(t *testing.T) {
	v := setup(t, false)
	v.e.Served = &Served{Now: func() int64 { return v.now }}
	v.e.Hosting = func(string) bool { return true } // a bot sign: with none either way, refusals go to review
	v.src.name = "traefik"
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		for i := 0; i < 40; i++ {
			v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(40-i)*10, Kind: event.Web, IP: ip, Detail: fmt.Sprintf("404 /media/providers/p%d", i), Source: "traefik"})
		}
	}
	for i := 0; i < 200; i++ {
		v.e.Served.Saw("203.0.113.5", "/library", v.now-int64(i))
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Fatalf("viewer banned: %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || b.Rule != "web" {
		t.Fatalf("scanner not banned: %+v", b)
	}
}

// A page a site answered before and refuses now (a login that ended) counts
// for nothing there; another site's refusals of the same pages do.
func TestServedPagesDontCount(t *testing.T) {
	v := setup(t, false)
	v.e.Paths = &Paths{}
	v.e.Hosting = func(string) bool { return true }
	v.src.name = "traefik"
	for i := 0; i < 40; i++ {
		page := fmt.Sprintf("/items/a%d", i)
		v.e.Paths.Saw("app.example.com", page, "198.51.100.1", false, v.now-600)
		for ip, host := range map[string]string{"203.0.113.5": "app.example.com", "203.0.113.6": "chat.example.com"} {
			v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(40-i)*10, Kind: event.Web, IP: ip, Detail: "403 " + page, Source: "traefik", Host: host, Page: page})
		}
	}
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Errorf("banned for pages the site has: %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || b.Rule != "web" {
		t.Errorf("another site's pages: %+v", b)
	}
}
