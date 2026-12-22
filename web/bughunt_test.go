package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"bouncer/ctlog"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/store"
)

// bouncer weighs and bans IPv6 by its /64: Activity says so at every address in it.
func TestActivityResultIPv6(t *testing.T) {
	v := setup(t)
	if _, err := v.st.AddEvents("traefik", "", []event.Event{{Time: now() - 5, Kind: event.Web, IP: "2001:db8::25", Detail: "404 /x", Page: "/x", Source: "traefik"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.st.AddReview(store.Review{Network: "2001:db8::/64", Created: now(), Rule: "web", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"", "&result=review"} {
		var p pageResp[activityRow]
		v.get(t, "/api/v1/activity?offset=0"+q, &p)
		if len(p.Items) != 1 || p.Items[0].Result != "review" {
			t.Errorf("%q: %+v", q, p.Items)
		}
	}
}

// The page of an IPv6 address shows the record and history of its /64, and the
// range its button bans: the /48.
func TestAddressIPv6Network(t *testing.T) {
	v := setup(t)
	for _, n := range []string{"2001:db8::/64", "2001:db8:0:1::/64", "2001:db8:1::/64"} {
		if err := v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "ssh", Reason: "r", Created: now(), Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	var a struct {
		Range struct {
			Network      string
			Banned, Need int
		}
	}
	v.get(t, "/api/v1/address?network=2001:db8:0:2::25", &a)
	if a.Range.Network != "2001:db8::/48" || a.Range.Banned != 2 || a.Range.Need != 0 {
		t.Fatalf("%+v", a.Range)
	}
}

// From Off straight to Watch: never a moment of enforcing.
func TestOffToWatchNeverEnforces(t *testing.T) {
	v := setup(t)
	put := func(mode string) {
		t.Helper()
		if w := v.do("PUT", "/api/v1/modes", `{"scope":"all","mode":"`+mode+`"}`, lan, nil); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	put("enforce")
	put("off")
	v.eng.Lists = nil
	seen := []bool{}
	watch := &watchRunner{fakeRunner: v.fw, on: func() {
		s, _ := v.st.Settings()
		seen = append(seen, s.DryRun)
	}}
	v.eng.Table.R = watch
	put("watch")
	if len(seen) == 0 {
		t.Fatal("no table written")
	}
	for i, dry := range seen {
		if !dry {
			t.Errorf("write %d: bouncer was enforcing", i+1)
		}
	}
}

type watchRunner struct {
	*fakeRunner
	on func()
}

func (w *watchRunner) Apply(s string) error { w.on(); return w.fakeRunner.Apply(s) }

// The switches of a found service don't turn bouncer's name for it into yours:
// a forward that goes elsewhere later says so.
func TestSwitchKeepsAutomaticName(t *testing.T) {
	v := setup(t)
	nat := func(to string) {
		v.fw.nat = [][]byte{[]byte(`{"nftables":[{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":2525}},{"dnat":{"addr":"` + to + `","port":25}}]}}]}`)}
		v.eng.Detect(context.Background())
	}
	type svc struct {
		ID, Name string
		Country  bool
		Lists    bool
	}
	list := func() svc {
		t.Helper()
		var l struct{ Services []svc }
		v.get(t, "/api/v1/services", &l)
		if len(l.Services) != 1 {
			t.Fatalf("%+v", l)
		}
		return l.Services[0]
	}
	nat("10.20.30.5")
	s := list()
	if s.Name != "Forwarded to 10.20.30.5" {
		t.Fatalf("%+v", s)
	}
	body, _ := json.Marshal(map[string]any{"id": s.ID, "name": s.Name, "country": false, "lists": s.Lists})
	if w := v.do("PUT", "/api/v1/services", string(body), lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	nat("10.20.30.6")
	if s := list(); s.Name != "Forwarded to 10.20.30.6" || s.Country {
		t.Fatalf("%+v", s)
	}
}

// Other ports for a service on Watch: it stays on Watch.
func TestNewPortsKeepTheMode(t *testing.T) {
	v := setup(t)
	for _, mode := range []string{"watch", "off"} {
		w := v.do("POST", "/api/v1/services", `{"name":"`+mode+`","ports":"2525/tcp","country":true,"lists":true}`, lan, nil)
		var r struct{ Service struct{ ID string } }
		json.Unmarshal(w.Body.Bytes(), &r)
		v.do("PUT", "/api/v1/modes", `{"scope":"port:2525/tcp","mode":"`+mode+`"}`, lan, nil)
		if w := v.do("PUT", "/api/v1/services", `{"id":"`+r.Service.ID+`","name":"`+mode+`","ports":"2626/tcp","country":true,"lists":true}`, lan, nil); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		ms, _ := v.st.Modes()
		if got := ms["port:2626/tcp"].Mode; got != mode {
			t.Errorf("the new port of a service on %s: %q", mode, got)
		}
		v.do("DELETE", "/api/v1/services?id="+r.Service.ID, "", lan, nil)
	}
}

type noNames struct{}

func (noNames) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("[]"))}, nil
}

// Looking for trap names while your home name changes (go test -race).
func TestTrapNamesWhileHomeChanges(t *testing.T) {
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Sync: true, CTLog: &ctlog.Client{HTTP: &http.Client{Transport: noNames{}}}}
	})
	s, _ := v.st.Settings()
	s.OwnDomains = []string{"example.com"}
	v.st.SaveSettings(s)
	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 50 {
			v.eng.Home.SetNames([]string{"home.example.net", strings.Repeat("a", i+1) + ".example.net"})
			v.eng.Home.Refresh(context.Background())
		}
	})
	for range 20 {
		v.do("POST", "/api/v1/traps/suggest", `{}`, lan, nil)
	}
	wg.Wait()
}
