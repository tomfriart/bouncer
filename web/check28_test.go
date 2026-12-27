package web

import (
	"encoding/json"
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

// What the big check of 0.28.3 found on the page's side.

// An entry that matches everyone's requests, or protects everyone, is refused
// with what is wrong. One saved before stays: it must not block other changes.
func TestSettingsRefuseEveryone(t *testing.T) {
	v := setup(t)
	t.Cleanup(func() { detect.SetExtraProtected(nil) })
	put := func(field string, entry any) (int, string) {
		old, _ := v.st.Settings()
		b, _ := json.Marshal(old)
		var m map[string]any
		json.Unmarshal(b, &m)
		list, _ := m[field].([]any)
		body, _ := json.Marshal(map[string]any{field: append(list, entry)})
		w := v.do("PUT", "/api/v1/settings", string(body), lan, nil)
		return w.Code, w.Body.String()
	}
	for _, c := range []struct {
		field string
		entry any
	}{
		{"probePaths", "/"}, {"probePaths", "*"}, {"probePaths", "*.js"}, {"probePaths", "a"}, {"probePaths", "/assets"}, {"probePaths", "/index"}, {"probePaths", "*/"},
		{"exploits", "/"}, {"exploits", "a"}, {"exploits", "="}, {"exploits", " z "}, {"exploits", "index"},
		{"agents", "Mozilla"}, {"agents", "o"}, {"agents", "Chrome/"}, {"agents", "Safari"}, {"agents", "android"}, {"agents", "Let's Encrypt"},
		{"webIgnore", "/"},
		{"webCodes", 200}, {"webCodes", 304},
		{"protect", "0.0.0.0/0"}, {"protect", "::/0"}, {"protect", "128.0.0.0/1"}, {"protect", "2000::/3"},
	} {
		code, body := put(c.field, c.entry)
		if code != 400 {
			t.Errorf("%s %v: %d", c.field, c.entry, code)
		} else if s, ok := c.entry.(string); ok && !strings.Contains(body, strings.TrimSpace(s)) {
			t.Errorf("%s %v: the answer doesn't name it: %s", c.field, c.entry, body)
		}
	}
	for _, c := range []struct {
		field string
		entry any
	}{
		{"probePaths", "/setup.cgi"}, {"probePaths", "/admin"}, {"probePaths", "*.war"}, {"probePaths", "hudson"}, {"exploits", "sleep("}, {"exploits", "%00"},
		{"agents", "curl/"}, {"agents", "Go-http-client"}, {"agents", "bytespider"}, {"webIgnore", "/share/"}, {"webCodes", 410}, {"webCodes", 500},
		{"protect", "198.51.0.0/16"}, {"protect", "12.0.0.0/8"}, {"protect", "2001:db8::/32"}, {"protect", "home.example.org"},
	} {
		if code, body := put(c.field, c.entry); code != 200 {
			t.Errorf("%s %v: %d %s", c.field, c.entry, code, body)
		}
	}
	st, _ := v.st.Settings()
	st.ProbePaths, st.Agents, st.WebCodes, st.Protect = append(st.ProbePaths, "/"), append(st.Agents, "Mozilla"), append(st.WebCodes, 302), append(st.Protect, "0.0.0.0/1")
	if err := v.st.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	if code, body := put("probePaths", "/cgi-mod/"); code != 200 {
		t.Errorf("an entry from before blocks the rest: %d %s", code, body)
	}
}

// The settings a new install starts with pass, and so does what is suggested.
func TestDefaultsAreNotEveryone(t *testing.T) {
	if err := tooBroad(store.Settings{}, detect.DefaultSettings); err != nil {
		t.Error(err)
	}
}

// One IPv6 address banned by hand is its /64, as with the rules: a household
// has the whole of it, and takes the next address.
func TestBanIPv6Household(t *testing.T) {
	v := setup(t)
	for _, c := range []struct{ give, want string }{{"2001:db8:77:1::5", "2001:db8:77:1::/64"}, {"2001:db8:78:1::5/128", "2001:db8:78:1::/64"},
		{"2001:db8:79::/56", "2001:db8:79::/56"}, {"203.0.113.5", "203.0.113.5/32"}} {
		w := v.do("POST", "/api/v1/bans", `{"network":"`+c.give+`"}`, lan, nil)
		var r struct{ Ban store.Ban }
		json.Unmarshal(w.Body.Bytes(), &r)
		if w.Code != 201 || r.Ban.Network != c.want {
			t.Errorf("%s: %d %q %s, want %s", c.give, w.Code, r.Ban.Network, w.Body, c.want)
		}
	}
	if w := v.do("PUT", "/api/v1/bans", `{"network":"2001:db8:77:1::5","note":"n"}`, lan, nil); w.Code != 200 {
		t.Errorf("changing it by the address: %d %s", w.Code, w.Body)
	}
	if w := v.do("DELETE", "/api/v1/bans?network=2001:db8:77:1::5", "", lan, nil); w.Code != 200 {
		t.Errorf("lifting it by the address: %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("2001:db8:77:1::/64"); b == nil || b.Active {
		t.Errorf("still banned: %+v", b)
	}
	// one banned alone before 0.28.4 is lifted as it is
	if err := v.st.PutBan(&store.Ban{Network: "2001:db8:80:1::5/128", Source: "manual", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	if w := v.do("DELETE", "/api/v1/bans?network=2001:db8:80:1::5", "", lan, nil); w.Code != 200 {
		t.Errorf("an old one: %d %s", w.Code, w.Body)
	}
	p := planImport([]banEntry{{Network: "2001:db8:81:1::5"}, {Network: "2001:db8:81:1::6/128"}}, "a.csv", nil, nil, now())
	if len(p.puts) != 1 || p.puts[0].Network != "2001:db8:81:1::/64" {
		t.Errorf("import: %d bans, %+v, skipped %+v", len(p.puts), p.puts, p.skips)
	}
}

// The page of a range says who runs it, as the ban list does.
func TestAddressRangeHosting(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(ip string) bool {
		return strings.HasPrefix(ip, "198.51.100.") || strings.HasPrefix(ip, "2001:db8:5:")
	}
	for n, want := range map[string]bool{"198.51.100.0/24": true, "198.51.100.7": true, "2001:db8:5:1::/64": true, "203.0.113.0/24": false} {
		var a struct{ Hosting bool }
		v.get(t, "/api/v1/address?network="+n, &a)
		if a.Hosting != want {
			t.Errorf("%s: hosting %v", n, a.Hosting)
		}
	}
}

// Enforce bans who was listed meanwhile before it answers, not half a minute later.
func TestEnforceBansAtOnce(t *testing.T) {
	for _, scope := range []string{"all", "rule:probe"} {
		v := setup(t)
		mode := func(m string) (r struct {
			Ok     bool
			Banned int
		}) {
			t.Helper()
			w := v.do("PUT", "/api/v1/modes", `{"scope":"`+scope+`","mode":"`+m+`"}`, lan, nil)
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || !r.Ok {
				t.Fatalf("%d %s", w.Code, w.Body)
			}
			return r
		}
		if w := v.do("PUT", "/api/v1/modes", `{"scope":"all","mode":"enforce"}`, lan, nil); w.Code != 200 { // a new install watches
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		mode("watch")
		if _, err := v.st.AddEvents("traefik", "", []event.Event{{Time: now() - 5, Kind: event.Probe, IP: "203.0.113.5", Detail: "/.env", Page: "/.env", Source: "traefik"}}); err != nil {
			t.Fatal(err)
		}
		if r := mode("watch"); r.Banned != 0 {
			t.Errorf("%s: Watch banned %d", scope, r.Banned)
		}
		if r := mode("enforce"); r.Banned != 1 {
			t.Errorf("%s: banned %d", scope, r.Banned)
		}
		if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b == nil || !b.Active {
			t.Errorf("%s: not banned yet", scope)
		}
		if !strings.Contains(strings.Join(v.fw.scripts, "\n"), "203.0.113.5") {
			t.Errorf("%s: not in the firewall yet", scope)
		}
	}
}

// An address of a network many people browse through says so, wherever it shows.
func TestSharedNetworkShows(t *testing.T) {
	v := setup(t)
	v.eng.Shared = func(ip string) bool { return strings.HasPrefix(ip, "203.0.113.") }
	for _, n := range []string{"203.0.113.5/32", "198.51.100.5/32"} {
		if err := v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Created: now(), Active: true, Strikes: 1}); err != nil {
			t.Fatal(err)
		}
		want := strings.HasPrefix(n, "203.")
		var a struct{ Shared bool }
		if v.get(t, "/api/v1/address?network="+n, &a); a.Shared != want {
			t.Errorf("%s, address: %v", n, a.Shared)
		}
		var p struct {
			Items []struct{ Shared, Hosting bool }
		}
		if v.get(t, "/api/v1/bans?offset=0&limit=10&q="+n, &p); len(p.Items) != 1 || p.Items[0].Shared != want || p.Items[0].Hosting {
			t.Errorf("%s, bans: %+v", n, p.Items)
		}
		if c := (&Server{eng: v.eng, st: v.st}).reviewCard(store.Review{Network: n}); c.Shared != want {
			t.Errorf("%s, review: %v", n, c.Shared)
		}
	}
}

// Only a hoster's /24 is ever banned by its addresses, so only there the page
// counts towards it.
func TestRangeCountOnlyAtHosters(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	for n, want := range map[string]int{"198.51.100.7": 5, "203.0.113.7": 0} {
		var a struct{ Range struct{ Need int } }
		if v.get(t, "/api/v1/address?network="+n, &a); a.Range.Need != want {
			t.Errorf("%s: %d addresses for a range ban, want %d", n, a.Range.Need, want)
		}
	}
}
