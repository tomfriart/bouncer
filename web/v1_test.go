package web

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/services"
	"bouncer/spf"
	"bouncer/store"
)

func natJSON(dest string, ports ...int) []byte {
	var rules []string
	for _, p := range ports {
		rules = append(rules, fmt.Sprintf(`{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"dnat":{"addr":%q}}]}}`, p, dest))
	}
	return []byte(`{"nftables":[` + strings.Join(rules, ",") + `]}`)
}

func TestInfo(t *testing.T) {
	v := setup(t)
	var got map[string]any
	v.get(t, "/api/v1/info", &got)
	if got["version"] != "1.2.3" || got["api"] != float64(1) {
		t.Fatalf("got %v", got)
	}
}

func TestTokenAllowsNoOrigin(t *testing.T) {
	v := setupT(t, nil, "s3cret")
	w := v.do("POST", "/api/v1/allow", `{"network":"203.0.113.9"}`, lan, map[string]string{"Origin": "", "Authorization": "Bearer s3cret"})
	if w.Code != 201 && w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	// without the header, the page rule still applies
	if w := v.do("POST", "/api/v1/allow", `{"network":"203.0.113.10"}`, lan, map[string]string{"Origin": ""}); w.Code != 403 {
		t.Fatalf("no token, no origin: %d", w.Code)
	}
}

func TestTokenWrong(t *testing.T) {
	v := setupT(t, nil, "s3cret")
	for _, h := range []string{"Bearer wrong", "Bearer ", "s3cret", "Basic czNjcmV0"} {
		w := v.do("GET", "/api/v1/info", "", lan, map[string]string{"Authorization": h})
		if w.Code != 401 || errMsg(w) != "wrong or missing API token" {
			t.Errorf("%q: %d %s", h, w.Code, w.Body)
		}
	}
}

func TestTokenNotConfigured(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/v1/info", "", lan, map[string]string{"Authorization": "Bearer "}); w.Code != 401 {
		t.Fatalf("got %d", w.Code)
	}
	if w := v.do("GET", "/api/v1/info", "", lan, map[string]string{"Authorization": "Bearer anything"}); w.Code != 401 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestTokenStillNeedsAllowNet(t *testing.T) {
	v := setupT(t, nil, "s3cret")
	if w := v.do("GET", "/api/v1/info", "", "203.0.113.50:4000", map[string]string{"Authorization": "Bearer s3cret"}); w.Code != 403 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestActivityAfter(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for i := 0; i < 4; i++ {
		evs = append(evs, event.Event{Time: now() - int64(10-i), Kind: event.SSH, IP: "203.0.113.5", Source: "sshd"})
	}
	v.st.AddEvents("sshd", "", evs)
	var got struct {
		Events []struct {
			ID int64 `json:"id"`
		} `json:"events"`
	}
	v.get(t, "/api/v1/activity", &got)
	first := got.Events[len(got.Events)-1].ID
	v.get(t, fmt.Sprintf("/api/v1/activity?after=%d&limit=2", first), &got)
	if len(got.Events) != 2 || got.Events[0].ID != first+1 || got.Events[1].ID != first+2 {
		t.Fatalf("got %+v", got.Events)
	}
	if w := v.do("GET", "/api/v1/activity?after=x", "", lan, nil); w.Code != 400 {
		t.Fatalf("bad after: %d", w.Code)
	}
}

type svcList struct {
	Services []services.Service `json:"services"`
	New      []string           `json:"new"`
	Error    string             `json:"error"`
}

func find(l svcList, id string) *services.Service {
	for i := range l.Services {
		if l.Services[i].ID == id {
			return &l.Services[i]
		}
	}
	return nil
}

func TestServicesList(t *testing.T) {
	v := setup(t)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25, 587)}
	v.eng.Detect(t.Context())
	var got svcList
	v.get(t, "/api/v1/services", &got)
	s := find(got, "fwd:10.9.0.2")
	if s == nil || s.Name != "Forwarded to 10.9.0.2" || len(s.Ports) != 2 || strings.Join(got.New, ",") != "25/tcp,587/tcp" {
		t.Fatalf("got %+v", got)
	}
}

func TestManualServiceCRUD(t *testing.T) {
	v := setup(t)
	if w := v.do("POST", "/api/v1/services", `{"name":"Mail","ports":"25/tcp, 587/tcp","country":false,"lists":true}`, lan, nil); w.Code != 201 {
		t.Fatalf("post %d %s", w.Code, w.Body)
	}
	for _, bad := range []string{`{"name":"","ports":"25/tcp"}`, `{"name":"x","ports":""}`, `{"name":"x","ports":"25"}`} {
		if w := v.do("POST", "/api/v1/services", bad, lan, nil); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	var got svcList
	v.get(t, "/api/v1/services", &got)
	if len(got.Services) != 1 || got.Services[0].Source != "manual" || got.Services[0].Country {
		t.Fatalf("got %+v", got)
	}
	id := got.Services[0].ID
	if w := v.do("PUT", "/api/v1/services", `{"id":"`+id+`","name":"Mail server","ports":"25/tcp","country":true,"lists":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("put %d %s", w.Code, w.Body)
	}
	v.get(t, "/api/v1/services", &got)
	if s := got.Services[0]; s.Name != "Mail server" || !s.Country || len(s.Ports) != 1 {
		t.Fatalf("after put %+v", s)
	}
	if !strings.Contains(v.fw.last(), "open_tcp") || !strings.Contains(setLine(v.fw.last(), "open_tcp"), "25") {
		t.Fatalf("table not written with the service: %s", setLine(v.fw.last(), "open_tcp"))
	}
	if w := v.do("DELETE", "/api/v1/services?id="+id, "", lan, nil); w.Code != 200 {
		t.Fatalf("delete %d", w.Code)
	}
	v.get(t, "/api/v1/services", &got)
	if len(got.Services) != 0 {
		t.Fatalf("after delete %+v", got)
	}
	if w := v.do("PUT", "/api/v1/services", `{"id":"manual:999","name":"x"}`, lan, nil); w.Code != 404 {
		t.Fatalf("unknown id %d", w.Code)
	}
}

func setLine(script, name string) string {
	for _, l := range strings.Split(script, "\n") {
		if strings.Contains(l, "set "+name+" ") {
			return l
		}
	}
	return ""
}

func TestFoundServiceCantBeDeleted(t *testing.T) {
	v := setup(t)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.eng.Detect(t.Context())
	w := v.do("DELETE", "/api/v1/services?id=fwd:10.9.0.2", "", lan, nil)
	if w.Code != 400 || errMsg(w) != "found services can't be removed; remove the forward instead" {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestAnswerNewPorts(t *testing.T) {
	v := setup(t)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25, 587)}
	v.eng.Detect(t.Context())
	if w := v.do("POST", "/api/v1/services/answer", `{"ports":["25/tcp","587/tcp"],"exempt":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	var got svcList
	v.get(t, "/api/v1/services", &got)
	if len(got.New) != 0 {
		t.Fatalf("still new: %v", got.New)
	}
	if s := find(got, "fwd:10.9.0.2"); s == nil || s.Country || !s.Lists {
		t.Fatalf("service %+v", s)
	}
	if !strings.Contains(setLine(v.fw.last(), "cx_tcp"), "25, 587") {
		t.Fatalf("cx_tcp %q", setLine(v.fw.last(), "cx_tcp"))
	}
	if w := v.do("POST", "/api/v1/services/answer", `{"ports":["x"],"exempt":true}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad port %d", w.Code)
	}
}

func TestRenameFoundService(t *testing.T) {
	v := setup(t)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.eng.Detect(t.Context())
	if w := v.do("PUT", "/api/v1/services", `{"id":"fwd:10.9.0.2","name":"Mail","country":false,"lists":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	v.fw.nat = [][]byte{natJSON("10.9.0.3", 25)}
	v.eng.Detect(t.Context())
	var got svcList
	v.get(t, "/api/v1/services", &got)
	if s := find(got, "fwd:10.9.0.3"); s == nil || s.Name != "Mail" || s.Country {
		t.Fatalf("got %+v", got.Services)
	}
}

func TestStatsSuggest(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for i := 0; i < 25; i++ {
		evs = append(evs, event.Event{Time: now() - 60, Kind: event.Scan, IP: fmt.Sprintf("203.0.113.%d", i+1), Detail: "tcp/8443", Source: "nflog"})
		if i < 10 {
			evs = append(evs, event.Event{Time: now() - 60, Kind: event.Scan, IP: fmt.Sprintf("198.51.100.%d", i+1), Detail: "tcp/9999", Source: "nflog"})
		}
	}
	v.st.AddEvents("nflog", "", evs)
	var got struct {
		Suggest []struct {
			Port      string `json:"port"`
			Addresses int    `json:"addresses"`
		} `json:"suggest"`
	}
	v.get(t, "/api/v1/stats", &got)
	if len(got.Suggest) != 1 || got.Suggest[0].Port != "8443/tcp" || got.Suggest[0].Addresses != 25 {
		t.Fatalf("got %+v", got.Suggest)
	}
	// a port that is a service now is not suggested
	sv := services.Service{Name: "x", Ports: []services.Port{{Proto: "tcp", From: 8443, To: 8443}}, Country: true, Lists: true}
	v.st.PutService(&sv)
	v.get(t, "/api/v1/stats", &got)
	if len(got.Suggest) != 0 {
		t.Fatalf("service suggested: %+v", got.Suggest)
	}
}

func putSettings(v *env, mod func(m map[string]any)) (int, string) {
	st, _ := v.st.Settings()
	b, _ := json.Marshal(st)
	var m map[string]any
	json.Unmarshal(b, &m)
	mod(m)
	b, _ = json.Marshal(m)
	w := v.do("PUT", "/api/v1/settings", string(b), lan, nil)
	return w.Code, errMsg(w)
}

func TestSettingsMinimums(t *testing.T) {
	v := setup(t)
	if code, _ := putSettings(v, func(m map[string]any) { m["ssh"] = map[string]int{"count": 1, "minutes": 10} }); code != 400 {
		t.Fatalf("ssh 1: %d", code)
	}
	if code, msg := putSettings(v, func(m map[string]any) { m["trap"] = map[string]int{"count": 1, "minutes": 60} }); code != 200 {
		t.Fatalf("trap 1: %d %s", code, msg)
	}
}

func TestSettingsBadTrapPort(t *testing.T) {
	v := setup(t)
	if code, msg := putSettings(v, func(m map[string]any) { m["trapPorts"] = []string{"23"} }); code != 400 || !strings.Contains(msg, "trap ports") {
		t.Fatalf("got %d %q", code, msg)
	}
}

func TestSettingsOtherChecks(t *testing.T) {
	v := setup(t)
	for name, mod := range map[string]func(m map[string]any){
		"codes":   func(m map[string]any) { m["webCodes"] = []int{99} },
		"nocodes": func(m map[string]any) { m["webCodes"] = []int{} },
		"rate":    func(m map[string]any) { m["scanRate"] = 0 },
		"burst":   func(m map[string]any) { m["scanRate"], m["scanBurst"] = 30, 10 },
		"protect": func(m map[string]any) { m["protect"] = []string{"not a host"} },
		"agents":  func(m map[string]any) { m["agents"] = []string{strings.Repeat("a", 201)} },
	} {
		if code, _ := putSettings(v, mod); code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestSettingsCountryUnknown(t *testing.T) {
	v := setup(t)
	if code, _ := putSettings(v, func(m map[string]any) { m["countries"] = []string{"Netherlands"} }); code != 400 {
		t.Fatalf("got %d", code)
	}
	if code, msg := putSettings(v, func(m map[string]any) { m["countries"] = []string{"nl"} }); code != 200 {
		t.Fatalf("nl: %d %s", code, msg)
	}
	st, _ := v.st.Settings()
	if len(st.Countries) != 1 || st.Countries[0] != "NL" {
		t.Fatalf("stored %v", st.Countries)
	}
}

func TestSettingsProtectApplied(t *testing.T) {
	v := setup(t)
	t.Cleanup(func() { v.eng.SettingsChanged(t.Context(), store.DefaultSettings()) })
	if code, msg := putSettings(v, func(m map[string]any) { m["protect"] = []string{"198.51.100.4"} }); code != 200 {
		t.Fatalf("got %d %s", code, msg)
	}
	if w := v.do("POST", "/api/v1/bans", `{"network":"198.51.100.4"}`, lan, nil); w.Code != 400 {
		t.Fatalf("protected address banned: %d", w.Code)
	}
}

func TestSummaryCountryAndAgent(t *testing.T) {
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{TraefikNoAgent: func() bool { return true }}
	})
	var got struct {
		Dropped        map[string]uint64 `json:"dropped"`
		TraefikNoAgent bool              `json:"traefikNoAgent"`
	}
	v.get(t, "/api/v1/summary", &got)
	if _, ok := got.Dropped["country"]; !ok || !got.TraefikNoAgent {
		t.Fatalf("got %+v", got)
	}
}

func TestCountriesEmptyWithoutDB(t *testing.T) {
	v := setup(t)
	var got []map[string]string
	v.get(t, "/api/v1/countries", &got)
	if got == nil || len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

// The page shows where each protected network comes from: the container's
// PROTECT setting can't be changed on the page, the page's own entries can.
func TestAllowNamesProtectSource(t *testing.T) {
	v := setup(t)
	detect.SetProtected([]string{"198.51.100.0/24"})
	detect.SetExtraProtected([]string{"203.0.113.0/24"})
	t.Cleanup(func() { detect.SetProtected(nil); detect.SetExtraProtected(nil) })
	var r struct {
		Protected []struct{ Network, Why string }
	}
	v.get(t, "/api/v1/allow", &r)
	why := map[string]string{}
	for _, p := range r.Protected {
		why[p.Network] = p.Why
	}
	if why["198.51.100.0/24"] != "the PROTECT setting" || why["203.0.113.0/24"] != "protected on the page" {
		t.Fatalf("got %v", why)
	}
}

func TestSettingsCountryMode(t *testing.T) {
	v := setup(t)
	st, _ := v.st.Settings()
	if st.CountryMode != "block" {
		t.Fatalf("default %q", st.CountryMode)
	}
	if code, _ := putSettings(v, func(m map[string]any) { m["countryMode"] = "deny" }); code != 400 {
		t.Fatalf("bad mode: %d", code)
	}
	if code, msg := putSettings(v, func(m map[string]any) { m["countryMode"] = "allow" }); code != 200 {
		t.Fatalf("allow: %d %s", code, msg)
	}
	if st, _ := v.st.Settings(); st.CountryMode != "allow" {
		t.Fatalf("stored %q", st.CountryMode)
	}
}

func TestHomeCountryAffected(t *testing.T) {
	for _, c := range []struct {
		home, chosen []string
		allow        bool
		want         string
	}{
		{[]string{"BE"}, []string{"BE", "NL"}, false, "BE"}, // blocking home's country
		{[]string{"BE"}, []string{"NL"}, false, ""},
		{[]string{"BE"}, []string{"NL"}, true, "BE"}, // allowing only others
		{[]string{"BE"}, []string{"BE"}, true, ""},
		{[]string{"BE"}, nil, true, ""},          // no countries: no rule
		{[]string{""}, []string{"NL"}, true, ""}, // unknown country
	} {
		if got := homeAffected(c.home, c.chosen, c.allow); got != c.want {
			t.Errorf("%v %v allow=%v: got %q want %q", c.home, c.chosen, c.allow, got, c.want)
		}
	}
}

func TestServicesRead(t *testing.T) {
	v := setup(t)
	v.fw.nat = [][]byte{[]byte(`{"nftables":[{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},{"dnat":{"addr":"10.9.0.2"}}]}},{"rule":{"family":"ip","table":"nat","chain":"POSTROUTING","expr":[]}}]}`)}
	v.eng.Detect(context.Background())
	var got struct {
		Read struct {
			Listed                         bool
			NATRules, Forwarded, Listening int
			Checked                        int64
		}
	}
	v.get(t, "/api/v1/services", &got)
	if r := got.Read; !r.Listed || r.NATRules != 2 || r.Forwarded != 1 || r.Checked == 0 {
		t.Fatalf("read %+v", r)
	}
}

func TestPowerAPI(t *testing.T) {
	v := setup(t)
	if w := v.do("POST", "/api/v1/power", `{"on":false}`, lan, nil); w.Code != 200 {
		t.Fatalf("off: %d %s", w.Code, w.Body)
	}
	var s struct{ Off bool }
	v.get(t, "/api/v1/summary", &s)
	if !s.Off || v.fw.deleted == 0 {
		t.Fatalf("summary off=%v deleted=%d", s.Off, v.fw.deleted)
	}
	if w := v.do("POST", "/api/v1/power", `{"on":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("on: %d", w.Code)
	}
	v.get(t, "/api/v1/summary", &s)
	if s.Off {
		t.Fatal("still off")
	}
}

func TestSettingsOwnDomains(t *testing.T) {
	v := setup(t)
	if code, _ := putSettings(v, func(m map[string]any) { m["ownDomains"] = []string{"not a domain"} }); code != 400 {
		t.Fatalf("bad domain: %d", code)
	}
	if code, msg := putSettings(v, func(m map[string]any) {
		m["ownDomains"] = []string{" Example.COM. ", "example.org"}
		m["nohostOwn"] = map[string]int{"count": 10, "minutes": 10}
	}); code != 200 {
		t.Fatalf("good: %d %s", code, msg)
	}
	st, _ := v.st.Settings()
	if strings.Join(st.OwnDomains, ",") != "example.com,example.org" || st.NoHostOwn.Count != 10 {
		t.Fatalf("stored %v %+v", st.OwnDomains, st.NoHostOwn)
	}
}

// A host name in the allowlist is looked up like the home name and shown with
// its address; removing it stops protecting it.
func TestAllowHostName(t *testing.T) {
	v := setup(t)
	if w := v.do("POST", "/api/v1/allow", `{"network":"Friend.Example.org","note":"a friend"}`, lan, nil); w.Code >= 300 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if w := v.do("POST", "/api/v1/allow", `{"network":"not a host!"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad name: %d", w.Code)
	}
	var got struct {
		List []struct {
			Network string
			Addrs   []string
			Checked int64
		}
	}
	v.get(t, "/api/v1/allow", &got)
	var found bool
	for _, e := range got.List {
		if e.Network == "friend.example.org" {
			found = true
			if strings.Join(e.Addrs, ",") != "192.0.2.77/32" || e.Checked == 0 {
				t.Fatalf("entry %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("not listed: %+v", got.List)
	}
	var s struct{ Home []struct{ Name string } }
	v.get(t, "/api/v1/summary", &s)
	for _, h := range s.Home {
		if h.Name == "friend.example.org" {
			t.Fatal("allowlist name shown as the home connection")
		}
	}
	if w := v.do("DELETE", "/api/v1/allow?network=friend.example.org", "", lan, nil); w.Code >= 300 {
		t.Fatalf("delete: %d", w.Code)
	}
	for _, st := range v.eng.Home.Status() {
		if st.Name == "friend.example.org" {
			t.Fatal("still looked up after removal")
		}
	}
}

func TestMailProvidersAPI(t *testing.T) {
	var mail *spf.Providers
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras {
		mail = &spf.Providers{KV: st, Now: func() int64 { return 1_800_000_000 },
			Lookup: func(ctx context.Context, name string) ([]string, error) {
				return []string{"v=spf1 ip4:198.51.100.0/24 -all"}, nil
			}}
		eng.Mail = mail
		return Extras{MailProviders: mail, Sync: true}
	})
	var got struct {
		Active    bool
		Providers []struct {
			ID       string
			On       bool
			Networks int
		}
	}
	v.get(t, "/api/v1/mailproviders", &got)
	if got.Active || len(got.Providers) < 2 || got.Providers[0].ID != "google" || !got.Providers[0].On {
		t.Fatalf("got %+v", got)
	}
	if w := v.do("PUT", "/api/v1/mailproviders", `{"id":"proton","on":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("switch: %d %s", w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/mailproviders", `{"id":"nobody","on":true}`, lan, nil); w.Code != 400 {
		t.Fatalf("unknown: %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/mailproviders/refresh", ``, lan, nil); w.Code != 200 {
		t.Fatalf("refresh: %d", w.Code)
	}
	v.get(t, "/api/v1/mailproviders", &got)
	for _, p := range got.Providers {
		if (p.ID == "proton" || p.ID == "google") && p.Networks != 1 {
			t.Fatalf("not refreshed: %+v", got.Providers)
		}
	}
}

type slowRunner struct {
	fakeRunner
	release chan struct{}
}

func (s *slowRunner) Apply(script string) error { <-s.release; return s.fakeRunner.Apply(script) }

// A change answers at once; the firewall table is written right after (it can
// take seconds on a small server with big country and blocklist sets).
func TestChangeAnswersBeforeTableWrite(t *testing.T) {
	slow := &slowRunner{release: make(chan struct{})}
	defer close(slow.release)
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras {
		eng.Table.R = slow
		return Extras{}
	})
	done := make(chan int, 1)
	go func() { done <- v.do("POST", "/api/v1/allow", `{"network":"198.51.100.20"}`, lan, nil).Code }()
	select {
	case code := <-done:
		if code >= 300 {
			t.Fatalf("code %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the answer waited for the table write")
	}
}

// 24 hours: one bar per hour, the lists over those hours only.
func TestStats24Hours(t *testing.T) {
	v := setup(t)
	n := now()
	v.st.AddEvents("x", "1", []event.Event{
		{Time: n, Kind: event.Probe, IP: "203.0.113.5", Detail: "/.env", Source: "traefik"},
		{Time: n - 2*3600, Kind: event.Scan, IP: "203.0.113.6", Detail: "tcp/23", Source: "ufw"},
		{Time: n - 3*86400, Kind: event.Probe, IP: "203.0.113.7", Detail: "/old", Source: "traefik"},
	})
	var s struct {
		Unit   string `json:"unit"`
		PerDay []struct {
			Day    string         `json:"day"`
			ByKind map[string]int `json:"byKind"`
		} `json:"perDay"`
		Paths []kv `json:"paths"`
		Ports []kv `json:"ports"`
	}
	v.get(t, "/api/v1/stats?hours=24", &s)
	if s.Unit != "hour" || len(s.PerDay) < 24 || len(s.PerDay) > 25 {
		t.Fatalf("unit %q, %d bars", s.Unit, len(s.PerDay))
	}
	last := s.PerDay[len(s.PerDay)-1]
	if last.Day != time.Unix(n, 0).Format("2006-01-02 15:00") || last.ByKind["probe"] != 1 {
		t.Fatalf("last bar %+v", last)
	}
	if len(s.Paths) != 1 || s.Paths[0].Key != "/.env" || len(s.Ports) != 1 {
		t.Fatalf("paths %+v ports %+v", s.Paths, s.Ports)
	}
	var d struct {
		Unit string `json:"unit"`
	}
	v.get(t, "/api/v1/stats?days=7", &d)
	if d.Unit != "day" {
		t.Fatalf("unit %q", d.Unit)
	}
}

// When clocks go back an hour, that hour is one bar, not two.
func TestHourBarsUnique(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Brussels")
	if err != nil {
		t.Skip("no zoneinfo")
	}
	// 2026-10-25 02:00 CEST → 02:00 CET: the 02:00 label comes twice
	start := time.Date(2026, 10, 24, 12, 0, 0, 0, loc)
	labels := hourLabels(start, start.Add(24*time.Hour))
	seen := map[string]bool{}
	for _, l := range labels {
		if seen[l] {
			t.Fatalf("%s twice in %v", l, labels)
		}
		seen[l] = true
	}
	if len(labels) != 24 {
		t.Fatalf("%d bars", len(labels))
	}
}

// The six lengths for uncertain evidence: all six, from a minute to 3650 days,
// none shorter than the one before.
func TestSettingsUnsureMinutes(t *testing.T) {
	v := setup(t)
	set := func(l ...int) (int, string) {
		return putSettings(v, func(m map[string]any) { m["unsureMinutes"] = l })
	}
	for _, bad := range [][]int{{}, {1, 5, 10, 1440, 4320}, {1, 5, 10, 1440, 4320, 43200, 43200}, {0, 5, 10, 1440, 4320, 43200},
		{-1, 5, 10, 1440, 4320, 43200}, {1, 5, 4, 1440, 4320, 43200}, {1, 5, 10, 1440, 4320, 3650*1440 + 1}} {
		if code, msg := set(bad...); code != 400 || !strings.Contains(msg, "uncertain evidence") {
			t.Errorf("%v: %d %s", bad, code, msg)
		}
	}
	if code, msg := set(1, 1, 30, 30, 4320, 3650*1440); code != 200 {
		t.Fatalf("a good list: %d %s", code, msg)
	}
	st, _ := v.st.Settings()
	if fmt.Sprint(st.UnsureMinutes) != "[1 1 30 30 4320 5256000]" || !st.LearnLimits {
		t.Fatalf("stored %v, learn %v", st.UnsureMinutes, st.LearnLimits)
	}
	if code, _ := putSettings(v, func(m map[string]any) { m["learnLimits"] = false }); code != 200 {
		t.Fatal(code)
	}
	if st, _ := v.st.Settings(); st.LearnLimits {
		t.Fatal("still learning")
	}
}

// Saving new lengths moves the end of the running ones, as with hard proof.
func TestUnsureLengthsMoveBans(t *testing.T) {
	v := setup(t)
	created := now()
	end := created + 86400
	v.st.PutUnsure(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "nohost", Created: created, Started: created, Expires: &end, Active: true, Step: 4}, true)
	if code, msg := putSettings(v, func(m map[string]any) { m["unsureMinutes"] = []int{1, 5, 10, 2880, 4320, 43200} }); code != 200 {
		t.Fatalf("%d %s", code, msg)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires == nil || *b.Expires != created+2*86400 {
		t.Fatalf("%+v", b)
	}
}

// A ban by hand replaces a running ban on uncertain evidence: a minute isn't
// what the owner asks for. Any other ban stays as it is.
func TestHandBanOverAShortBan(t *testing.T) {
	v := setup(t)
	end := now() + 60
	v.st.PutUnsure(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "nohost", Created: now(), Expires: &end, Active: true, Step: 1}, true)
	v.st.PutBan(&store.Ban{Network: "203.0.113.43/32", Source: "rule", Rule: "probe", Created: now(), Active: true, Strikes: 1})
	if w := v.do("POST", "/api/v1/bans", `{"network":"203.0.113.42"}`, lan, nil); w.Code != 201 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); !b.Active || b.Source != "manual" || b.Expires != nil || b.Step != 0 {
		t.Fatalf("%+v", b)
	}
	if w := v.do("POST", "/api/v1/bans", `{"network":"203.0.113.43"}`, lan, nil); w.Code != 409 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
