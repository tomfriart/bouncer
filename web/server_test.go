package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/home"
	"bouncer/store"
)

type fakeRunner struct {
	deleted int
	scripts []string
	nat     [][]byte
}

func (f *fakeRunner) Check(s string) error { return nil }
func (f *fakeRunner) Apply(s string) error { f.scripts = append(f.scripts, s); return nil }
func (f *fakeRunner) Delete() error        { f.deleted++; return nil }
func (f *fakeRunner) ListJSON() ([]byte, error) {
	return nil, errors.New("no table")
}
func (f *fakeRunner) ListNAT() ([][]byte, error) { return f.nat, nil }
func (f *fakeRunner) last() string {
	if len(f.scripts) == 0 {
		return ""
	}
	return f.scripts[len(f.scripts)-1]
}

type fakeSource struct{ name string }

func (f fakeSource) Name() string { return f.name }
func (f fakeSource) Poll(ctx context.Context, c string) ([]event.Event, string, error) {
	return nil, c, nil
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type env struct {
	h   http.Handler
	st  *store.Store
	eng *engine.Engine
	fw  *fakeRunner
}

func setup(t *testing.T) *env { return setupX(t, nil) }

// setupX builds the server; extras, when given, receives the store and engine to add parts.
func setupX(t *testing.T, extras func(*store.Store, *engine.Engine) Extras) *env {
	return setupT(t, extras, "")
}

// setupT is setupX with an API token ("": none).
func setupT(t *testing.T, extras func(*store.Store, *engine.Engine) Extras, token string) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	fw := &fakeRunner{}
	res := &home.Resolver{Names: []string{"home.example.net"}, KV: st,
		Lookup: func(ctx context.Context, h string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.77")}, nil
		}}
	res.Refresh(context.Background())
	detect.SetHome(res.Covers)
	t.Cleanup(func() { detect.SetHome(nil) })
	eng := &engine.Engine{St: st, Sources: []engine.Source{fakeSource{"sshd"}}, Table: &firewall.Table{R: fw}, Home: res,
		LogGroup: 7, Log: quiet}
	x := Extras{Sync: true} // table writes before the answer, so tests can look at them
	if extras != nil {
		x = extras(st, eng)
	}
	h := NewServer(Info{Version: "1.2.3"}, x, st, eng, nil,
		[]netip.Prefix{netip.MustParsePrefix("10.20.30.0/24"), netip.MustParsePrefix("10.40.50.0/24")}, []string{"vps.example.net:47233"}, token)
	return &env{h, st, eng, fw}
}

func (v *env) do(method, path, body, from string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://vps.example.net:47233"+path, strings.NewReader(body))
	r.RemoteAddr = from
	if method != "GET" {
		r.Header.Set("Origin", "http://vps.example.net:47233")
	}
	for k, val := range hdr {
		if k == "Host" {
			r.Host = val
			continue
		}
		if val == "" {
			r.Header.Del(k)
		} else {
			r.Header.Set(k, val)
		}
	}
	w := httptest.NewRecorder()
	v.h.ServeHTTP(w, r)
	return w
}

func (v *env) get(t *testing.T, path string, out any) {
	t.Helper()
	w := v.do("GET", path, "", lan, nil)
	if w.Code != 200 {
		t.Fatalf("%s got %d %s", path, w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
}

const lan = "10.20.30.20:5555"

func errMsg(w *httptest.ResponseRecorder) string {
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	s, _ := m["error"].(string)
	return s
}

func TestForbiddenOutsideSubnet(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/v1/summary", "", "10.70.0.5:1234", nil); w.Code != 403 {
		t.Fatalf("outside got %d", w.Code)
	}
	if w := v.do("GET", "/api/v1/summary", "", lan, nil); w.Code != 200 {
		t.Fatalf("inside got %d %s", w.Code, w.Body)
	}
	if w := v.do("GET", "/", "", "172.31.99.1:1", map[string]string{"X-Forwarded-For": "10.20.30.20"}); w.Code != 403 {
		t.Fatalf("xff got %d", w.Code)
	}
	if w := v.do("GET", "/", "", lan, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "bouncer") {
		t.Fatalf("page got %d", w.Code)
	}
}

func TestSecondAllowedNetwork(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/v1/summary", "", "10.40.50.248:4000", nil); w.Code != 200 {
		t.Fatalf("10.40.50.x got %d", w.Code)
	}
}

func TestCSRFGuard(t *testing.T) {
	v := setup(t)
	body := `{"network":"203.0.113.7"}`
	if w := v.do("POST", "/api/v1/bans", body, lan, map[string]string{"Origin": ""}); w.Code != 403 {
		t.Fatalf("no origin got %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/bans", body, lan, map[string]string{"Origin": "http://evil.example"}); w.Code != 403 {
		t.Fatalf("other origin got %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/bans", body, lan, nil); w.Code != 201 {
		t.Fatalf("same origin got %d %s", w.Code, w.Body)
	}
}

func TestUnknownHostRefused(t *testing.T) {
	v := setup(t)
	if w := v.do("GET", "/api/v1/summary", "", lan, map[string]string{"Host": "evil.example:47233"}); w.Code != 403 {
		t.Fatalf("rebinding host got %d", w.Code)
	}
}

func TestIPLiteralHostAllowed(t *testing.T) {
	v := setup(t)
	for _, h := range []string{"10.20.30.11", "10.20.30.11:47233", "[fd00::1]:47233"} {
		if w := v.do("GET", "/api/v1/summary", "", lan, map[string]string{"Host": h}); w.Code != 200 {
			t.Errorf("%s got %d", h, w.Code)
		}
	}
}

func TestIconServed(t *testing.T) {
	v := setup(t)
	for path, typ := range map[string]string{"/icon.svg": "image/svg+xml", "/logo.svg": "image/svg+xml", "/icon-32.png": "image/png", "/apple-touch-icon.png": "image/png"} {
		w := v.do("GET", path, "", lan, nil)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), typ) {
			t.Errorf("%s got %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	page := v.do("GET", "/", "", lan, nil).Body.String()
	for _, want := range []string{`rel="icon" href="/icon.svg"`, `src="/icon.svg"`, `rel="apple-touch-icon"`, `<title>bouncer</title>`} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s", want)
		}
	}
	if strings.Contains(strings.ToLower(page), "mailcow") || strings.Contains(strings.ToLower(page), "cowguard") {
		t.Error("page still names mailcow or cowguard")
	}
}

func TestAddBanValidation(t *testing.T) {
	v := setup(t)
	detect.SetProtected([]string{"198.18.200.1"})
	t.Cleanup(func() { detect.SetProtected(nil) })
	v.st.SetAllow("198.51.100.0/24", "", true)
	for _, bad := range []string{"1.2.3.4/33", "vps.example.net", "", "10.20.30.50", "198.18.200.1", "198.51.100.9", "192.0.2.77"} {
		w := v.do("POST", "/api/v1/bans", `{"network":"`+bad+`"}`, lan, nil)
		if w.Code != 400 || errMsg(w) == "" {
			t.Errorf("%q got %d %s", bad, w.Code, w.Body)
		}
	}
	w := v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7","note":"spam"}`, lan, nil)
	if w.Code != 201 {
		t.Fatalf("good got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	if b == nil || b.Source != "manual" || !b.Active || b.Note != "spam" {
		t.Fatalf("ban %+v", b)
	}
	if !strings.Contains(v.fw.last(), "203.0.113.7") {
		t.Fatal("not written to the table right away")
	}
	if w := v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7"}`, lan, nil); w.Code != 409 {
		t.Fatalf("duplicate got %d", w.Code)
	}
}

func TestEditBan(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7"}`, lan, nil)
	w := v.do("PUT", "/api/v1/bans", `{"network":"203.0.113.7/32","expires":4000000000,"note":"later"}`, lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	if b.Expires == nil || *b.Expires != 4000000000 || b.Note != "later" {
		t.Fatalf("ban %+v", b)
	}
	if w := v.do("PUT", "/api/v1/bans", `{"network":"203.0.113.9/32"}`, lan, nil); w.Code != 404 {
		t.Fatalf("missing got %d", w.Code)
	}
}

func TestWiden(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7"}`, lan, nil)
	if w := v.do("PUT", "/api/v1/bans", `{"network":"203.0.113.7/32","widen":true}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	act, _ := v.st.ActiveBans()
	if len(act) != 1 || act[0].Network != "203.0.113.0/24" {
		t.Fatalf("active %+v", act)
	}
	if want := "delete element inet bouncer ban4 { 203.0.113.7/32 }\nadd element inet bouncer ban4 { 203.0.113.0/24 }\n"; v.fw.last() != want {
		t.Fatalf("table not updated:\n%s", v.fw.last())
	}
}

// Widening into a network that is already banned must not replace that ban.
func TestWidenKeepsExistingRangeBan(t *testing.T) {
	v := setup(t)
	v.st.PutBan(&store.Ban{Network: "203.0.113.0/24", Source: "rule", Rule: "range", Reason: "3 banned addresses", Created: now(), Active: true, Strikes: 3})
	exp := now() + 7*86400
	v.st.PutBan(&store.Ban{Network: "203.0.113.7/32", Source: "manual", Reason: "manual", Created: 1, Expires: &exp, Active: true})
	w := v.do("PUT", "/api/v1/bans", fmt.Sprintf(`{"network":"203.0.113.7/32","widen":true,"expires":%d}`, exp), lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	b, _ := v.st.BanByNetwork("203.0.113.0/24")
	if !b.Active || b.Expires != nil || b.Source != "rule" || b.Reason != "3 banned addresses" {
		t.Fatalf("range ban changed: %+v", b)
	}
	if n, _ := v.st.BanByNetwork("203.0.113.7/32"); n.Active {
		t.Fatal("narrow ban still active")
	}
}

func TestUnban(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7"}`, lan, nil)
	if w := v.do("DELETE", "/api/v1/bans?network=203.0.113.7/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
	if v.fw.last() != "delete element inet bouncer ban4 { 203.0.113.7/32 }\n" {
		t.Fatalf("still in the table: %q", v.fw.last())
	}
	if w := v.do("DELETE", "/api/v1/bans?network=203.0.113.9/32", "", lan, nil); w.Code != 404 {
		t.Fatalf("missing got %d", w.Code)
	}
}

// An unban by the owner was a mistake, not a served ban: the steps start over.
func TestUnbanResetsSteps(t *testing.T) {
	v := setup(t)
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "ssh", Created: 1, Active: true, Strikes: 2})
	if w := v.do("DELETE", "/api/v1/bans?network=203.0.113.42/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Strikes != 0 {
		t.Fatalf("ban %+v", b)
	}
}

func TestBanEvidence(t *testing.T) {
	v := setup(t)
	v.eng.Owner = func(ip string) string { return map[string]string{"203.0.113.5": "Example Cloud"}[ip] }
	t0 := now()
	evs := []event.Event{
		{Time: t0 - 20, Kind: event.SSH, IP: "203.0.113.5", Detail: "root", Source: "sshd", Raw: "Failed password for root from 203.0.113.5"},
		{Time: t0 - 10, Kind: event.Scan, IP: "203.0.113.5", Detail: "tcp/3389", Source: "nflog"},
	}
	v.st.AddEvents("sshd", "1", evs)
	stored, _ := v.st.Events(store.EventQuery{})
	ids := []int64{stored[0].ID, stored[1].ID}
	v.st.PutBan(&store.Ban{Network: "203.0.113.5/32", Source: "rule", Rule: "ssh", Created: t0, Active: true, EvidenceIDs: ids})
	v.eng.SaveBanHits([]firewall.BanHit{{From: netip.MustParseAddr("203.0.113.5"), To: netip.MustParseAddr("203.0.113.5"), Packets: 7}})
	var rows []struct {
		Network  string `json:"network"`
		Events   int    `json:"events"`
		LastSeen int64  `json:"lastSeen"`
		Owner    string `json:"owner"`
		Blocked  uint64 `json:"blocked"`
	}
	v.get(t, "/api/v1/bans", &rows)
	if len(rows) != 1 || rows[0].Events != 2 || rows[0].LastSeen != t0-10 || rows[0].Owner != "Example Cloud" || rows[0].Blocked != 7 {
		t.Fatalf("rows %+v", rows)
	}
	var d struct {
		Evidence []detect.Stored `json:"evidence"`
		Events   []detect.Stored `json:"events"`
		Owner    string          `json:"owner"`
	}
	v.get(t, "/api/v1/bans/detail?network=203.0.113.5/32", &d)
	if len(d.Evidence) != 2 || len(d.Events) != 2 || d.Owner != "Example Cloud" {
		t.Fatalf("detail %+v", d)
	}
	var sawRaw, sawScan bool
	for _, e := range d.Evidence {
		sawRaw = sawRaw || (e.Source == "sshd" && strings.Contains(e.Raw, "Failed password"))
		sawScan = sawScan || (e.Kind == event.Scan && e.Detail == "tcp/3389")
	}
	if !sawRaw || !sawScan {
		t.Fatalf("evidence %+v", d.Evidence)
	}
}

func TestAllowUnbansOverlap(t *testing.T) {
	v := setup(t)
	v.do("POST", "/api/v1/bans", `{"network":"203.0.113.7"}`, lan, nil)
	if w := v.do("POST", "/api/v1/allow", `{"network":"203.0.113.0/24","note":"partner"}`, lan, nil); w.Code != 201 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if act, _ := v.st.ActiveBans(); len(act) != 0 {
		t.Fatalf("still banned %+v", act)
	}
	if !strings.Contains(v.fw.last(), "203.0.113.0/24") || strings.Contains(v.fw.last(), "203.0.113.7") {
		t.Fatalf("table:\n%s", v.fw.last())
	}
	if w := v.do("DELETE", "/api/v1/allow?network=203.0.113.0/24", "", lan, nil); w.Code != 200 {
		t.Fatalf("delete got %d", w.Code)
	}
	if es, _ := v.st.AllowEntries(); len(es) != 0 {
		t.Fatalf("entries %+v", es)
	}
}

func TestAllowShowsProtectedHome(t *testing.T) {
	v := setup(t)
	detect.SetProtected([]string{"198.51.100.4"})
	t.Cleanup(func() { detect.SetProtected(nil) })
	v.st.SetAllow("203.0.113.0/24", "partner", true)
	var got struct {
		List      []store.AllowEntry `json:"list"`
		Protected []struct {
			Network string `json:"network"`
			Why     string `json:"why"`
		} `json:"protected"`
	}
	v.get(t, "/api/v1/allow", &got)
	if len(got.List) != 1 || got.List[0].Network != "203.0.113.0/24" {
		t.Fatalf("list %+v", got.List)
	}
	whys := map[string]string{}
	for _, p := range got.Protected {
		whys[p.Network] = p.Why
	}
	if !strings.Contains(whys["192.0.2.77/32"], "home.example.net") || whys["198.51.100.4/32"] == "" || whys["10.0.0.0/8"] == "" {
		t.Fatalf("protected %+v", got.Protected)
	}
}

func TestSummaryHasSources(t *testing.T) {
	v := setupX(t, func(st *store.Store, eng *engine.Engine) Extras {
		return Extras{NFLogDropped: func() uint64 { return 3 }}
	})
	v.eng.Collect(context.Background())
	v.eng.Reconcile(context.Background())
	var s struct {
		Version  string                `json:"version"`
		DryRun   bool                  `json:"dryRun"`
		Sources  []engine.SourceHealth `json:"sources"`
		Home     []home.NameStatus     `json:"home"`
		Firewall struct {
			Error   string `json:"error"`
			Applied int64  `json:"applied"`
		} `json:"firewall"`
		NFLogDropped uint64 `json:"nflogDropped"`
	}
	v.get(t, "/api/v1/summary", &s)
	if s.Version != "1.2.3" || !s.DryRun || len(s.Sources) != 1 || s.Sources[0].Name != "sshd" {
		t.Fatalf("summary %+v", s)
	}
	if len(s.Home) != 1 || s.Home[0].Name != "home.example.net" || len(s.Home[0].Addrs) != 1 || s.Home[0].Addrs[0] != "192.0.2.77" {
		t.Fatalf("home %+v", s.Home)
	}
	if s.Firewall.Applied == 0 || s.Firewall.Error != "" || s.NFLogDropped != 3 {
		t.Fatalf("firewall %+v dropped %d", s.Firewall, s.NFLogDropped)
	}
}

func TestPendingShowsProtected(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for _, ip := range []string{"203.0.113.5", "192.0.2.77"} {
		for i := 0; i < 5; i++ {
			evs = append(evs, event.Event{Time: now() - int64(10*(5-i)), Kind: event.SSH, IP: ip, Detail: "root", Source: "sshd"})
		}
	}
	v.st.AddEvents("sshd", "1", evs)
	if _, err := v.eng.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	var p struct {
		WouldBan  []store.Decision `json:"wouldBan"`
		Protected []store.Decision `json:"protected"`
	}
	v.get(t, "/api/v1/pending", &p)
	if len(p.WouldBan) != 1 || p.WouldBan[0].Network != "203.0.113.5/32" {
		t.Fatalf("would ban %+v", p.WouldBan)
	}
	if len(p.Protected) != 1 || p.Protected[0].Network != "192.0.2.77/32" || !strings.Contains(p.Protected[0].Protected, "home connection") {
		t.Fatalf("protected %+v", p.Protected)
	}
	var s map[string]any
	v.get(t, "/api/v1/summary", &s)
	if s["pending"] != 1.0 {
		t.Fatalf("pending %v", s["pending"])
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	v := setup(t)
	body := `{"dryRun":false,"ssh":{"count":3,"minutes":5},"scanPorts":{"count":0,"minutes":10},"probePaths":["/.env"," /wp-login.php ",""],"webIgnore":["/health"]}`
	w := v.do("PUT", "/api/v1/settings", body, lan, nil)
	if w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	var s store.Settings
	v.get(t, "/api/v1/settings", &s)
	if s.DryRun || s.SSH != (detect.Threshold{Count: 3, Minutes: 5}) || s.ScanPorts.Count != 0 || s.Web != (detect.Threshold{Count: 40, Minutes: 10}) {
		t.Fatalf("settings %+v", s)
	}
	if len(s.ProbePaths) != 2 || s.ProbePaths[1] != "/wp-login.php" || len(s.WebIgnore) != 1 {
		t.Fatalf("lists %q %q", s.ProbePaths, s.WebIgnore)
	}
}

func TestSettingsValidation(t *testing.T) {
	v := setup(t)
	for _, bad := range []string{
		`{"ssh":{"count":-1,"minutes":10}}`,
		`{"ssh":{"count":1,"minutes":10}}`, // one mistake bans
		`{"ssh":{"count":5,"minutes":0}}`,  // on, without a window
		`{"rangeIPs":1}`,                   // one banned address bans its /24
		`{"rangeIPs":3,"rangeDays":0}`,
		`{"escalate":true,"firstDays":0}`,
		`{"escalate":true,"firstDays":30,"secondDays":10}`,
		`{"escalate":true,"secondDays":4000}`,
		`{"probePaths":["/a b"]}`,
		`{"rulesOff":["nope"]}`,
		`{"burst":{"count":1,"seconds":2}}`, // one refusal is not a burst
		`{"burst":{"count":8,"seconds":0}}`,
		`{"burst":{"count":8,"seconds":61}}`,
	} {
		if w := v.do("PUT", "/api/v1/settings", bad, lan, nil); w.Code != 400 {
			t.Errorf("%s got %d", bad, w.Code)
		}
	}
	if s, _ := v.st.Settings(); s.SSH.Count != 5 {
		t.Fatalf("a refused change was saved: %+v", s)
	}
}

func TestEnforceAppliesImmediately(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, event.Event{Time: now() - int64(10*(5-i)), Kind: event.SSH, IP: "198.51.100.7", Detail: "root", Source: "sshd"})
	}
	v.st.AddEvents("sshd", "1", evs)
	w := v.do("PUT", "/api/v1/settings", `{"dryRun":false}`, lan, nil)
	var res map[string]any
	json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || res["banned"] != 1.0 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if !strings.Contains(v.fw.last(), "198.51.100.7") {
		t.Fatal("not in the table right away")
	}
	var s map[string]any
	v.get(t, "/api/v1/summary", &s)
	if s["lastCheck"] == nil || s["lastCheck"].(float64) == 0 || s["lastNewBans"] != 1.0 {
		t.Fatalf("summary %v", s)
	}
}

func TestBanLengthSettings(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(string) bool { return true }
	created := now()
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "probe", Created: created, Started: created, Active: true, Strikes: 1})
	if w := v.do("PUT", "/api/v1/settings", `{"escalate":true,"firstDays":30,"secondDays":180}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires == nil || *b.Expires != created+30*86400 {
		t.Fatalf("end date not moved: %+v", b)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"escalate":false}`, lan, nil); w.Code != 200 {
		t.Fatalf("off got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires != nil {
		t.Fatalf("still ends: %+v", b)
	}
}

// An end date the owner set by hand stays when the ban lengths change.
func TestBanLengthsKeepHandSetEndDates(t *testing.T) {
	v := setup(t)
	exp := now() + 10*86400
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "probe", Created: now(), Started: now(), Expires: &exp, Active: true, Strikes: 1})
	if w := v.do("PUT", "/api/v1/bans", `{"network":"203.0.113.42/32","expires":null}`, lan, nil); w.Code != 200 {
		t.Fatalf("edit got %d %s", w.Code, w.Body)
	}
	v.do("PUT", "/api/v1/settings", `{"firstDays":30}`, lan, nil)
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires != nil {
		t.Fatalf("hand-set 'for good' overwritten: %+v", b)
	}
}

func TestStats(t *testing.T) {
	v := setup(t)
	evs := []event.Event{
		{Time: now() - 100, Kind: event.Scan, IP: "203.0.113.5", Detail: "tcp/3389", Source: "nflog"},
		{Time: now() - 90, Kind: event.Scan, IP: "203.0.113.6", Detail: "tcp/3389", Source: "nflog"},
		{Time: now() - 80, Kind: event.Scan, IP: "203.0.113.6", Detail: "udp/161", Source: "nflog"},
		{Time: now() - 70, Kind: event.Probe, IP: "198.51.100.9", Detail: "/.env", Source: "traefik"},
		{Time: now() - 60, Kind: event.SSH, IP: "198.51.100.9", Detail: "root", Source: "sshd"},
	}
	v.st.AddEvents("x", "1", evs)
	var s struct {
		Kinds  []kv `json:"kinds"`
		Ports  []kv `json:"ports"`
		Paths  []kv `json:"paths"`
		TopIPs []kv `json:"topIPs"`
		PerDay []struct {
			ByKind map[string]int `json:"byKind"`
		} `json:"perDay"`
	}
	v.get(t, "/api/v1/stats?days=7", &s)
	if len(s.Ports) != 2 || s.Ports[0] != (kv{Key: "tcp/3389", Count: 2}) {
		t.Fatalf("ports %+v", s.Ports)
	}
	if len(s.Paths) != 1 || s.Paths[0].Key != "/.env" || len(s.Kinds) != 3 || s.Kinds[0].Key != "scan" {
		t.Fatalf("paths %+v kinds %+v", s.Paths, s.Kinds)
	}
	if last := s.PerDay[len(s.PerDay)-1]; last.ByKind["scan"] != 3 {
		t.Fatalf("per day %+v", s.PerDay)
	}
}

func TestEmptyEndpoints(t *testing.T) {
	v := setup(t)
	for _, p := range []string{"/api/v1/stats?days=90", "/api/v1/activity?limit=10", "/api/v1/allow", "/api/v1/settings", "/api/v1/pending", "/api/v1/bans", "/api/v1/bans/detail?network=203.0.113.4"} {
		if w := v.do("GET", p, "", lan, nil); w.Code != 200 {
			t.Errorf("%s got %d %s", p, w.Code, w.Body)
		}
	}
}

// The page asks for this every 2 s: it must answer during a long table write.
func TestHealthAnswersWhileEngineBusy(t *testing.T) {
	v := setup(t)
	v.eng.Collect(context.Background())
	v.eng.Lock()
	defer v.eng.Unlock()
	done := make(chan struct{})
	var h struct {
		Now     int64                 `json:"now"`
		LoopAt  int64                 `json:"loopAt"`
		Sources []engine.SourceHealth `json:"sources"`
	}
	go func() { v.get(t, "/api/v1/health", &h); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("health waited on the engine")
	}
	if h.Now == 0 || len(h.Sources) == 0 || !h.Sources[0].Polled {
		t.Fatalf("got %+v", h)
	}
}

// Two tabs saving different settings at once keep both changes.
func TestSettingsParallelSavesKeepBoth(t *testing.T) {
	v := setup(t)
	fields := []string{"ssh", "web", "login", "trap", "probe", "nohost", "exploit", "agent"}
	var wg sync.WaitGroup
	for i, f := range fields {
		wg.Add(1)
		go func() {
			defer wg.Done()
			body := fmt.Sprintf(`{%q:{"count":%d,"minutes":7}}`, f, 11+i)
			if w := v.do("PUT", "/api/v1/settings", body, lan, nil); w.Code != 200 {
				t.Errorf("%s: %d %s", f, w.Code, w.Body)
			}
		}()
	}
	wg.Wait()
	var s map[string]json.RawMessage
	v.get(t, "/api/v1/settings", &s)
	for i, f := range fields {
		if want := fmt.Sprintf(`{"count":%d,"minutes":7}`, 11+i); string(s[f]) != want {
			t.Errorf("%s = %s, want %s", f, s[f], want)
		}
	}
}

// The ban list's numbers per ban: single addresses, IPv4 and IPv6 ranges, what
// covers what, and what is protected.
func TestBanListNumbers(t *testing.T) {
	v := setup(t)
	n := now()
	evs := []event.Event{
		{Time: n - 50, Kind: event.SSH, IP: "203.0.113.5", Source: "sshd"},
		{Time: n - 40, Kind: event.Scan, IP: "203.0.113.5", Source: "ufw"},
		{Time: n - 30, Kind: event.Scan, IP: "203.0.113.77", Source: "ufw"},
		{Time: n - 20, Kind: event.Probe, IP: "2001:db8:5::9", Source: "traefik"},
		{Time: n - 10, Kind: event.SSH, IP: "198.51.100.1", Source: "sshd"}, // banned nowhere
		{Time: n - 5, Kind: event.SSH, IP: "192.0.2.200", Source: "sshd"},
	}
	v.st.AddEvents("x", "1", evs)
	for _, b := range []string{"203.0.113.5/32", "203.0.113.0/24", "2001:db8:5::/48", "192.0.2.200/32"} {
		v.st.PutBan(&store.Ban{Network: b, Source: "manual", Created: n, Active: true})
	}
	v.st.SetAllow("192.0.2.0/24", "", true)
	var rows []struct {
		Network   string         `json:"network"`
		Events    int            `json:"events"`
		FirstSeen int64          `json:"firstSeen"`
		LastSeen  int64          `json:"lastSeen"`
		Kinds     map[string]int `json:"kinds"`
		CoveredBy string         `json:"coveredBy"`
		Protected string         `json:"protected"`
	}
	v.get(t, "/api/v1/bans", &rows)
	got := map[string]string{}
	for _, r := range rows {
		got[r.Network] = fmt.Sprintf("%d %d %d %v %s|%s", r.Events, n-r.FirstSeen, n-r.LastSeen, r.Kinds, r.CoveredBy, r.Protected)
	}
	want := map[string]string{
		"203.0.113.5/32":  "2 50 40 map[scan:1 ssh:1] 203.0.113.0/24|",
		"203.0.113.0/24":  "3 50 30 map[scan:2 ssh:1] |",
		"2001:db8:5::/48": "1 20 20 map[probe:1] |",
		"192.0.2.200/32":  "1 5 5 map[ssh:1] |on the allowlist (192.0.2.0/24)",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q", k, got[k], w)
		}
	}
	// the detail's decisions are this network's only
	v.st.AddDecision(store.Decision{Decision: detect.Decision{Time: n, Network: "203.0.113.5/32", Reason: "a"}})
	v.st.AddDecision(store.Decision{Decision: detect.Decision{Time: n, Network: "203.0.113.0/24", Reason: "b"}})
	var d struct {
		Decisions []store.Decision `json:"decisions"`
	}
	v.get(t, "/api/v1/bans/detail?network=203.0.113.5/32", &d)
	if len(d.Decisions) != 1 || d.Decisions[0].Reason != "a" {
		t.Fatalf("decisions %+v", d.Decisions)
	}
}

// The health answer says whether routing is down (0: it isn't).
func TestHealthRoutingDown(t *testing.T) {
	v := setup(t)
	var h map[string]any
	v.get(t, "/api/v1/health", &h)
	if d, ok := h["routingDown"]; !ok || d.(float64) != 0 {
		t.Fatalf("%v", h)
	}
}

// Several bans lift in one request: each is unbanned and its steps start over;
// ones not banned are reported, not an error.
func TestUnbanMany(t *testing.T) {
	v := setup(t)
	for _, n := range []string{"203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32"} {
		v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "owndomain", Created: now() - 60, Active: true, Strikes: 1})
	}
	w := v.do("POST", "/api/v1/bans/unban", `{"networks":["203.0.113.1","203.0.113.2/32","198.51.100.9"]}`, lan, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"unbanned":2`) || !strings.Contains(w.Body.String(), `"missing":1`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	for n, want := range map[string]bool{"203.0.113.1/32": false, "203.0.113.2/32": false, "203.0.113.3/32": true} {
		if b, _ := v.st.BanByNetwork(n); b.Active != want || (!want && b.Strikes != 0) {
			t.Fatalf("%s: %+v", n, b)
		}
	}
	if w := v.do("POST", "/api/v1/bans/unban", `{"networks":["not an address"]}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad address: %d", w.Code)
	}
}

// Switching rules off keeps their numbers; the list is cleaned and saved.
func TestSettingsRulesOff(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"rulesOff":["web"," login","web",""]}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	s, _ := v.st.Settings()
	if strings.Join(s.RulesOff, ",") != "web,login" || s.Web.Count != 40 {
		t.Fatalf("%q %+v", s.RulesOff, s.Web)
	}
	var d store.Settings
	v.get(t, "/api/v1/settings/defaults", &d)
	if d.RulesOff == nil || len(d.RulesOff) != 0 {
		t.Fatalf("defaults %q", d.RulesOff)
	}
}

// Trap names are cleaned (case, final dot, doubles) and checked.
func TestSettingsTrapNames(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"trapNames":["Test.Example.com.","*.lab.example.com"," ","test.example.com"]}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	s, _ := v.st.Settings()
	if strings.Join(s.TrapNames, ",") != "test.example.com,*.lab.example.com" || s.TrapName != (detect.Threshold{Count: 1, Minutes: 60}) {
		t.Fatalf("%q %+v", s.TrapNames, s.TrapName)
	}
	for _, bad := range []string{`{"trapNames":["a b.example.com"]}`, `{"trapNames":["*"]}`, `{"trapNames":["test.*.example.com"]}`, `{"trapNames":["203.0.113.5"]}`} {
		if w := v.do("PUT", "/api/v1/settings", bad, lan, nil); w.Code != 400 {
			t.Errorf("%s got %d", bad, w.Code)
		}
	}
}

// A "*." trap name must not cover one of the owner's sites: every visitor of
// the site would be banned. A name listed exactly is the owner's own choice
// (a decoy site that only exists to be a trap).
func TestSettingsTrapNameCoversSite(t *testing.T) {
	v := setup(t)
	v.eng.Sites = &engine.Sites{}
	v.eng.Sites.Saw("plex.lab.example.com", now())
	w := v.do("PUT", "/api/v1/settings", `{"trapNames":["*.lab.example.com"]}`, lan, nil)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "plex.lab.example.com") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"trapNames":["*.lab.example.com","plex.lab.example.com"]}`, lan, nil); w.Code != 200 {
		t.Fatalf("decoy listed exactly: %d %s", w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"trapNames":["*.other.example.com"]}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
}

func TestDismissProtectedHit(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, event.Event{Time: now() - int64(10*(5-i)), Kind: event.SSH, IP: "192.0.2.77", Detail: "root", Source: "sshd"})
	}
	v.st.AddEvents("sshd", "1", evs)
	if _, err := v.eng.Evaluate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if w := v.do("POST", "/api/v1/pending/dismiss", `{"network":"203.0.113.9"}`, lan, nil); w.Code != 404 {
		t.Fatalf("not listed: %d %s", w.Code, w.Body)
	}
	if w := v.do("POST", "/api/v1/pending/dismiss", `{"network":"192.0.2.77"}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	var p struct {
		Protected []store.Decision `json:"protected"`
	}
	v.get(t, "/api/v1/pending", &p)
	if len(p.Protected) != 0 {
		t.Fatalf("still listed: %+v", p.Protected)
	}
}

// The home-network ban lengths are checked and move current bans' end dates.
func TestHomeBanLengthSettings(t *testing.T) {
	v := setup(t)
	created := now()
	v.st.PutBan(&store.Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "probe", Created: created, Started: created, Active: true, Strikes: 1})
	if w := v.do("PUT", "/api/v1/settings", `{"homeFirstDays":10,"homeSecondDays":5}`, lan, nil); w.Code != 400 {
		t.Fatalf("second shorter than first: %d %s", w.Code, w.Body)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"homeFirstDays":7,"homeSecondDays":60}`, lan, nil); w.Code != 200 {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.42/32"); b.Expires == nil || *b.Expires != created+7*86400 {
		t.Fatalf("end date not moved: %+v", b)
	}
}

// Statistics for the new page: new bans split by how sure, bans by rule and
// country, what went to review and how it was decided, Triage's verdicts and
// wrong bans, all within the period.
func TestStatsBans(t *testing.T) {
	v := setup(t)
	n := now()
	db := v.st.DB()
	for _, q := range []string{
		`INSERT INTO bans(network,source,rule,reason,note,evidence,created,active) VALUES('203.0.113.1/32','rule','probe','x','','[]',` + fmt.Sprint(n-100) + `,1)`,
		`INSERT INTO bans(network,source,rule,reason,note,evidence,created,active) VALUES('203.0.113.2/32','rule','probe','x','','[]',` + fmt.Sprint(n-90) + `,1)`,
		`INSERT INTO bans(network,source,rule,reason,note,evidence,created,active) VALUES('203.0.113.3/32','rule','web','x','','[]',` + fmt.Sprint(n-80) + `,1)`,
		`INSERT INTO bans(network,source,rule,reason,note,evidence,created,active) VALUES('203.0.113.4/32','manual','','x','','[]',` + fmt.Sprint(n-70) + `,1)`,
		`INSERT INTO bans(network,source,rule,reason,note,evidence,created,active) VALUES('203.0.113.5/32','rule','probe','old','','[]',` + fmt.Sprint(n-40*86400) + `,0)`,
		`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence,decided,outcome) VALUES('198.51.100.1/32',` + fmt.Sprint(n-60) + `,'web','x','y','{}','[]',` + fmt.Sprint(n-50) + `,'ban')`,
		`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence,decided,outcome) VALUES('198.51.100.2/32',` + fmt.Sprint(n-60) + `,'web','x','y','{}','[]',` + fmt.Sprint(n-50) + `,'person')`,
		`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence,decided,outcome) VALUES('198.51.100.7/32',` + fmt.Sprint(n-60) + `,'web','x','y','{}','[]',` + fmt.Sprint(n-50) + `,'banned: 198.51.100.0/24')`, // not by you
		`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence) VALUES('198.51.100.3/32',` + fmt.Sprint(n-60) + `,'web','x','y','{}','[]')`,
		`INSERT INTO triage_log(time,network,rule,verdict,why,mode) VALUES(` + fmt.Sprint(n-30) + `,'198.51.100.4/32','web','person','a sign','on')`,
		`INSERT INTO triage_log(time,network,rule,verdict,why,mode) VALUES(` + fmt.Sprint(n-30) + `,'198.51.100.5/32','web','bot','x','on')`,
		`INSERT INTO triage_log(time,network,rule,verdict,why,mode) VALUES(` + fmt.Sprint(n-30) + `,'198.51.100.6/32','web','person','x','trial')`,
		`INSERT INTO wrong_bans(time,network,rule) VALUES(` + fmt.Sprint(n-20) + `,'203.0.113.3/32','web')`,
		`INSERT INTO wrong_bans(time,network,rule) VALUES(` + fmt.Sprint(n-40*86400) + `,'203.0.113.9/32','web')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(q, err)
		}
	}
	var s struct {
		PerDay []struct {
			Bans        int            `json:"bans"`
			BansCertain int            `json:"bansCertain"`
			BansByHand  int            `json:"bansByHand"`
			ByRule      map[string]int `json:"byRule"`
		} `json:"perDay"`
		BanRules     []kv                                  `json:"banRules"`
		BanCountries []kv                                  `json:"banCountries"`
		Reviews      struct{ Sent, Bot, Person, Open int } `json:"reviews"`
		Triage       struct{ Bot, Person int }             `json:"triage"`
		WrongBans    int                                   `json:"wrongBans"`
	}
	v.get(t, "/api/v1/stats?days=7", &s)
	last := s.PerDay[len(s.PerDay)-1]
	if last.Bans != 4 || last.BansCertain != 2 || last.BansByHand != 1 {
		t.Fatalf("last day %+v", last)
	}
	if r := last.ByRule; len(r) != 3 || r["probe"] != 2 || r["web"] != 1 || r["manual"] != 1 {
		t.Fatalf("by evidence %+v", r)
	}
	// the bans one kind of evidence made
	var p struct {
		Total int `json:"total"`
	}
	for rule, want := range map[string]int{"probe": 2, "web": 1, "manual": 1, "ssh": 0} {
		v.get(t, "/api/v1/bans?limit=25&offset=0&rule="+rule, &p)
		if p.Total != want {
			t.Errorf("rule %s: %d bans, want %d", rule, p.Total, want)
		}
	}
	if len(s.BanRules) != 3 || s.BanRules[0] != (kv{Key: "probe", Count: 2}) {
		t.Fatalf("ban rules %+v", s.BanRules)
	}
	if len(s.BanCountries) != 1 || s.BanCountries[0].Count != 4 {
		t.Fatalf("ban countries %+v", s.BanCountries)
	}
	if s.Reviews.Sent != 4 || s.Reviews.Bot != 1 || s.Reviews.Person != 1 || s.Reviews.Open != 1 {
		t.Fatalf("reviews %+v", s.Reviews)
	}
	if s.Triage.Bot != 1 || s.Triage.Person != 1 {
		t.Fatalf("triage %+v", s.Triage)
	}
	if s.WrongBans != 1 {
		t.Fatalf("wrong bans %d", s.WrongBans)
	}
}
