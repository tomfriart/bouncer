package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bouncer/engine"
	"bouncer/event"
	"bouncer/readers"
	"bouncer/store"
)

func crowdsecSample(t *testing.T) *readers.CrowdSec {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crowdsec.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	b, err := os.ReadFile("../readers/testdata/crowdsec.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{string(b), `UPDATE alerts SET created_at=strftime('%Y-%m-%d %H:%M:%S+00:00','now'), stopped_at=strftime('%Y-%m-%d %H:%M:%S+00:00','now')`,
		`UPDATE decisions SET until=strftime('%Y-%m-%d %H:%M:%S+00:00','now','+4 hours')`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return &readers.CrowdSec{Path: p}
}

// CrowdSec's alerts are shown, and change none of bouncer's own counts or bans.
func TestCrowdSecStaysApart(t *testing.T) {
	c := crowdsecSample(t)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Sync: true, CrowdSec: c, Logs: []LogFile{{Name: "crowdsec", Path: c.Path, Read: c}}}
	})
	evs, cur, err := c.Poll(context.Background(), "0")
	if err != nil || len(evs) == 0 {
		t.Fatal(len(evs), err)
	}
	evs = slices.DeleteFunc(evs, func(e event.Event) bool { return e.Kind == event.WAF }) // these do count
	for range 30 {                                                                        // far above any rule's count
		if _, err := v.st.AddEvents("crowdsec", cur, evs); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.st.AddEvents("sshd", "", []event.Event{{Time: now(), Kind: event.SSH, IP: "203.0.113.10", Detail: "root"}}); err != nil {
		t.Fatal(err)
	}
	if ds, err := v.eng.Evaluate(context.Background()); err != nil || len(ds) != 0 {
		t.Fatalf("decisions %+v %v", ds, err)
	}
	var cases int
	v.st.DB().QueryRow(`SELECT count(*) FROM cases WHERE network NOT LIKE '203.0.113.10/%'`).Scan(&cases)
	if cases != 0 {
		t.Errorf("%d addresses got a record from CrowdSec's alerts", cases)
	}
	if _, err := v.st.DB().Exec(`INSERT INTO bans(network,created,active,source,rule,reason,note,evidence) VALUES('203.0.113.20/32',?,1,'manual','','x','','[]'),('198.51.0.0/16',?,1,'manual','','x','','[]')`, now(), now()); err != nil {
		t.Fatal(err)
	}
	var s struct {
		Events24h map[string]int `json:"events24h"`
		CrowdSec  *struct {
			Alerts24h, Addresses24h, Bans, Captchas, Both int
		} `json:"crowdsec"`
	}
	v.get(t, "/api/v1/summary", &s)
	if _, ok := s.Events24h["crowdsec"]; ok || s.Events24h["ssh"] != 1 {
		t.Errorf("events24h %v", s.Events24h)
	}
	if s.CrowdSec == nil || s.CrowdSec.Alerts24h != 13 || s.CrowdSec.Addresses24h != 9 || s.CrowdSec.Bans != 4 || s.CrowdSec.Captchas != 4 || s.CrowdSec.Both != 2 {
		t.Errorf("crowdsec %+v", s.CrowdSec)
	}
	var stats struct {
		Kinds []struct{ Key string } `json:"kinds"`
	}
	v.get(t, "/api/v1/stats?hours=24", &stats)
	if len(stats.Kinds) != 1 || stats.Kinds[0].Key != "ssh" {
		t.Errorf("statistics count %+v", stats.Kinds)
	}
	bs, err := v.st.BanStats([]store.Ban{{Network: "203.0.113.20/32"}, {Network: "198.51.0.0/16"}, {Network: "2001:db8:9::/48"}})
	if err != nil || len(bs) != 0 {
		t.Errorf("attempts of a ban: %+v %v", bs, err)
	}
	// but Activity has them, and can show only them
	var act struct {
		Total int
		Items []struct{ Kind, IP, Detail string }
	}
	v.get(t, "/api/v1/activity?offset=0&limit=5&kind=crowdsec", &act)
	if act.Total != 30*len(evs) || act.Items[0].Kind != "crowdsec" {
		t.Errorf("activity %+v", act)
	}
}

func TestCrowdSecLog(t *testing.T) {
	c := crowdsecSample(t)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "crowdsec", Path: c.Path, Read: c}}}
	})
	var l struct {
		Lines, Kinds []string
		Cursor       string
	}
	v.get(t, "/api/v1/logs/lines?name=crowdsec&lines=2", &l)
	if len(l.Lines) != 2 || !json.Valid([]byte(l.Lines[1])) || !strings.Contains(l.Lines[1], "ssh-bf") || l.Cursor != "15" || strings.Join(l.Kinds, "") != "" {
		t.Fatalf("%+v", l)
	}
	v.get(t, "/api/v1/logs/lines?name=crowdsec&after=13", &l)
	if len(l.Lines) != 2 || l.Cursor != "15" {
		t.Fatalf("after: %+v", l)
	}
	v.get(t, "/api/v1/logs/lines?name=crowdsec&after=15", &l)
	if l.Lines == nil || len(l.Lines) != 0 {
		t.Fatalf("nothing new: %+v", l)
	}
	var list []struct {
		Name, File, Error string
		Size              int64
	}
	v.get(t, "/api/v1/logs", &list)
	if len(list) != 1 || list[0].File != "crowdsec.db" || list[0].Size == 0 || list[0].Error != "" {
		t.Fatalf("%+v", list)
	}
}

func TestWithoutCrowdSec(t *testing.T) {
	v := setup(t)
	var s map[string]any
	v.get(t, "/api/v1/summary", &s)
	if x, ok := s["crowdsec"]; !ok || x != nil {
		t.Errorf("crowdsec is %v", x)
	}
}

// The page lists what CrowdSec blocks, and lifts a block through its API.
func TestCrowdSecUnblock(t *testing.T) {
	c := crowdsecSample(t)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras { return Extras{Sync: true, CrowdSec: c} })
	v.eng.CrowdSec = c
	var l struct {
		Items []struct {
			Network, Type string
			Both          bool
		}
		CanLift bool
	}
	v.get(t, "/api/v1/crowdsec/blocks", &l)
	if len(l.Items) != 8 || l.CanLift {
		t.Fatalf("%+v", l)
	}
	var a struct {
		CrowdSec *struct {
			Blocks []struct{ Network string }
		}
	}
	v.get(t, "/api/v1/address?network=198.51.100.7", &a)
	if a.CrowdSec == nil || len(a.CrowdSec.Blocks) != 1 || a.CrowdSec.Blocks[0].Network != "198.51.100.0/24" {
		t.Fatalf("address: %+v", a.CrowdSec)
	}
	hdr := map[string]string{"Origin": "http://vps.example.net:47233"}
	del := func(n string) int {
		return v.do("DELETE", "/api/v1/crowdsec/blocks?network="+n, "", "10.20.30.4:5000", hdr).Code
	}
	if code := del("203.0.113.10"); code != 409 {
		t.Errorf("without a login: %d", code)
	}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n++; r.Method == "POST" {
			fmt.Fprint(w, `{"token":"tok"}`)
		}
	}))
	defer srv.Close()
	c.API, c.Login, c.Password = srv.URL, "bouncer", "x"
	for in, want := range map[string]int{"203.0.113.10": 200, "192.0.2.200": 404, "nonsense": 400} {
		if code := del(in); code != want {
			t.Errorf("%s: %d, want %d", in, code, want)
		}
	}
	if n != 4 { // a login and three decisions
		t.Errorf("%d calls", n)
	}
	srv.Close()
	if code := del("203.0.113.10"); code != 424 { // not 502: proxies put a page of their own in its place
		t.Errorf("API gone: %d", code)
	}
	w := setup(t)
	if code := w.do("GET", "/api/v1/crowdsec/blocks", "", "10.20.30.4:5000", nil).Code; code != 404 {
		t.Errorf("CrowdSec off: %d", code)
	}
}
