package readers

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bouncer/event"
)

// crowdsecDB makes a CrowdSec database from its real tables and alerts.
func crowdsecDB(t *testing.T) (*CrowdSec, func(q string)) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crowdsec.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b, err := os.ReadFile("testdata/crowdsec.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(string(b))
	return &CrowdSec{Path: p}, exec
}

func TestCrowdSecEvents(t *testing.T) {
	c, _ := crowdsecDB(t)
	evs, cur, err := c.Poll(context.Background(), "0")
	if err != nil || cur != "15" {
		t.Fatalf("cursor %q, %v", cur, err)
	}
	got := map[string]string{}
	for _, e := range evs {
		if want := map[bool]event.Kind{true: event.WAF, false: event.CrowdSec}[strings.HasPrefix(e.Detail, "vpatch-")]; e.Kind != want || e.Source != "crowdsec" || !json.Valid([]byte(e.Raw)) && len(e.Raw) < event.MaxRaw {
			t.Errorf("event %+v", e)
		}
		got[e.IP+" "+e.Detail] = time.Unix(e.Time, 0).UTC().Format("15:04:05")
	}
	for want, at := range map[string]string{
		"203.0.113.30 by hand, 1 event, ban 1h": "21:22:36",
		"203.0.113.10 http-admin-interface-probing, 3 events, captcha 4h: /wp-login.php, /phpinfo.php, /admin.php": "21:23:07",
		"203.0.113.20 vpatch-env-access, 1 event, blocked: /.env":                                                  "21:23:08",
		"203.0.113.20 appsec-vpatch, 2 events, ban 4h: /.env, /.git/config":                                        "21:23:08",
		"198.51.100.0/24 http-crawl-non_statics, 40 events, ban 4h":                                                "21:30:02",
		"203.0.113.40 ssh-bf, 6 events, simulated":                                                                 "21:30:03",
	} {
		if got[want] != at {
			t.Errorf("no %q at %s", want, at)
		}
	}
	if len(evs) != 13 { // 15 alerts, without the community blocklist and the country
		t.Errorf("%d events: %v", len(evs), got)
	}
	for k := range got {
		if strings.HasPrefix(k, "192.0.2.") {
			t.Errorf("a community blocklist entry came through: %s", k)
		}
	}
}

// as with a log file: old alerts aren't replayed at first, each comes once, and
// a new database is read from its start
func TestCrowdSecCursor(t *testing.T) {
	c, exec := crowdsecDB(t)
	ctx := context.Background()
	evs, cur, err := c.Poll(ctx, "")
	if err != nil || len(evs) != 0 || cur != "15" {
		t.Fatalf("first: %d events, %q, %v", len(evs), cur, err)
	}
	add := `INSERT INTO alerts(created_at,updated_at,scenario,events_count,stopped_at,source_scope,source_value,simulated,kind) VALUES
('2026-12-29 21:40:00+00:00','2026-12-29 21:40:00+00:00','crowdsecurity/ssh-bf',6,'2026-12-29 21:40:00+00:00','ip','203.0.113.41',0,'crowdsec')`
	exec(add)
	if evs, cur, _ = c.Poll(ctx, cur); len(evs) != 1 || cur != "16" || evs[0].IP != "203.0.113.41" {
		t.Fatalf("new alert: %v %q", evs, cur)
	}
	if evs, cur, _ = c.Poll(ctx, cur); len(evs) != 0 || cur != "16" {
		t.Fatalf("again: %v %q", evs, cur)
	}
	exec(`DELETE FROM alerts WHERE id>=15`) // cscli alerts delete: nothing comes twice
	if evs, cur, _ = c.Poll(ctx, cur); len(evs) != 0 || cur != "16" {
		t.Fatalf("after a delete: %v %q", evs, cur)
	}
	exec(add)
	if evs, cur, _ = c.Poll(ctx, cur); len(evs) != 1 || cur != "17" {
		t.Fatalf("after a delete, a new alert: %v %q", evs, cur)
	}
	if evs, cur, _ = c.Poll(ctx, "500"); len(evs) != 13 || cur != "17" {
		t.Fatalf("a new database: %d events, %q", len(evs), cur)
	}
}

func TestCrowdSecLines(t *testing.T) {
	c, _ := crowdsecDB(t)
	lines, cur, err := c.LastLines(3)
	if err != nil || len(lines) != 3 || cur != "15" {
		t.Fatalf("%d lines, %q, %v", len(lines), cur, err)
	}
	if !strings.Contains(lines[0], "appsec-vpatch") || !strings.Contains(lines[2], "ssh-bf") { // oldest first
		t.Errorf("order: %v", lines)
	}
	more, cur, err := c.LinesAfter("13")
	if err != nil || len(more) != 2 || cur != "15" {
		t.Errorf("after 13: %v %q %v", more, cur, err)
	}
	all, _, _ := c.LastLines(100)
	var a struct {
		ID                                      int64
		Time, IP, Scenario, Decision, For, Site string
		Events                                  int
		Paths                                   []string
	}
	if err := json.Unmarshal([]byte(all[3]), &a); err != nil {
		t.Fatal(err)
	}
	if a.ID != 4 || a.IP != "203.0.113.10" || a.Scenario != "crowdsecurity/http-probing" || a.Events != 11 || a.Decision != "captcha" || a.For != "4h" || len(a.Paths) != 5 || a.Time != "2026-12-29T21:23:07Z" {
		t.Errorf("line: %s", all[3])
	}
}

func TestCrowdSecNow(t *testing.T) {
	c, _ := crowdsecDB(t)
	at := time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC)
	n, err := c.Now(at)
	if err != nil {
		t.Fatal(err)
	}
	// blocklist, country and simulated ones are left out; an address counts once
	if n.Alerts != 13 || n.Addresses != 9 || n.Bans != 4 || n.Captchas != 4 || len(n.Blocked) != 8 {
		t.Errorf("%+v", n)
	}
	if n, _ = c.Now(at.Add(30 * time.Hour)); n.Alerts != 0 || len(n.Blocked) != 0 {
		t.Errorf("a day later: %+v", n)
	}
}

func TestCrowdSecTrouble(t *testing.T) {
	c := &CrowdSec{Path: filepath.Join(t.TempDir(), "crowdsec.db")}
	if _, cur, err := c.Poll(context.Background(), "7"); err == nil || cur != "7" || !strings.Contains(err.Error(), "no crowdsec.db") {
		t.Errorf("missing: %q %v", cur, err)
	}
	if _, err := os.Stat(c.Path); err == nil {
		t.Error("bouncer made a database of its own")
	}
	c, exec := crowdsecDB(t)
	exec(`ALTER TABLE alerts RENAME COLUMN source_value TO source`)
	if _, cur, err := c.Poll(context.Background(), "7"); err == nil || cur != "7" || !strings.Contains(err.Error(), "newer CrowdSec") {
		t.Errorf("another layout: %q %v", cur, err)
	}
}
