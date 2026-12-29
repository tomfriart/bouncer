package engine

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bouncer/event"
	"bouncer/home"
	"bouncer/readers"
)

func crowdsecSample(t *testing.T) (*readers.CrowdSec, func(q string, args ...any)) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crowdsec.db")
	db, err := sql.Open("sqlite", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	b, err := os.ReadFile("../readers/testdata/crowdsec.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(string(b))
	return &readers.CrowdSec{Path: p}, exec
}

// CrowdSec knows nothing of the never-ban list: the owner hears when it blocks
// their home, also when that comes from its community blocklist.
func TestCrowdSecBlocksHome(t *testing.T) {
	v := setup(t, true)
	c, exec := crowdsecSample(t)
	exec(`DELETE FROM decisions`)
	stamp := func(s int64) string { return time.Unix(s, 0).UTC().Format("2006-01-02 15:04:05+00:00") }
	block := func(value, scope, origin string) {
		exec(`INSERT INTO decisions(created_at,updated_at,until,scenario,type,scope,value,origin,simulated) VALUES(?,?,?,'crowdsecurity/http-probing','captcha',?,?,?,0)`,
			stamp(v.now), stamp(v.now), stamp(v.now+4*3600), scope, value, origin)
	}
	v.e.CrowdSec = c
	v.e.Home = &home.Resolver{Names: []string{"home.example.net"}, KV: v.st, Now: func() int64 { return v.now },
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.77"), netip.MustParseAddr("2001:db8:7::1")}, nil
		}}
	v.e.Home.Refresh(v.ctx)
	block("203.0.113.9", "Ip", "crowdsec")
	v.e.WatchCrowdSec(v.ctx)
	if len(v.e.OwnBlocks()) != 0 || len(*v.sent) != 0 {
		t.Fatalf("a stranger: %+v %+v", v.e.OwnBlocks(), *v.sent)
	}
	block("192.0.2.77", "Ip", "CAPI")
	v.e.WatchCrowdSec(v.ctx)
	v.e.WatchCrowdSec(v.ctx)
	if own := v.e.OwnBlocks(); len(own) != 1 || own[0].Kind != "home" || !own[0].List {
		t.Fatalf("home: %+v", own)
	}
	if len(*v.sent) != 1 || (*v.sent)[0].title != "CrowdSec blocks your home connection" || !strings.Contains((*v.sent)[0].text, "192.0.2.77: captcha until") {
		t.Fatalf("sent %+v", *v.sent)
	}
	exec(`DELETE FROM decisions WHERE value='192.0.2.77'`)
	v.e.WatchCrowdSec(v.ctx)
	if len(v.e.OwnBlocks()) != 0 || len(*v.sent) != 2 || !strings.HasPrefix((*v.sent)[1].title, "Resolved") {
		t.Fatalf("over: %+v", *v.sent)
	}
	block("2001:db8:7::abcd", "Ip", "crowdsec") // another device at home, in the same /64
	block("192.0.0.0/20", "Range", "crowdsec")
	v.e.WatchCrowdSec(v.ctx)
	if own := v.e.OwnBlocks(); len(own) != 2 {
		t.Fatalf("home's /64, and a range around it: %+v", own)
	}
	// a database that can't be read changes nothing
	v.e.CrowdSec = &readers.CrowdSec{Path: "/nonexistent"}
	v.e.WatchCrowdSec(v.ctx)
	if len(v.e.OwnBlocks()) != 2 {
		t.Fatal("forgot them when the database was gone")
	}
}

// What its web firewall blocks counts, as uncertain evidence: three within the
// hour ban for a minute at first. Its other alerts never do.
func TestCrowdSecFirewallCounts(t *testing.T) {
	v := setup(t, false)
	add := func(ip string, kind event.Kind, n int) {
		var evs []event.Event
		for i := range n {
			evs = append(evs, event.Event{Time: v.now, Kind: kind, IP: ip, Page: fmt.Sprintf("/x%c", 'a'+i%26), Detail: "vpatch-x, 1 event, blocked: /x", Source: "crowdsec"})
		}
		if _, err := v.st.AddEvents("crowdsec", "1", evs); err != nil {
			t.Fatal(err)
		}
	}
	add("203.0.113.21", event.WAF, 2)
	add("203.0.113.22", event.WAF, 3)
	add("203.0.113.23", event.CrowdSec, 100)
	for range 20 { // the same page again: a person reloading one it blocks by mistake
		add("203.0.113.24", event.WAF, 1)
	}
	if _, err := v.e.Evaluate(v.ctx); err != nil {
		t.Fatal(err)
	}
	bans, err := v.st.ActiveBans()
	if err != nil || len(bans) != 1 {
		t.Fatalf("bans %+v %v", bans, err)
	}
	b := bans[0]
	if b.Network != "203.0.113.22/32" || b.Rule != "waf" || b.Expires == nil || *b.Expires-b.Created != 60 || !strings.Contains(b.Reason, "3 different requests blocked by CrowdSec's web firewall within 60 minutes") {
		t.Fatalf("ban %+v", b)
	}
	stats, err := v.st.BanStats(bans)
	if err != nil || len(stats[b.Network]) != 1 || stats[b.Network][0].N != 3 {
		t.Fatalf("attempts %+v %v", stats, err)
	}
	add("203.0.113.22", event.Probe, 2) // the same requests in Traefik's log
	if stats, _ = v.st.BanStats(bans); len(stats[b.Network]) != 1 || stats[b.Network][0].Kind != "probe" {
		t.Fatalf("counted twice: %+v", stats)
	}
}
