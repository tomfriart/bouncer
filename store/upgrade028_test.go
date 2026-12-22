package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bouncer/event"
)

func TestEventsKeepWhatTheyAsked(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{
		{Time: 1, Kind: event.NoHost, IP: "203.0.113.1", Detail: "old.example.com", Host: "old.example.com", Page: "/blog", Raw: "line"},
		{Time: 2, Kind: event.SSH, IP: "203.0.113.1", Detail: "root", Conn: "50122", Tried: true, Raw: "line"},
	})
	for _, q := range []EventQuery{{}, {NoRaw: true}} {
		evs, err := s.Events(q)
		if err != nil || len(evs) != 2 {
			t.Fatalf("%v %v", evs, err)
		}
		if e := evs[0]; e.Conn != "50122" || !e.Tried || e.Host != "" || e.Page != "" {
			t.Errorf("ssh %+v", e)
		}
		if e := evs[1]; e.Host != "old.example.com" || e.Page != "/blog" || e.Conn != "" || e.Tried {
			t.Errorf("web %+v", e)
		}
	}
}

// old027 writes a database the way 0.27.3 left it: version 5, with a running
// ban, a review that waits for the owner, and log lines cut at 1,000 bytes. It
// answers when that was.
func old027(t *testing.T, path string) int64 {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	if err := migrate(db, upgrades[:5]); err != nil {
		t.Fatal(err)
	}
	now := nowUnix()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	line := `{"ClientAddr":"203.0.113.5:1","RequestHost":"Old.Example.com","RequestPath":"/Blog?x=1","RouterName":"","request_User-Agent":"` + strings.Repeat("x", 1500) + `"}`
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	ins := `INSERT INTO events(id,time,kind,ip,addr,ipnum,detail,source,raw) VALUES(?,?,?,?,?,1,?,?,?)`
	exec(ins, 1, now-60, "nohost", "203.0.113.5", "203.0.113.5", "Old.Example.com", "traefik", event.Clean(line))
	exec(ins, 2, now-60, "ssh", "203.0.113.6", "203.0.113.6", "root", "sshd", "Failed password for root from 203.0.113.6 port 9 ssh2")
	exec(ins, 3, now-40*86400, "nohost", "203.0.113.5", "203.0.113.5", "Old.Example.com", "traefik", event.Clean(line))
	for i := 4; i < 1300; i++ { // more than one batch
		exec(ins, i, now-50, "web", "203.0.113.7", "203.0.113.7", "404 /x", "traefik", `{"RequestHost":"app.example.com","RequestPath":"/X"}`)
	}
	exec(`INSERT INTO bans(network,source,rule,reason,note,created,expires,active,evidence,strikes,started) VALUES('203.0.113.40/32','rule','web','40 refused web requests within 10 minutes','',?,?,1,'[1]',1,?)`,
		now-3600, now+86400*2, now-3600)
	exec(`CREATE TABLE IF NOT EXISTS short_bans(network TEXT PRIMARY KEY)`)
	exec(`INSERT INTO short_bans(network) VALUES('203.0.113.40/32')`)
	exec(`INSERT INTO modes(scope,mode) VALUES('rule:multi','off'),('rule:web','watch')`)
	exec(`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence) VALUES('192.0.2.140/32',?,'nohost','r','w','{}','[1]')`, now-1800)
	for i, h := range [][3]string{{"banned", "banned", "0.19 engine"}, {"pardoned", "unbanned by the owner", "0.19 engine"}, {"watching", "score 60", "new engine"}, {"banned", "imported from 0.19", "upgrade"}} {
		exec(`INSERT INTO case_history(network,at,from_,to_,reason,by_) VALUES('198.51.100.9/32',?,'',?,?,?)`, i, h[0], h[1], h[2])
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return now
}

func TestUpgrade028(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	then := old027(t, path)
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != 6 {
		t.Fatalf("version %d", v)
	}
	if _, err := os.Stat(path + ".pre-0.28"); err != nil {
		t.Errorf("no backup copy: %v", err)
	}
	b, _ := st.BanByNetwork("203.0.113.40/32")
	if b == nil || !b.Active || b.Expires == nil || *b.Expires != then+86400*2 || b.Strikes != 1 || b.Step != 0 {
		t.Errorf("the running ban: %+v", b)
	}
	if rs, _ := st.OpenReviews(); len(rs) != 1 || rs[0].Network != "192.0.2.140/32" {
		t.Errorf("the open review: %+v", rs)
	}
	var n int
	st.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='short_bans'`).Scan(&n)
	if n != 0 {
		t.Error("short_bans is still there")
	}
	if ms, _ := st.Modes(); ms["rule:multi"].Mode != "" || ms["rule:web"].Mode != "watch" {
		t.Errorf("modes %+v", ms)
	}
	h, _ := st.CaseHistory("198.51.100.9/32")
	var by []string
	for _, e := range h {
		by = append(by, e.Reason+" · "+e.By)
	}
	if want := []string{"banned · bouncer", "unbanned · you", "score 60 · bouncer", "imported from 0.19 · upgrade"}; !slices.Equal(by, want) {
		t.Errorf("history %q", by)
	}
	evs, err := st.Events(EventQuery{})
	if err != nil || len(evs) != 1299 {
		t.Fatalf("%d events, %v", len(evs), err)
	}
	for _, e := range evs {
		want := [2]string{"app.example.com", "/x"}
		switch e.ID {
		case 1:
			want = [2]string{"old.example.com", "/blog"}
		case 2, 3: // SSH lines, and what is too old for any rule, stay as they are
			want = [2]string{}
		}
		if got := [2]string{e.Host, e.Page}; got != want {
			t.Fatalf("event %d: %q, want %q", e.ID, got, want)
		}
	}
}
