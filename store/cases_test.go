package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func openAt(t *testing.T, path string) *Store {
	t.Helper()
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func caseState(t *testing.T, st *Store, n string) string {
	t.Helper()
	c, err := st.Case(n)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		return ""
	}
	return c.State
}

func historyLen(t *testing.T, st *Store, n string) int {
	t.Helper()
	h, err := st.CaseHistory(n)
	if err != nil {
		t.Fatal(err)
	}
	return len(h)
}

func TestNewDatabaseIsLatestVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != len(upgrades) {
		t.Fatalf("version %d, want %d", v, len(upgrades))
	}
	st.Close()
	st2 := openAt(t, path) // again: nothing to do
	if v := st2.SchemaVersion(); v != len(upgrades) {
		t.Fatalf("reopened at version %d", v)
	}
	if _, err := os.Stat(path + ".pre-0.20"); err == nil {
		t.Fatal("a new database needs no backup copy")
	}
}

// old019 writes a database the way 0.19.1 left it: its tables, no version.
func old019(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO bans(network,source,rule,reason,note,created,expires,active,unbanned,evidence,strikes,started,handset) VALUES(?,?,?,?,?,?,?,?,?,'[]',?,?,?)`
	exp := int64(5000)
	for _, b := range []struct {
		net, src         string
		exp              *int64
		active           int
		unbanned         any
		strikes, handset int
	}{
		{"203.0.113.40", "rule", &exp, 1, nil, 1, 0},     // banned
		{"198.51.100.23", "rule", &exp, 0, 900, 2, 0},    // ended: expired, strikes kept
		{"192.0.2.201", "rule", &exp, 0, 950, 0, 0},      // pardoned: owner lifted it
		{"2001:db8:4::/64", "manual", nil, 1, nil, 0, 0}, // banned by hand, for good
		{"198.51.100.77", "rule", &exp, 1, nil, 1, 1},    // banned, end date set by hand
		{"203.0.113.150", "rule", &exp, 1, nil, 1, 0},    // banned, short on purpose
	} {
		if _, err := db.Exec(ins, b.net, b.src, "probe", "r", "", 100, b.exp, b.active, b.unbanned, b.strikes, 100, b.handset); err != nil {
			t.Fatal(err)
		}
	}
	db.Exec(`INSERT INTO short_bans(network) VALUES('203.0.113.150')`)
	db.Exec(`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence) VALUES('192.0.2.140',200,'names','r','w','{}','[]')`)
	db.Exec(`INSERT INTO reviews(network,created,rule,reason,why,signs,evidence,decided,outcome) VALUES('192.0.2.33',150,'names','r','w','{}','[]',160,'person')`)
}

func TestUpgradeFrom019(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old019(t, path)
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != len(upgrades) {
		t.Fatalf("version %d", v)
	}
	for n, want := range map[string]string{
		"203.0.113.40":    "banned",
		"198.51.100.23":   "ended",
		"192.0.2.201":     "pardoned",
		"2001:db8:4::/64": "banned",
		"198.51.100.77":   "banned",
		"203.0.113.150":   "banned",
		"192.0.2.140":     "review",
		"192.0.2.33":      "", // a decided review with no ban: nothing to remember
	} {
		if got := caseState(t, st, n); got != want {
			t.Errorf("%s: %q, want %q", n, got, want)
		}
	}
	for n, want := range map[string]string{
		"203.0.113.40": "rule", "2001:db8:4::/64": "manual", "198.51.100.77": "hand", "203.0.113.150": "short",
	} {
		c, _ := st.Case(n)
		if c.Length != want {
			t.Errorf("%s length %q, want %q", n, c.Length, want)
		}
	}
	c, _ := st.Case("198.51.100.23")
	if c.Strikes != 2 || c.BanEnd == nil || *c.BanEnd != 5000 || c.BanStart != 100 {
		t.Errorf("ended case %+v", c)
	}
	h, _ := st.CaseHistory("203.0.113.40")
	if len(h) != 1 || h[0].From != "" || h[0].To != "banned" || h[0].Reason != "imported from 0.19" {
		t.Errorf("history %+v", h)
	}
	if _, err := os.Stat(path + ".pre-0.20"); err != nil {
		t.Errorf("no backup copy: %v", err)
	}
	st.Close()
	st = openAt(t, path) // reopen: no second import
	if n := historyLen(t, st, "203.0.113.40"); n != 1 {
		t.Errorf("history after reopen: %d rows", n)
	}
}

func TestFailedUpgradeChangesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old019(t, path)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	bad := append(append([]upgrade{}, upgrades...), func(tx *sql.Tx) error {
		if _, err := tx.Exec(`CREATE TABLE half_done(x)`); err != nil {
			return err
		}
		return errors.New("boom")
	})
	if err := migrate(db, bad); err == nil {
		t.Fatal("no error from a failing step")
	}
	var v string
	db.QueryRow(`SELECT value FROM kv WHERE key='schema_version'`).Scan(&v)
	if v != fmt.Sprint(len(upgrades)) {
		t.Fatalf("version %q after the failing step", v)
	}
	var n int
	db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name='half_done'`).Scan(&n)
	if n != 0 {
		t.Fatal("the failing step's change was kept")
	}
	// A database newer than this bouncer is refused.
	db.Exec(`UPDATE kv SET value='99' WHERE key='schema_version'`)
	if err := migrate(db, upgrades); err == nil {
		t.Fatal("a newer database was accepted")
	}
}

func TestCasesFollowBansAndReviews(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	n := "203.0.113.9"
	exp := int64(9000)
	steps := []struct {
		name string
		do   func() error
		want string
	}{
		{"review opened", func() error { _, err := st.AddReview(Review{Network: n, Created: 10, Rule: "names"}); return err }, "review"},
		{"review decided", func() error { return st.DecideReview(n, "ban", 20) }, "watching"},
		{"banned", func() error {
			return st.PutBan(&Ban{Network: n, Source: "rule", Created: 30, Expires: &exp, Active: true, Strikes: 1})
		}, "banned"},
		{"short", func() error { return st.SetShort(n, true) }, "banned"},
		{"expired", func() error { return st.Unban(n, 40) }, "ended"},
		{"banned again", func() error {
			return st.PutBan(&Ban{Network: n, Source: "rule", Created: 50, Expires: &exp, Active: true, Strikes: 2})
		}, "banned"},
		{"lifted", func() error { _, err := st.LiftMany([]string{n}, 60); return err }, "pardoned"},
	}
	rows := 0
	for _, s := range steps {
		before := caseState(t, st, n)
		if err := s.do(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		if got := caseState(t, st, n); got != s.want {
			t.Fatalf("%s: state %q, want %q", s.name, got, s.want)
		}
		if before != s.want {
			rows++
		}
		if h := historyLen(t, st, n); h != rows {
			t.Fatalf("%s: %d history rows, want %d", s.name, h, rows)
		}
	}
	c, _ := st.Case(n)
	if c.Length != "short" || c.Strikes != 0 {
		t.Errorf("case %+v", c)
	}
	h, _ := st.CaseHistory(n)
	if h[len(h)-1].From != "banned" || h[len(h)-1].At != 60 {
		t.Errorf("last history row %+v", h[len(h)-1])
	}
	// Unban then ResetStrikes: the owner's lift ends as pardoned.
	m := "198.51.100.5"
	st.PutBan(&Ban{Network: m, Source: "rule", Created: 1, Expires: &exp, Active: true, Strikes: 1})
	st.Unban(m, 70)
	st.ResetStrikes(m)
	if got := caseState(t, st, m); got != "pardoned" {
		t.Fatalf("unban + reset: %q", got)
	}
	// A wrong ban is noted on the case's history.
	if err := st.AddWrongBan(m, "probe", 80); err != nil {
		t.Fatal(err)
	}
	if got := caseState(t, st, m); got != "pardoned" {
		t.Fatalf("after wrong ban: %q", got)
	}
}

func TestBannedCasesMatchActiveBans(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	r := rand.New(rand.NewSource(7))
	nets := []string{"192.0.2.1", "192.0.2.2", "198.51.100.3", "203.0.113.4", "2001:db8::5/128", "198.51.100.0/24"}
	exp := int64(1 << 40)
	for i := int64(1); i <= 400; i++ {
		n := nets[r.Intn(len(nets))]
		var err error
		switch r.Intn(7) {
		case 0, 1:
			err = st.PutBan(&Ban{Network: n, Source: "rule", Created: i, Expires: &exp, Active: true, Strikes: 1 + r.Intn(3)})
		case 2:
			err = st.Unban(n, i)
		case 3:
			err = st.ResetStrikes(n)
		case 4:
			_, err = st.AddReview(Review{Network: n, Created: i, Rule: "names"})
		case 5:
			st.DecideReview(n, "person", i) // no open review is fine here
		case 6:
			_, err = st.LiftMany([]string{n}, i)
		}
		if err != nil {
			t.Fatal(err)
		}
		active, _ := st.ActiveBans()
		want := map[string]bool{}
		for _, b := range active {
			want[b.Network] = true
		}
		for _, n := range nets {
			if got := caseState(t, st, n) == "banned"; got != want[n] {
				t.Fatalf("step %d: %s banned case %v, active ban %v", i, n, got, want[n])
			}
		}
	}
	// History is only appended, and each row starts where the last one ended.
	for _, n := range nets {
		h, _ := st.CaseHistory(n)
		for i := 1; i < len(h); i++ {
			if h[i].ID <= h[i-1].ID || h[i].From != h[i-1].To {
				t.Fatalf("%s history broken at %d: %+v", n, i, h)
			}
		}
	}
}

// The new engine's scores: an address from 50 gets a watching record; a
// record's score follows; one quiet for 30 days is forgotten.
func TestNoteScores(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	st.PutBan(&Ban{Network: "203.0.113.1/32", Source: "rule", Created: 10, Started: 10, Active: true, Strikes: 1})
	if err := st.NoteScores(map[string]int{"203.0.113.1/32": 120, "198.51.100.2/32": 60}, 100); err != nil {
		t.Fatal(err)
	}
	if c, _ := st.Case("198.51.100.2/32"); c == nil || c.State != "watching" || c.Score != 60 {
		t.Fatalf("new record %+v", c)
	}
	if c, _ := st.Case("203.0.113.1/32"); c == nil || c.State != "banned" || c.Score != 120 {
		t.Fatalf("banned record %+v", c)
	}
	if h, _ := st.CaseHistory("198.51.100.2/32"); len(h) != 1 || h[0].To != "watching" {
		t.Fatalf("history %+v", h)
	}
	st.NoteScores(map[string]int{}, 200) // nothing now: the scores go to 0
	if c, _ := st.Case("198.51.100.2/32"); c == nil || c.Score != 0 {
		t.Fatalf("score kept %+v", c)
	}
	st.NoteScores(map[string]int{}, 200+30*86400+1)
	if c, _ := st.Case("198.51.100.2/32"); c != nil {
		t.Fatalf("not forgotten %+v", c)
	}
	if c, _ := st.Case("203.0.113.1/32"); c == nil {
		t.Fatal("a ban's record forgotten")
	}
}

// Review finding 6: the prune forgets only the new engine's own records.
func TestNoteScoresKeepsReviewHistory(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	st.AddReview(Review{Network: "198.51.100.3/32", Created: 10, Rule: "web", Reason: "web", Why: "unsure"})
	st.DecideReview("198.51.100.3/32", "person", 20)
	st.NoteScores(map[string]int{}, 20+31*86400)
	if h, _ := st.CaseHistory("198.51.100.3/32"); len(h) == 0 {
		t.Fatal("review history forgotten")
	}
}
