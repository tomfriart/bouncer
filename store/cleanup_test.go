package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func hasTable(t *testing.T, s *Store, name string) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// 0.26 drops what only the rules engine and a rollback to 0.19.1 used.
func TestUpgradeTo026(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old020(t, path)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db, upgrades[:4]); err != nil { // as 0.25 left it
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO shadow_diffs VALUES('d','203.0.113.5/32','ban','review','','',100,1,1)`,
		`INSERT INTO settings(id,json) VALUES(1,'{"engine":"rules"}') ON CONFLICT(id) DO UPDATE SET json=excluded.json`,
		`INSERT INTO kv(key,value) VALUES('portoff','{}') ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != len(upgrades) || v != 5 {
		t.Fatalf("version %d", v)
	}
	if _, err := os.Stat(path + ".pre-0.26"); err != nil {
		t.Errorf("no backup copy: %v", err)
	}
	for _, tb := range []string{"allow", "people", "shadow_diffs"} {
		if hasTable(t, st, tb) {
			t.Errorf("%s still there", tb)
		}
	}
	var n int
	st.db.QueryRow(`SELECT count(*) FROM kv WHERE key IN ('off','portoff')`).Scan(&n)
	if n != 0 {
		t.Errorf("0.19.1's switches still kept: %d", n)
	}
	if s, _ := st.Settings(); s.Engine != "new" {
		t.Errorf("engine %q", s.Engine)
	}
	if a, _ := st.Allowlist(); len(a) != 1 {
		t.Errorf("allowlist after the upgrade: %q", a)
	}
	// a change to the never-ban list no longer writes 0.19.1's tables
	if err := st.MarkPerson("198.51.100.9/32", "a person", nowUnix()+86400); err != nil {
		t.Fatal(err)
	}
	if hasTable(t, st, "people") {
		t.Error("people came back")
	}
}

// A new database never has them.
func TestNewDatabaseClean(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	for _, tb := range []string{"allow", "people", "shadow_diffs"} {
		if hasTable(t, st, tb) {
			t.Errorf("%s in a new database", tb)
		}
	}
}
