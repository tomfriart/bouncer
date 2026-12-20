package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestShadowDiffs(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	d := ShadowDiff{Day: "2026-12-21", Network: "203.0.113.5/32", Old: "ban", New: "review", OldWhy: "probe", NewWhy: "certain, but a login", Score: 100, First: 10, Last: 10}
	st.SaveShadow([]ShadowDiff{d})
	d.First, d.Last, d.New = 20, 20, "spared"
	st.SaveShadow([]ShadowDiff{d})
	got, err := st.ShadowDiffs(0)
	if err != nil || len(got) != 1 || got[0].First != 10 || got[0].Last != 20 || got[0].New != "spared" {
		t.Fatalf("%+v %v", got, err)
	}
	if got, _ := st.ShadowDiffs(21); len(got) != 0 {
		t.Errorf("since: %+v", got)
	}
	st.PruneShadow(21)
	if got, _ := st.ShadowDiffs(0); len(got) != 0 {
		t.Errorf("after prune: %+v", got)
	}
}

func TestUpgradeFrom021(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old020(t, path)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := migrate(db, upgrades[:3]); err != nil { // as 0.21 left it
		t.Fatal(err)
	}
	db.Close()
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != len(upgrades) {
		t.Fatalf("version %d", v)
	}
	if _, err := os.Stat(path + ".pre-0.22"); err != nil {
		t.Errorf("no backup copy: %v", err)
	}
	if a, _ := st.Allowlist(); len(a) != 1 {
		t.Errorf("allowlist after the upgrade: %q", a)
	}
}
