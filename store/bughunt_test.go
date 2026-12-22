package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	"bouncer/event"
)

// Learning reads the evidence of every probe ban there ever was: more ids than
// one SQLite question can hold.
func TestEventsByManyIDs(t *testing.T) {
	s := open(t)
	if _, err := s.AddEvents("traefik", "1", []event.Event{
		{Time: 100, Kind: event.Probe, IP: "203.0.113.5", Detail: "/a", Source: "traefik"},
		{Time: 200, Kind: event.Probe, IP: "203.0.113.5", Detail: "/b", Source: "traefik"},
	}); err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 40000)
	for i := range ids {
		ids[i] = int64(i + 1)
	}
	ids[0], ids[39999] = ids[39999], ids[0] // the two that exist: far apart
	evs, err := s.EventsByID(ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 || evs[0].Detail != "/b" || evs[1].Detail != "/a" {
		t.Fatalf("%+v", evs)
	}
}

// A review that closed by itself wasn't answered by you.
func TestDecidedReviewsSaysWho(t *testing.T) {
	s := open(t)
	for i, outcome := range []string{"ban", "person", "person: logged in to Jellyfin", "allowed: your allowlist", "banned: 203.0.113.0/24"} {
		n := "203.0.113." + string(rune('1'+i)) + "/32"
		if _, err := s.AddReview(Review{Network: n, Created: 100, Rule: "web", Reason: "40 error answers", Why: "why"}); err != nil {
			t.Fatal(err)
		}
		if err := s.DecideReview(n, outcome, int64(200-i)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.DecidedReviews(0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Verdict != "bot" || got[1].Verdict != "person" {
		t.Fatalf("yours: %+v", got)
	}
}

// The copy made before an upgrade gets its name only when it is whole: one that
// stopped halfway (a full disk, a restart) must not pass for a good one.
func TestCopyBeforeUpgradeIsWhole(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old027(t, path)
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE big AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<60) SELECT randomblob(1000000) AS b FROM n`); err != nil {
		t.Fatal(err)
	}
	dst := path + ".pre-0.28"
	os.WriteFile(dst+".tmp", []byte("half a copy"), 0o600) // from an earlier try
	done := make(chan error, 1)
	go func() { done <- backup(db, path) }()
	var first int64
	for first == 0 {
		if fi, err := os.Stat(dst); err == nil {
			first = fi.Size() + 1
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			done <- nil
		default:
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if first-1 != fi.Size() {
		t.Fatalf("the copy had its name at %d of %d bytes", first-1, fi.Size())
	}
	if _, err := os.Stat(dst + ".tmp"); err == nil {
		t.Fatal("left its temporary file")
	}
}
