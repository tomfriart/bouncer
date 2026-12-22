package store

import (
	"path/filepath"
	"testing"
)

func openT(t *testing.T) *Store {
	st, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestReviews(t *testing.T) {
	st := openT(t)
	r := Review{Network: "198.51.100.4/32", Created: 100, Rule: "owndomain", Reason: "12 requests", Why: "no clear sign", Signs: `{"verdict":"unsure"}`, Evidence: []int64{1, 2}}
	if added, err := st.AddReview(r); err != nil || !added {
		t.Fatal(added, err)
	}
	if added, _ := st.AddReview(r); added {
		t.Fatal("added twice while open")
	}
	open, _ := st.OpenReviews()
	if len(open) != 1 || open[0].Network != r.Network || len(open[0].Evidence) != 2 || open[0].Signs != r.Signs || open[0].ID == 0 {
		t.Fatalf("open %+v", open)
	}
	if !st.Reviewing("198.51.100.4/32") || st.Reviewing("203.0.113.1/32") {
		t.Fatal("Reviewing")
	}
	if err := st.DecideReview("198.51.100.4/32", "person", 200); err != nil {
		t.Fatal(err)
	}
	if open, _ := st.OpenReviews(); len(open) != 0 || st.Reviewing("198.51.100.4/32") {
		t.Fatalf("still open %+v", open)
	}
	if err := st.DecideReview("198.51.100.4/32", "ban", 300); err == nil {
		t.Fatal("decided an address with no open review")
	}
	if added, _ := st.AddReview(r); !added {
		t.Fatal("a new review after a decision")
	}
}

func TestPeopleMarks(t *testing.T) {
	st := openT(t)
	if err := st.MarkPerson("198.51.100.4/32", "you marked it as a person", 1000); err != nil {
		t.Fatal(err)
	}
	if why, ok := st.Marked("198.51.100.4/32", 500); !ok || why != "you marked it as a person" {
		t.Fatal(why, ok)
	}
	if _, ok := st.Marked("198.51.100.4/32", 1001); ok {
		t.Fatal("expired mark")
	}
	ps, _ := st.People(500)
	if len(ps) != 1 || ps[0].Until != 1000 {
		t.Fatalf("people %+v", ps)
	}
	st.UnmarkPerson("198.51.100.4/32")
	if _, ok := st.Marked("198.51.100.4/32", 500); ok {
		t.Fatal("unmarked")
	}
}

func TestTriageLogAndWrongBans(t *testing.T) {
	st := openT(t)
	st.LogTriage([]TriageEntry{{Time: 100, Network: "198.51.100.4/32", Rule: "web", Verdict: "person", Why: "a person", Mode: "trial"},
		{Time: 200, Network: "203.0.113.9/32", Rule: "stray", Verdict: "bot", Why: "a bot", Mode: "on"}})
	if l, _ := st.TriageLog(150, ""); len(l) != 1 || l[0].Network != "203.0.113.9/32" {
		t.Fatalf("since 150 %+v", l)
	}
	if l, _ := st.TriageLog(0, "trial"); len(l) != 1 || l[0].Verdict != "person" {
		t.Fatalf("trial %+v", l)
	}
	if !st.Logged("198.51.100.4/32", "web", "person", "trial", 50) || st.Logged("198.51.100.4/32", "web", "person", "trial", 150) || st.Logged("198.51.100.4/32", "web", "person", "on", 50) {
		t.Fatal("Logged")
	}
	st.AddWrongBan("198.51.100.4/32", "owndomain", 100)
	st.AddWrongBan("198.51.100.5/32", "owndomain", 200)
	st.AddWrongBan("198.51.100.6/32", "web", 50)
	if w, _ := st.WrongBans(60, 1000); w["owndomain"] != 2 || w["web"] != 0 {
		t.Fatalf("wrong %v", w)
	}
}

func TestPersonSigns(t *testing.T) {
	st := open(t)
	st.SaveSign("203.0.113.5/32", "login:Jellyfin", 100)
	st.SaveSign("203.0.113.5/32", "login:Jellyfin", 200) // the newer time wins
	st.SaveSign("203.0.113.5/32", "login:Jellyfin", 150)
	st.SaveSign("198.51.100.7/32", "client:Element app", 50)
	got, err := st.Signs(100) // older ones go
	if err != nil || len(got) != 1 || got[0] != (Sign{Network: "203.0.113.5/32", Sign: "login:Jellyfin", At: 200}) {
		t.Fatalf("%+v %v", got, err)
	}
	if all, _ := st.Signs(0); len(all) != 1 {
		t.Fatalf("not pruned: %+v", all)
	}
}

// "A person" marks the address, answers its review and forgets its steps. A ban
// of another kind stays unless it is lifted too.
func TestSayPerson(t *testing.T) {
	st := openT(t)
	const n = "198.51.100.4/32"
	end := int64(160)
	st.PutUnsure(&Ban{Network: n, Source: "rule", Rule: "nohost", Created: 100, Expires: &end, Active: true, Step: 1}, true)
	st.PutBan(&Ban{Network: n, Source: "manual", Created: 120, Active: true})
	st.AddReview(Review{Network: n, Created: 110, Rule: "nohost"})
	for _, lift := range []bool{false, true} {
		if err := st.SayPerson(n, "you marked it", 1000, 130, lift); err != nil {
			t.Fatal(err)
		}
		if b, _ := st.BanByNetwork(n); b.Active == lift {
			t.Errorf("lift %v: %+v", lift, b)
		}
		if why, ok := st.Marked(n, 500); !ok || why != "you marked it" || st.Reviewing(n) {
			t.Errorf("lift %v: marked %v %q, reviewing %v", lift, ok, why, st.Reviewing(n))
		}
		if step, _, _ := st.Step(n); step != 0 {
			t.Errorf("step %d", step)
		}
	}
	if ds, _ := st.DecidedReviews(0); len(ds) != 1 || ds[0].Verdict != "person" {
		t.Errorf("decided %+v", ds)
	}
}
