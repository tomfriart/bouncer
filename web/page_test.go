package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"bouncer/event"
	"bouncer/store"
)

type pageResp[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Offset int `json:"offset"`
	Limit  int `json:"limit"`
}

// manyBans puts n bans in one go: active ones, every 3rd ended, every 5th pardoned.
func manyBans(t *testing.T, st *store.Store, n int) {
	t.Helper()
	at := now() - int64(n)
	var bs []*store.Ban
	for i := 0; i < n; i++ {
		b := &store.Ban{Network: fmt.Sprintf("2001:db8::%x/128", i+1), Source: "rule", Rule: "probe", Reason: fmt.Sprintf("probe %d", i), Created: at + int64(i), Active: true}
		switch {
		case i%5 == 0:
			u := at + int64(i) + 10
			b.Active, b.Unbanned = false, &u
		case i%3 == 0:
			e := at + int64(i) + 10
			b.Active, b.Expires = false, &e
		}
		bs = append(bs, b)
	}
	if err := st.PutBans(bs); err != nil {
		t.Fatal(err)
	}
}

// 20,000 bans: one page of 25 by default, newest first, the right totals.
func TestBansPaged(t *testing.T) {
	v := setup(t)
	manyBans(t, v.st, 20000)
	start := time.Now()
	var p pageResp[banRow]
	v.get(t, "/api/v1/bans?limit=0&offset=0", &p)
	if len(p.Items) != 25 || p.Limit != 25 || p.Total != 10667 { // not every 3rd nor 5th: 20000 - 4000 - 5333
		t.Fatalf("default page: %d items, limit %d, total %d", len(p.Items), p.Limit, p.Total)
	}
	if p.Items[0].Created < p.Items[1].Created {
		t.Error("not newest first")
	}
	if d := time.Since(start); !raceOn && d > time.Second { // one request
		t.Errorf("took %v", d)
	}
	v.get(t, "/api/v1/bans?limit=500&offset=50", &p)
	if len(p.Items) != 200 || p.Offset != 50 {
		t.Errorf("capped page: %d from %d", len(p.Items), p.Offset)
	}
	v.get(t, "/api/v1/bans?limit=25&state=pardoned&offset=0", &p)
	if p.Total != 4000 || p.Items[0].Active {
		t.Errorf("pardoned: %d", p.Total)
	}
	v.get(t, "/api/v1/bans?limit=25&state=ended&offset=0", &p)
	if p.Total != 5333 {
		t.Errorf("ended: %d", p.Total)
	}
	v.get(t, "/api/v1/bans?limit=25&q=probe+1999&offset=0", &p) // 1999, 19990..19999
	if p.Total == 0 || p.Total > 11 {
		t.Errorf("search: %d", p.Total)
	}
	var old []banRow // without limit: the list as before
	v.get(t, "/api/v1/bans", &old)
	if len(old) != 10667 {
		t.Errorf("old answer: %d", len(old))
	}
	if w := v.do("GET", "/api/v1/bans?limit=25&state=gone&offset=0", "", lan, nil); w.Code != 400 {
		t.Errorf("unknown state: %d", w.Code)
	}
}

// bulk runs one insert per i in a transaction.
func bulk(t *testing.T, st *store.Store, n int, q string, args func(i int) []any) {
	t.Helper()
	tx, err := st.DB().Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := tx.Exec(q, args(i)...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func TestReviewNeverShadowPaged(t *testing.T) {
	v := setup(t)
	at := now()
	bulk(t, v.st, 5000, `INSERT INTO reviews(network,created,rule,reason,why,signs,evidence) VALUES(?,?,?,?,?,?,?)`, func(i int) []any {
		return []any{fmt.Sprintf("2001:db8:1::%x/128", i+1), at - int64(i), "web", fmt.Sprintf("web %d", i), "w", "{}", "[]"}
	})
	bulk(t, v.st, 5000, `INSERT INTO never_ban(entry,kind,note,until,added) VALUES(?,?,?,?,?)`, func(i int) []any {
		return []any{fmt.Sprintf("2001:db8:2::%x/128", i+1), store.KindPerson, fmt.Sprintf("person %d", i), at + 86400, at}
	})
	day := time.Unix(at, 0).UTC().Format("2006-01-02")
	bulk(t, v.st, 5000, `INSERT INTO shadow_diffs(day,network,old,new,old_why,new_why,score,first,last) VALUES(?,?,?,?,?,?,?,?,?)`, func(i int) []any {
		return []any{day, fmt.Sprintf("2001:db8:3::%x/128", i+1), "leave", "ban", "", fmt.Sprintf("why %d", i), 100, at - int64(i), at - int64(i)}
	})
	start := time.Now()
	var rv pageResp[reviewCard]
	v.get(t, "/api/v1/review?limit=25&offset=0", &rv)
	if len(rv.Items) != 25 || rv.Total != 5000 {
		t.Errorf("review: %d of %d", len(rv.Items), rv.Total)
	}
	v.get(t, "/api/v1/review?limit=25&q=web+4999&offset=0", &rv)
	if rv.Total != 1 {
		t.Errorf("review search: %d", rv.Total)
	}
	var nb pageResp[neverBanRow]
	v.get(t, "/api/v1/neverban?limit=25&kind=person&offset=0", &nb)
	if len(nb.Items) != 25 || nb.Total != 5000 {
		t.Errorf("never ban: %d of %d", len(nb.Items), nb.Total)
	}
	v.get(t, "/api/v1/neverban?limit=25&q=person+4999&offset=0", &nb)
	if nb.Total != 1 {
		t.Errorf("never ban search: %d", nb.Total)
	}
	var sd pageResp[store.ShadowDiff]
	v.get(t, "/api/v1/shadow?days=7&limit=25&offset=4990", &sd)
	if len(sd.Items) != 10 || sd.Total != 5000 {
		t.Errorf("shadow: %d of %d", len(sd.Items), sd.Total)
	}
	if d := time.Since(start); !raceOn && d > 5*time.Second { // 5 requests
		t.Errorf("took %v", d)
	}
}

// 100,000 events: one page with each event's result now and its worth.
func TestActivityPaged(t *testing.T) {
	v := setup(t)
	at := now() - 200000
	var evs []event.Event
	for i := 0; i < 100000; i++ {
		evs = append(evs, event.Event{Time: at + int64(i), Kind: event.SSH, IP: fmt.Sprintf("2001:db8::%x", i%5000+1), Detail: "root", Source: "sshd"})
	}
	if _, err := v.st.AddEvents("sshd", "", evs); err != nil {
		t.Fatal(err)
	}
	if err := v.st.PutBan(&store.Ban{Network: "2001:db8::1388/128", Source: "rule", Rule: "ssh", Reason: "r", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var p pageResp[activityRow]
	v.get(t, "/api/v1/activity?limit=25&kind=ssh&offset=0", &p)
	if len(p.Items) != 25 || p.Total != 100000 {
		t.Fatalf("page: %d of %d", len(p.Items), p.Total)
	}
	if p.Items[0].Worth != 20 || p.Items[0].Raw != "" {
		t.Errorf("first %+v", p.Items[0])
	}
	v.get(t, "/api/v1/activity?limit=200&q=2001:db8::1388&offset=0", &p) // the last address only
	found := false
	for _, r := range p.Items {
		if r.IP == "2001:db8::1388" {
			found = r.Result == "banned"
		}
	}
	if !found {
		t.Error("no banned result for 2001:db8::1388")
	}
	v.get(t, "/api/v1/activity?limit=25&hours=1&offset=0", &p)
	if p.Total != 0 {
		t.Errorf("last hour: %d", p.Total)
	}
	if d := time.Since(start); !raceOn && d > 3*time.Second { // 3 requests
		t.Errorf("took %v", d)
	}
	var old struct{ Events []json.RawMessage }
	v.get(t, "/api/v1/activity", &old) // the old answer: 200 newest
	if len(old.Events) != 200 {
		t.Errorf("old: %d", len(old.Events))
	}
}

// export=csv: the whole filtered list, not a page.
func TestExportCSV(t *testing.T) {
	v := setup(t)
	manyBans(t, v.st, 600)
	var evs []event.Event
	for i := 0; i < 300; i++ {
		evs = append(evs, event.Event{Time: now() - int64(i), Kind: event.Probe, IP: "203.0.113.40", Detail: fmt.Sprintf("/p%d", i), Source: "traefik"})
	}
	if _, err := v.st.AddEvents("traefik", "", evs); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]struct {
		head string
		rows int
	}{
		"/api/v1/bans?export=csv&state=pardoned":    {"network,state,rule,reason,created,ends,country,owner", 120},
		"/api/v1/activity?export=csv&kind=probe":    {"time,kind,address,detail,source,country", 300},
		"/api/v1/neverban?export=csv&kind=reserved": {"entry,kind,note,until,on", -1},
		"/api/v1/shadow?export=csv&days=7":          {"day,network,old,new,why,score", 0},
		"/api/v1/review?export=csv":                 {"network,created,rule,reason,why", 0},
	} {
		w := v.do("GET", path, "", lan, nil)
		lines := strings.Split(strings.TrimSpace(w.Body.String()), "\n")
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/csv") || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
			t.Errorf("%s: %d %q", path, w.Code, w.Header())
			continue
		}
		if strings.TrimSpace(lines[0]) != want.head || want.rows >= 0 && len(lines)-1 != want.rows || want.rows < 0 && len(lines) < 2 {
			t.Errorf("%s: head %q, %d rows", path, lines[0], len(lines)-1)
		}
	}
}

// A page of reviews carries the last decisions too, 20 at most.
func TestReviewPageDecided(t *testing.T) {
	v := setup(t)
	var es []store.TriageEntry
	for i := 0; i < 30; i++ {
		es = append(es, store.TriageEntry{Time: now() - int64(i), Network: fmt.Sprintf("203.0.113.%d/32", i+1), Rule: "web", Verdict: "bot", Why: "probes", Mode: "on"})
	}
	if err := v.st.LogTriage(es); err != nil {
		t.Fatal(err)
	}
	var p struct{ Decided []store.TriageEntry }
	v.get(t, "/api/v1/review?offset=0", &p)
	if len(p.Decided) != 20 || p.Decided[0].Network != "203.0.113.1/32" {
		t.Errorf("decided: %d", len(p.Decided))
	}
}

// Decided lately: your own decisions, and Triage's real ones; no trial, no open reviews.
func TestReviewDecidedMix(t *testing.T) {
	v := setup(t)
	es := []store.TriageEntry{
		{Time: now() - 30, Network: "203.0.113.1/32", Rule: "web", Verdict: "bot", Why: "a", Mode: "on"},
		{Time: now() - 20, Network: "203.0.113.2/32", Rule: "web", Verdict: "bot", Why: "b", Mode: "trial"},
		{Time: now() - 10, Network: "203.0.113.3/32", Rule: "web", Verdict: "unsure", Why: "c", Mode: "on"},
	}
	if err := v.st.LogTriage(es); err != nil {
		t.Fatal(err)
	}
	if _, err := v.st.AddReview(store.Review{Network: "203.0.113.4/32", Created: now() - 100, Rule: "nohost", Reason: "r"}); err != nil {
		t.Fatal(err)
	}
	if err := v.st.DecideReview("203.0.113.4/32", "person", now()-5); err != nil {
		t.Fatal(err)
	}
	var p struct{ Decided []store.TriageEntry }
	v.get(t, "/api/v1/review?offset=0", &p)
	if len(p.Decided) != 2 || p.Decided[0].Network != "203.0.113.4/32" || p.Decided[0].Mode != "you" || p.Decided[0].Verdict != "person" || p.Decided[1].Network != "203.0.113.1/32" {
		t.Errorf("decided %+v", p.Decided)
	}
}
