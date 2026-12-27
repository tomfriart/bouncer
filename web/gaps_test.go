package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

// Bans carry their category and whether their network hosts servers, and filter by both.
func TestBansCategoryAndNetwork(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	at := now()
	for _, b := range []*store.Ban{
		{Network: "198.51.100.5/32", Source: "rule", Rule: "probe", Reason: "probe", Created: at, Active: true},
		{Network: "203.0.113.5/32", Source: "rule", Rule: "ssh", Reason: "ssh", Created: at, Active: true},
		{Network: "198.51.100.0/24", Source: "rule", Rule: "range", Reason: "range", Created: at, Active: true},
		{Network: "192.0.2.9/32", Source: "manual", Reason: "added by hand", Created: at, Active: true},
	} {
		if err := v.st.PutBan(b); err != nil {
			t.Fatal(err)
		}
	}
	var p pageResp[banRow]
	for cat, want := range map[string]string{"certain": "198.51.100.5/32", "uncertain": "203.0.113.5/32", "range": "198.51.100.0/24", "manual": "192.0.2.9/32"} {
		v.get(t, "/api/v1/bans?offset=0&category="+cat, &p)
		if p.Total != 1 || p.Items[0].Network != want || p.Items[0].Category != cat {
			t.Errorf("%s: %+v", cat, p)
		}
	}
	v.get(t, "/api/v1/bans?offset=0&network=hosting", &p)
	if p.Total != 2 || !p.Items[0].Hosting || !p.Items[1].Hosting {
		t.Errorf("hosting: %+v", p)
	}
	v.get(t, "/api/v1/bans?offset=0&network=home", &p)
	if p.Total != 2 || p.Items[0].Hosting {
		t.Errorf("home: %+v", p)
	}
	v.get(t, "/api/v1/bans?offset=0&network=hosting&category=range", &p)
	if p.Total != 1 {
		t.Errorf("both: %d", p.Total)
	}
	for _, q := range []string{"category=blue", "network=moon"} {
		if w := v.do("GET", "/api/v1/bans?offset=0&"+q, "", lan, nil); w.Code != 400 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
}

// Activity filters by what an address is now, and counts the last hour's addresses by it.
func TestActivityResults(t *testing.T) {
	v := setup(t)
	at := now() - 60
	var evs []event.Event
	for i, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"} {
		evs = append(evs, event.Event{Time: at + int64(i), Kind: event.SSH, IP: ip, Detail: "root", Source: "sshd"},
			event.Event{Time: at + int64(i), Kind: event.SSH, IP: ip, Detail: "admin", Source: "sshd"})
	}
	evs = append(evs, event.Event{Time: now() - 7200, Kind: event.SSH, IP: "203.0.113.9", Detail: "root", Source: "sshd"})
	if _, err := v.st.AddEvents("sshd", "", evs); err != nil {
		t.Fatal(err)
	}
	if err := v.st.PutBan(&store.Ban{Network: "203.0.113.1/32", Source: "rule", Rule: "ssh", Reason: "r", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	if err := v.st.NoteScores(map[string]int{"203.0.113.2/32": 40, "203.0.113.3/32": 60, "203.0.113.9/32": 20}, now()); err != nil {
		t.Fatal(err)
	}
	if err := v.st.LogTriage([]store.TriageEntry{{Time: now(), Network: "203.0.113.3/32", Rule: "ssh", Verdict: "person", Why: "logged in", Mode: "on"}}); err != nil {
		t.Fatal(err)
	}
	var p struct {
		pageResp[activityRow]
		Results map[string]int `json:"results"`
	}
	for res, want := range map[string]string{"banned": "203.0.113.1", "watching": "203.0.113.2", "spared": "203.0.113.3"} {
		v.get(t, "/api/v1/activity?offset=0&hours=1&result="+res, &p)
		if p.Total != 2 || len(p.Items) != 2 || p.Items[0].IP != want || p.Items[0].Result != res {
			t.Errorf("%s: %d %+v", res, p.Total, p.Items)
		}
	}
	v.get(t, "/api/v1/activity?offset=0&limit=1&result=watching", &p) // 203.0.113.9 too, two hours ago
	if p.Total != 3 || len(p.Items) != 1 {
		t.Errorf("watching, any time: %d, %d items", p.Total, len(p.Items))
	}
	want := map[string]int{"banned": 1, "review": 0, "spared": 1, "watching": 1, "would ban": 0}
	if fmt.Sprint(p.Results) != fmt.Sprint(want) {
		t.Errorf("results %v, want %v", p.Results, want)
	}
	if w := v.do("GET", "/api/v1/activity?offset=0&result=gone", "", lan, nil); w.Code != 400 {
		t.Errorf("unknown result: %d", w.Code)
	}
}

// The summary has the Overview's tiles: watching, spared today, dropped today.
func TestSummaryToday(t *testing.T) {
	v := setup(t)
	if err := v.st.NoteScores(map[string]int{"203.0.113.2/32": 40, "203.0.113.3/32": 60}, now()); err != nil {
		t.Fatal(err)
	}
	if err := v.st.NoteScores(map[string]int{"203.0.113.2/32": 40}, now()); err != nil { // .3 keeps its record at 0
		t.Fatal(err)
	}
	day := time.Now()
	mid := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.Local).Unix()
	if err := v.st.LogTriage([]store.TriageEntry{
		{Time: now(), Network: "203.0.113.5/32", Rule: "ssh", Verdict: "person", Mode: "on"},
		{Time: now(), Network: "203.0.113.6/32", Rule: "web", Verdict: "person", Mode: "on"},
		{Time: now(), Network: "203.0.113.6/32", Rule: "ssh", Verdict: "person", Mode: "on"},
		{Time: now(), Network: "203.0.113.7/32", Rule: "ssh", Verdict: "bot", Mode: "on"},
		{Time: mid - 60, Network: "203.0.113.8/32", Rule: "ssh", Verdict: "person", Mode: "on"},
	}); err != nil {
		t.Fatal(err)
	}
	v.st.Put("dropped:ban", "100")
	v.eng.DroppedToday(day) // the day's start
	v.st.Put("dropped:ban", "130")
	v.st.Put("dropped:country", "7")
	var s struct {
		Watching     int               `json:"watching"`
		SparedToday  int               `json:"sparedToday"`
		DroppedToday map[string]uint64 `json:"droppedToday"`
	}
	v.get(t, "/api/v1/summary", &s)
	if s.Watching != 1 || s.SparedToday != 2 || s.DroppedToday["ban"] != 30 || s.DroppedToday["country"] != 7 {
		t.Errorf("got %+v", s)
	}
	if d := v.eng.DroppedToday(day.AddDate(0, 0, 1)); d["ban"] != 0 { // a new day starts at 0
		t.Errorf("next day: %v", d)
	}
}

// Stats say who runs the attackers, the addresses a rule caught: hosting
// providers by name, the rest counted. One odd request makes nobody an attacker.
func TestStatsOwners(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(ip string) bool { return strings.HasPrefix(ip, "198.51.100.") }
	v.eng.Owner = func(ip string) string {
		switch {
		case strings.HasPrefix(ip, "198.51.100.1"):
			return "Example Cloud"
		case strings.HasPrefix(ip, "198.51.100."):
			return "VPS Example"
		case strings.HasPrefix(ip, "203.0.113."):
			return "Example Telecom"
		}
		return ""
	}
	for _, n := range []string{"198.51.100.10/32", "198.51.100.11/32", "198.51.100.11/32", "198.51.100.12/32", "198.51.100.5/32", "203.0.113.4/32", "203.0.113.5/32", "192.0.2.9/32"} {
		if err := v.st.AddDecision(store.Decision{Decision: detect.Decision{Time: now() - 60, Network: n, Rule: "ssh", Reason: "r"}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []detect.Decision{{Time: now() - 2*86400, Network: "198.51.100.13/32", Rule: "ssh", Reason: "older"}, {Time: now() - 60, Network: "198.51.100.14/32", Rule: "ssh", Reason: "r", Protected: "on the allowlist"}} {
		if err := v.st.AddDecision(store.Decision{Decision: d}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := v.st.AddEvents("sshd", "", []event.Event{{Time: now() - 60, Kind: event.SSH, IP: "198.51.100.15", Detail: "root", Source: "sshd"}}); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Owners []struct {
			Owner     string `json:"owner"`
			Addresses int    `json:"addresses"`
		} `json:"owners"`
		HomeAddrs    int `json:"homeAddrs"`
		UnknownAddrs int `json:"unknownAddrs"`
	}
	v.get(t, "/api/v1/stats?hours=24", &st)
	if len(st.Owners) != 2 || st.Owners[0].Owner != "Example Cloud" || st.Owners[0].Addresses != 3 || st.Owners[1].Addresses != 1 || st.HomeAddrs != 2 || st.UnknownAddrs != 1 {
		t.Errorf("got %+v", st)
	}
}

// An address keeps a note of yours; a banned one's note is its ban's note.
func TestAddressNote(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/address/note", `{"network":"203.0.113.7","note":"my phone?"}`, lan, nil); w.Code != 200 {
		t.Fatalf("put: %d %s", w.Code, w.Body)
	}
	var a struct {
		Note string `json:"note"`
	}
	v.get(t, "/api/v1/address?network=203.0.113.7", &a)
	if a.Note != "my phone?" {
		t.Errorf("note %q", a.Note)
	}
	if err := v.st.PutBan(&store.Ban{Network: "203.0.113.8/32", Source: "rule", Rule: "ssh", Reason: "r", Note: "from the rule", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	v.get(t, "/api/v1/address?network=203.0.113.8", &a)
	if a.Note != "from the rule" {
		t.Errorf("ban note %q", a.Note)
	}
	if w := v.do("PUT", "/api/v1/address/note", `{"network":"203.0.113.8","note":"seen at work"}`, lan, nil); w.Code != 200 {
		t.Fatalf("put banned: %d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.8/32"); b == nil || b.Note != "seen at work" {
		t.Errorf("ban note not changed: %+v", b)
	}
	if w := v.do("PUT", "/api/v1/address/note", `{"network":"203.0.113.7","note":"`+strings.Repeat("x", 2001)+`"}`, lan, nil); w.Code != 400 {
		t.Errorf("long note: %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/address/note", `{"network":"nonsense","note":"x"}`, lan, nil); w.Code != 400 {
		t.Errorf("bad address: %d", w.Code)
	}
	v.do("PUT", "/api/v1/address/note", `{"network":"203.0.113.7","note":""}`, lan, nil)
	v.get(t, "/api/v1/address?network=203.0.113.7", &a)
	if a.Note != "" {
		t.Errorf("cleared note %q", a.Note)
	}
}
