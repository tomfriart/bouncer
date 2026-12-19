package web

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"bouncer/event"
	"bouncer/store"
)

func ptr(v int64) *int64 { return &v }

func TestExportBans(t *testing.T) {
	v := setup(t)
	end := now() + 3600
	v.st.PutBan(&store.Ban{Network: "203.0.113.5/32", Source: "rule", Rule: "ssh", Reason: "5 failed SSH logins", Note: "n", Created: now(), Expires: &end, Active: true})
	v.st.PutBan(&store.Ban{Network: "198.51.100.0/24", Source: "manual", Reason: "added by hand", Created: now(), Active: true})
	v.st.PutBan(&store.Ban{Network: "203.0.113.9/32", Source: "manual", Reason: "old", Created: now(), Active: false})

	w := v.do("GET", "/api/v1/bans/export", "", lan, nil)
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	var f banFile
	if err := json.Unmarshal(w.Body.Bytes(), &f); err != nil {
		t.Fatal(err)
	}
	if f.Bouncer == "" || len(f.Bans) != 2 {
		t.Fatalf("%+v", f)
	}
	for _, b := range f.Bans {
		if b.Network == "203.0.113.5/32" && (b.Expires == nil || *b.Expires != end || b.Reason != "5 failed SSH logins" || b.Note != "n") {
			t.Fatalf("%+v", b)
		}
		if b.Network == "198.51.100.0/24" && b.Expires != nil {
			t.Fatalf("for good lost: %+v", b)
		}
	}
	w = v.do("GET", "/api/v1/bans/export?format=txt", "", lan, nil)
	if body := w.Body.String(); !strings.Contains(body, "\n203.0.113.5/32\n") || !strings.Contains(body, "198.51.100.0/24") || strings.Contains(body, "203.0.113.9") {
		t.Fatalf("%q", body)
	}
}

type importAnswer struct {
	Added    int `json:"added"`
	Extended int `json:"extended"`
	Skipped  []struct {
		Network string `json:"network"`
		Why     string `json:"why"`
	} `json:"skipped"`
	SkippedCount int  `json:"skippedCount"`
	Applied      bool `json:"applied"`
}

func importBans(t *testing.T, v *env, body any) importAnswer {
	t.Helper()
	b, _ := json.Marshal(body)
	w := v.do("POST", "/api/v1/bans/import", string(b), lan, nil)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	var a importAnswer
	json.Unmarshal(w.Body.Bytes(), &a)
	return a
}

func TestImportBouncerFile(t *testing.T) {
	v := setup(t)
	later, soon := now()+7*86400, now()+3600
	v.st.PutBan(&store.Ban{Network: "203.0.113.1/32", Source: "rule", Reason: "r", Created: now(), Expires: ptr(soon), Active: true, Strikes: 2})
	v.st.PutBan(&store.Ban{Network: "203.0.113.2/32", Source: "manual", Reason: "r", Created: now(), Active: true}) // for good
	f := banFile{Bouncer: "0.11.0", Bans: []banEntry{
		{Network: "203.0.113.1/32", Reason: "ssh", Expires: ptr(later)}, // extends
		{Network: "203.0.113.2/32", Reason: "ssh", Expires: ptr(later)}, // already for good
		{Network: "203.0.113.3/32", Reason: "5 failed SSH logins", Note: "theirs", Expires: ptr(later)},
		{Network: "198.51.100.0/24", Reason: "range"},                      // for good
		{Network: "203.0.113.4/32", Reason: "x", Expires: ptr(now() - 10)}, // ended
		{Network: "192.0.2.77/32", Reason: "x"},                            // home: protected
		{Network: "nonsense", Reason: "x"},
	}}
	text, _ := json.Marshal(f)

	// first a preview: nothing changes
	a := importBans(t, v, map[string]any{"name": "vps2.json", "text": string(text)})
	if a.Applied || a.Added != 2 || a.Extended != 1 || a.SkippedCount != 4 {
		t.Fatalf("preview %+v", a)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.3/32"); b != nil {
		t.Fatal("preview applied")
	}
	a = importBans(t, v, map[string]any{"name": "vps2.json", "text": string(text), "apply": true})
	if !a.Applied || a.Added != 2 || a.Extended != 1 {
		t.Fatalf("apply %+v", a)
	}
	b, _ := v.st.BanByNetwork("203.0.113.3/32")
	if b == nil || !b.Active || b.Source != "manual" || *b.Expires != later || !strings.Contains(b.Reason, "5 failed SSH logins") || !strings.Contains(b.Note, "vps2.json") || !strings.Contains(b.Note, "theirs") {
		t.Fatalf("added %+v", b)
	}
	if b, _ := v.st.BanByNetwork("198.51.100.0/24"); b == nil || b.Expires != nil {
		t.Fatalf("for good %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.1/32"); *b.Expires != later || b.Strikes != 2 || b.Source != "rule" {
		t.Fatalf("extended %+v", b)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.2/32"); b.Expires != nil {
		t.Fatalf("shortened %+v", b)
	}
	for _, n := range []string{"203.0.113.4/32", "192.0.2.77/32"} {
		if b, _ := v.st.BanByNetwork(n); b != nil {
			t.Fatalf("%s banned", n)
		}
	}
	whys := map[string]string{}
	for _, s := range a.Skipped {
		whys[s.Network] = s.Why
	}
	if !strings.Contains(whys["192.0.2.77/32"], "home") || whys["nonsense"] == "" || whys["203.0.113.4/32"] == "" || whys["203.0.113.2/32"] == "" {
		t.Fatalf("%+v", whys)
	}
	// importing again changes nothing
	if a := importBans(t, v, map[string]any{"name": "vps2.json", "text": string(text), "apply": true}); a.Added != 0 || a.Extended != 0 {
		t.Fatalf("again %+v", a)
	}
}

func TestImportPlainList(t *testing.T) {
	v := setup(t)
	text := "# a list\n203.0.113.7\n203.0.113.8/32   some comment\n\n198.51.100.0/24 # range\n203.0.113.7\n"
	a := importBans(t, v, map[string]any{"name": "list.txt", "text": text, "days": 10, "apply": true})
	if a.Added != 3 {
		t.Fatalf("%+v", a)
	}
	b, _ := v.st.BanByNetwork("203.0.113.7/32")
	if b == nil || b.Expires == nil || *b.Expires < now()+10*86400-60 || *b.Expires > now()+10*86400+60 {
		t.Fatalf("%+v", b)
	}
	w := v.do("POST", "/api/v1/bans/import", `{"name":"x","text":"203.0.113.9","days":0,"apply":true}`, lan, nil)
	if w.Code != 400 {
		t.Fatalf("days 0: %d", w.Code)
	}
}

// With nothing skipped, the list is empty, not null: the page reads it.
func TestImportNothingSkipped(t *testing.T) {
	v := setup(t)
	w := v.do("POST", "/api/v1/bans/import", `{"name":"x","text":"203.0.113.9"}`, lan, nil)
	if !strings.Contains(w.Body.String(), `"skipped":[]`) {
		t.Fatalf("%s", w.Body)
	}
}

func TestImportOddFiles(t *testing.T) {
	v := setup(t)
	long := strings.Repeat("x", 5000)
	f, _ := json.Marshal(banFile{Bans: []banEntry{
		{Network: "203.0.113.30", Reason: long, Note: long},
		{Network: "203.0.113.31", Expires: ptr(9e15)},
	}})
	a := importBans(t, v, map[string]any{"name": strings.Repeat("é", 80), "text": "\uFEFF" + string(f), "apply": true})
	if a.Added != 2 {
		t.Fatalf("BOM export: %+v", a)
	}
	b, _ := v.st.BanByNetwork("203.0.113.30/32")
	if len(b.Reason) > 220 || len(b.Note) > 620 || !utf8.ValidString(b.Note) {
		t.Fatalf("reason %d note %d valid %v", len(b.Reason), len(b.Note), utf8.ValidString(b.Note))
	}
	if b, _ := v.st.BanByNetwork("203.0.113.31/32"); *b.Expires > now()+3650*86400+60 {
		t.Fatalf("end not capped: %d", *b.Expires)
	}
	a = importBans(t, v, map[string]any{"name": "l.csv", "text": "\uFEFF203.0.113.40,first\n203.0.113.41;second\n", "apply": true})
	if a.Added != 2 {
		t.Fatalf("csv: %+v", a)
	}
}

func TestSuggestionsAPI(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for _, ip := range []string{"203.0.113.1", "198.51.100.1", "192.0.2.1"} {
		v.st.PutBan(&store.Ban{Network: ip + "/32", Source: "rule", Rule: "probe", Created: now(), Active: true})
		evs = append(evs, event.Event{Time: now() - 60, Kind: event.Web, IP: ip, Detail: "404 /env.js", Source: "traefik"})
	}
	v.st.AddEvents("traefik", "1", evs)
	if err := v.eng.Learn(); err != nil {
		t.Fatal(err)
	}
	var g struct {
		Suggestions []struct {
			Pattern   string `json:"pattern"`
			Addresses int    `json:"addresses"`
		} `json:"suggestions"`
		Learned []any `json:"learned"`
	}
	v.get(t, "/api/v1/suggestions", &g)
	if len(g.Suggestions) != 1 || g.Suggestions[0].Pattern != "/env.js" || g.Suggestions[0].Addresses != 3 || g.Learned == nil {
		t.Fatalf("%+v", g)
	}
	for _, c := range []struct {
		body string
		code int
	}{
		{`{"pattern":"/other.js","action":"add"}`, 404},
		{`{"pattern":"/env.js","action":"eat"}`, 400},
		{`{"pattern":"/env.js","action":"add"}`, 200},
	} {
		if w := v.do("POST", "/api/v1/suggestions", c.body, lan, nil); w.Code != c.code {
			t.Fatalf("%s: %d %s", c.body, w.Code, w.Body)
		}
	}
	if s, _ := v.st.Settings(); !slices.Contains(s.ProbePaths, "/env.js") {
		t.Fatal("not added")
	}
}
