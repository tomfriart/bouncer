package store

import (
	"path/filepath"
	"strings"
	"testing"

	"bouncer/detect"
	"bouncer/event"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ev(ts int64, ip string) event.Event {
	return event.Event{Time: ts, Kind: event.SSH, IP: ip, Detail: "root", Source: "sshd", Raw: "Failed password for root from " + ip}
}

func TestAddEventsWithCursor(t *testing.T) {
	s := open(t)
	n, err := s.AddEvents("sshd", "1:100", []event.Event{ev(1, "203.0.113.1"), ev(2, "203.0.113.1"), ev(2, "203.0.113.1")})
	if err != nil || n != 3 {
		t.Fatalf("add %d %v", n, err)
	}
	if c, _ := s.Cursor("sshd"); c != "1:100" {
		t.Fatalf("cursor %q", c)
	}
	all, _ := s.Events(EventQuery{Limit: 100})
	if len(all) != 3 || all[0].Source != "sshd" || all[0].Detail != "root" || all[0].ID == 0 {
		t.Fatalf("events %+v", all)
	}
}

func TestCursorWithEvents(t *testing.T) {
	s := open(t)
	s.AddEvents("sshd", "1:10", nil)
	s.DB().Exec(`DROP TABLE events`) // every insert now fails
	if _, err := s.AddEvents("sshd", "1:20", []event.Event{ev(1, "203.0.113.1")}); err == nil {
		t.Fatal("no error")
	}
	if c, _ := s.Cursor("sshd"); c != "1:10" {
		t.Fatalf("cursor moved without its events: %q", c)
	}
}

func TestEventsByNetworkAndKind(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{ev(1, "203.0.113.1"), ev(2, "203.0.113.200"), ev(3, "198.51.100.1"),
		{Time: 4, Kind: event.Scan, IP: "203.0.113.9", Detail: "tcp/22"}, ev(5, "2001:db8::1"), ev(6, "2001:db8:1::1")})
	got, _ := s.Events(EventQuery{Network: "203.0.113.0/24"})
	if len(got) != 3 {
		t.Fatalf("by /24: %d", len(got))
	}
	got, _ = s.Events(EventQuery{Network: "203.0.113.0/24", Kind: event.SSH})
	if len(got) != 2 {
		t.Fatalf("by kind: %d", len(got))
	}
	got, _ = s.Events(EventQuery{Network: "2001:db8::/64"})
	if len(got) != 1 || got[0].IP != "2001:db8::1" {
		t.Fatalf("by /64: %+v", got)
	}
	got, _ = s.Events(EventQuery{Since: 5})
	if len(got) != 2 || got[0].Time != 6 {
		t.Fatalf("since, newest first: %+v", got)
	}
}

func TestEventsByIDs(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{ev(1, "203.0.113.1"), ev(2, "203.0.113.2")})
	all, _ := s.Events(EventQuery{})
	got, err := s.EventsByID([]int64{all[1].ID})
	if err != nil || len(got) != 1 || got[0].IP != all[1].IP {
		t.Fatalf("got %+v %v", got, err)
	}
}

func TestPruneEvents(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{ev(1, "203.0.113.1"), ev(100, "203.0.113.1")})
	if n, err := s.PruneEvents(50); err != nil || n != 1 {
		t.Fatalf("pruned %d %v", n, err)
	}
	if all, _ := s.Events(EventQuery{}); len(all) != 1 || all[0].Time != 100 {
		t.Fatalf("left %+v", all)
	}
}

func TestBanRoundTrip(t *testing.T) {
	s := open(t)
	b := &Ban{Network: "203.0.113.42/32", Source: "rule", Rule: "ssh", Reason: "r", Created: 10, Active: true, EvidenceIDs: []int64{4, 5}}
	if err := s.PutBan(b); err != nil {
		t.Fatal(err)
	}
	act, _ := s.ActiveBans()
	if len(act) != 1 || act[0].Network != "203.0.113.42/32" || act[0].ID == 0 || len(act[0].EvidenceIDs) != 2 {
		t.Fatalf("active %+v", act)
	}
	if err := s.Unban("203.0.113.42/32", 20); err != nil {
		t.Fatal(err)
	}
	act, _ = s.ActiveBans()
	got, _ := s.BanByNetwork("203.0.113.42/32")
	if len(act) != 0 || got == nil || got.Active || got.Unbanned == nil || *got.Unbanned != 20 {
		t.Fatalf("after unban %+v %+v", act, got)
	}
}

func TestBanStrikes(t *testing.T) {
	s := open(t)
	s.PutBan(&Ban{Network: "203.0.113.4/32", Source: "rule", Created: 1, Active: true, Strikes: 2})
	if b, _ := s.BanByNetwork("203.0.113.4/32"); b.Strikes != 2 {
		t.Fatalf("got %+v", b)
	}
	s.Pardon("203.0.113.4/32", 50, "unbanned")
	if b, _ := s.BanByNetwork("203.0.113.4/32"); b.Strikes != 0 {
		t.Fatalf("not reset %+v", b)
	}
}

func TestSettingsDefaults(t *testing.T) {
	s := open(t)
	st, err := s.Settings()
	if err != nil || !st.DryRun || st.SSH.Count != 5 || st.FirstDays != 30 || len(st.ProbePaths) == 0 {
		t.Fatalf("got %+v %v", st, err)
	}
}

func TestSettingsSaveKeepsNewDefaults(t *testing.T) {
	s := open(t)
	// a stored copy from an older version without "login"
	s.DB().Exec(`INSERT INTO settings(id,json) VALUES(1,'{"ssh":{"count":3,"minutes":5}}')`) // dry run lives in the modes since 0.21
	st, _ := s.Settings()
	if st.SSH.Count != 3 || st.Login.Count != 10 {
		t.Fatalf("got %+v", st)
	}
	st.Web.Count = 99
	s.SaveSettings(st)
	if st2, _ := s.Settings(); st2.Web.Count != 99 {
		t.Fatalf("not saved %+v", st2)
	}
}

func TestAllowlist(t *testing.T) {
	s := open(t)
	s.SetAllow("203.0.113.0/24", "office", true)
	s.SetAllow("198.51.100.1/32", "", true)
	if l, _ := s.Allowlist(); strings.Join(l, ",") != "198.51.100.1/32,203.0.113.0/24" {
		t.Fatalf("list %v", l)
	}
	s.DeleteAllow("203.0.113.0/24")
	if e, _ := s.AllowEntries(); len(e) != 1 {
		t.Fatalf("entries %+v", e)
	}
}

func TestDecisions(t *testing.T) {
	s := open(t)
	d := Decision{Decision: detect.Decision{Time: 5, Network: "192.0.2.9/32", Rule: "web", Reason: "r", EvidenceIDs: []int64{1}, Protected: "home connection (x)"}}
	if err := s.AddDecision(d); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Decisions(10)
	if len(got) != 1 || got[0].Protected != "home connection (x)" || got[0].Applied || got[0].EvidenceIDs[0] != 1 {
		t.Fatalf("got %+v", got)
	}
	if ok, _ := s.HasDecision("192.0.2.9/32", "r", false); !ok {
		t.Fatal("HasDecision false")
	}
	since, _ := s.DecisionsSince(5)
	if len(since) != 1 {
		t.Fatalf("since %+v", since)
	}
}

func TestBlocklists(t *testing.T) {
	s := open(t)
	ls, err := s.Blocklists()
	if err != nil || len(ls) != 6 || !ls[0].Builtin || !ls[0].On || ls[2].URL != "https://lists.blocklist.de/lists/ssh.txt" {
		t.Fatalf("defaults %+v %v", ls, err)
	}
	id, err := s.AddBlocklist("mine", "https://example.com/bad.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddBlocklist("again", "https://example.com/bad.txt"); err == nil {
		t.Fatal("duplicate URL accepted")
	}
	s.SaveBlocklistData(id, "192.0.2.0/24\n", 1, 50)
	s.SaveBlocklistError(id, 60, "timeout")
	s.AddDropped(map[int64]uint64{id: 7})
	s.AddDropped(map[int64]uint64{id: 5})
	b, _ := s.Blocklist(id)
	if b.Entries != 1 || b.Updated != 50 || b.Tried != 60 || b.Error != "timeout" || b.Dropped != 12 || !b.On {
		t.Fatalf("list %+v", b)
	}
	if err := s.DeleteBlocklist(ls[0].ID); err == nil {
		t.Fatal("built-in list deleted")
	}
	if err := s.DeleteBlocklist(id); err != nil {
		t.Fatal(err)
	}
}

func TestKV(t *testing.T) {
	s := open(t)
	if v, err := s.Get("x"); err != nil || v != "" {
		t.Fatalf("empty %q %v", v, err)
	}
	s.Put("x", "1")
	s.Put("x", "2")
	if v, _ := s.Get("x"); v != "2" {
		t.Fatalf("got %q", v)
	}
}

// The rules need active bans and those lifted recently, not every ban ever.
func TestBansForRules(t *testing.T) {
	s := open(t)
	old, recent := int64(100), int64(5000)
	s.PutBan(&Ban{Network: "203.0.113.1/32", Source: "rule", Created: 1, Active: true})
	s.PutBan(&Ban{Network: "203.0.113.2/32", Source: "rule", Created: 1, Active: true})
	s.Unban("203.0.113.2/32", old)
	s.PutBan(&Ban{Network: "203.0.113.3/32", Source: "rule", Created: 1, Active: true})
	s.Unban("203.0.113.3/32", recent)
	bs, err := s.BansForRules(1000)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, b := range bs {
		got[b.Network] = true
	}
	if len(bs) != 2 || !got["203.0.113.1/32"] || !got["203.0.113.3/32"] {
		t.Fatalf("got %+v", got)
	}
}

// The rules don't read raw lines: they are left out.
func TestEventsWithoutRaw(t *testing.T) {
	s := open(t)
	e := ev(10, "203.0.113.1")
	e.Raw = "a long log line"
	s.AddEvents("x", "", []event.Event{e})
	evs, _ := s.Events(EventQuery{NoRaw: true})
	if len(evs) != 1 || evs[0].Raw != "" || evs[0].IP != "203.0.113.1" {
		t.Fatalf("got %+v", evs)
	}
	if evs, _ := s.Events(EventQuery{}); evs[0].Raw != "a long log line" {
		t.Fatalf("raw lost: %+v", evs)
	}
}

// Old decisions go, except those of active bans; their evidence then may go too.
func TestPruneDecisions(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{ev(1, "203.0.113.1"), ev(2, "203.0.113.2")})
	all, _ := s.Events(EventQuery{})
	idOf := map[string]int64{}
	for _, e := range all {
		idOf[e.IP] = e.ID
	}
	s.PutBan(&Ban{Network: "203.0.113.2/32", Source: "rule", Created: 2, Active: true})
	s.AddDecision(Decision{Decision: detect.Decision{Time: 1, Network: "203.0.113.1/32", Reason: "r", EvidenceIDs: []int64{idOf["203.0.113.1"]}}})
	s.AddDecision(Decision{Decision: detect.Decision{Time: 2, Network: "203.0.113.2/32", Reason: "r", EvidenceIDs: []int64{idOf["203.0.113.2"]}}})
	if _, err := s.PruneEvents(50); err != nil {
		t.Fatal(err)
	}
	if ds, _ := s.Decisions(10); len(ds) != 1 || ds[0].Network != "203.0.113.2/32" {
		t.Fatalf("decisions %+v", ds)
	}
	if left, _ := s.Events(EventQuery{}); len(left) != 1 || left[0].IP != "203.0.113.2" {
		t.Fatalf("events %+v", left)
	}
}

// Many old events go in a few statements.
func TestPruneManyEvents(t *testing.T) {
	s := open(t)
	var evs []event.Event
	for i := 0; i < 2500; i++ {
		evs = append(evs, ev(int64(i+1), "203.0.113.1"))
	}
	s.AddEvents("x", "", evs)
	if n, err := s.PruneEvents(2001); err != nil || n != 2000 {
		t.Fatalf("pruned %d %v", n, err)
	}
	if left, _ := s.Events(EventQuery{}); len(left) != 500 {
		t.Fatalf("left %d", len(left))
	}
}

// Site names are kept with when they were last served, and old ones dropped.
func TestSites(t *testing.T) {
	s := open(t)
	if err := s.SaveSites(map[string]int64{"a.example.com": 100, "b.example.com": 200}); err != nil {
		t.Fatal(err)
	}
	s.SaveSites(map[string]int64{"a.example.com": 300})
	got, err := s.Sites(150)
	if err != nil || len(got) != 2 || got["a.example.com"] != 300 || got["b.example.com"] != 200 {
		t.Fatalf("%v %v", got, err)
	}
	if err := s.PruneSites(250); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Sites(0); len(got) != 1 {
		t.Fatalf("not pruned: %v", got)
	}
}

// Owner lifts in bulk: active bans end and their steps start over, in one go;
// the answer counts only those that were active.
func TestLiftMany(t *testing.T) {
	s := open(t)
	s.PutBan(&Ban{Network: "203.0.113.1/32", Source: "rule", Created: 1, Active: true, Strikes: 2})
	s.PutBan(&Ban{Network: "203.0.113.2/32", Source: "rule", Created: 1, Active: false, Strikes: 2})
	n, err := s.LiftMany([]string{"203.0.113.1/32", "203.0.113.2/32", "198.51.100.1/32"}, 50, "unbanned")
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if b, _ := s.BanByNetwork("203.0.113.1/32"); b.Active || b.Strikes != 0 || b.Unbanned == nil || *b.Unbanned != 50 {
		t.Fatalf("%+v", b)
	}
	if b, _ := s.BanByNetwork("203.0.113.2/32"); b.Strikes != 2 {
		t.Fatalf("an ended ban changed: %+v", b)
	}
}

// 0.16 could keep a Pangolin API key; the connection is gone, so is the key.
func TestOpenDeletesPangolinKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "b.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Put("pangolin", `{"url":"http://127.0.0.1:3003/v1","key":"k.secret"}`)
	s.Put("other", "kept")
	s.Close()
	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var n int
	s.DB().QueryRow(`SELECT count(*) FROM kv WHERE key='pangolin'`).Scan(&n)
	if v, _ := s.Get("other"); n != 0 || v != "kept" {
		t.Fatalf("pangolin rows %d, other %q", n, v)
	}
}

// An allowed entry can end on a date; once it ends it is no longer allowed.
func TestAllowUntil(t *testing.T) {
	s := open(t)
	now := nowUnix()
	if err := s.SetAllowUntil("203.0.113.0/24", "for a week", now+7*86400); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAllowUntil("198.51.100.1/32", "ended", now-10); err != nil {
		t.Fatal(err)
	}
	s.SetAllow("192.0.2.5/32", "always", true)
	if l, _ := s.Allowlist(); strings.Join(l, ",") != "192.0.2.5/32,203.0.113.0/24" {
		t.Fatalf("list %v", l)
	}
	es, _ := s.AllowEntries()
	if len(es) != 2 {
		t.Fatalf("entries %+v", es)
	}
	for _, e := range es {
		if e.Network == "203.0.113.0/24" && e.Until != now+7*86400 {
			t.Fatalf("until %+v", e)
		}
	}
	nb, _ := s.NeverBanEntries(now)
	for _, e := range nb {
		if e.Entry == "198.51.100.1/32" {
			t.Fatalf("ended entry listed %+v", e)
		}
	}
	// adding it again for always clears the end
	s.SetAllowUntil("203.0.113.0/24", "", 0)
	es, _ = s.AllowEntries()
	for _, e := range es {
		if e.Network == "203.0.113.0/24" && (e.Until != 0 || e.Note != "for a week") {
			t.Fatalf("again %+v", e)
		}
	}
}

// The events an open review shows stay, however old.
func TestPruneKeepsReviewEvidence(t *testing.T) {
	s := open(t)
	s.AddEvents("x", "", []event.Event{ev(1, "203.0.113.1"), ev(2, "203.0.113.2")})
	all, _ := s.Events(EventQuery{})
	var id int64
	for _, e := range all {
		if e.IP == "203.0.113.1" {
			id = e.ID
		}
	}
	if _, err := s.AddReview(Review{Network: "203.0.113.1/32", Created: 3, Rule: "web", Evidence: []int64{id}}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneEvents(50); err != nil || n != 1 {
		t.Fatalf("pruned %d %v", n, err)
	}
	if left, _ := s.Events(EventQuery{}); len(left) != 1 || left[0].IP != "203.0.113.1" {
		t.Fatalf("left %+v", left)
	}
}
