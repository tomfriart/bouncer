package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"bouncer/modes"
	"bouncer/services"
)

// old020 writes a database the way 0.20.0 left it: version 2.
func old020(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema + `CREATE TABLE allow(network TEXT PRIMARY KEY, note TEXT, on_ INTEGER);
CREATE TABLE people(network TEXT PRIMARY KEY, why TEXT NOT NULL, until INTEGER NOT NULL);`); err != nil { // with 0.19's tables, gone from the schema in 0.26
		t.Fatal(err)
	}
	if err := migrate(db, upgrades[:2]); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO allow(network,note,on_) VALUES('198.51.100.200/32','my other server',1)`,
		`INSERT INTO allow(network,note,on_) VALUES('home.example.org','',0)`,
		`INSERT INTO people(network,why,until) VALUES('192.0.2.33/32','you marked it as a person',5000)`,
		`INSERT INTO settings(id,json) VALUES(1,'{"dryRun":false,"rulesOff":["stray","web"]}')`,
		`INSERT INTO kv(key,value) VALUES('off','1')`,
		`INSERT INTO kv(key,value) VALUES('portoff','{"443/tcp":{"off":true,"since":100},"22/tcp":{"off":false,"onSince":200}}')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestUpgradeFrom020(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	old020(t, path)
	st := openAt(t, path)
	if v := st.SchemaVersion(); v != len(upgrades) {
		t.Fatalf("version %d", v)
	}
	if _, err := os.Stat(path + ".pre-0.21"); err != nil {
		t.Errorf("no backup copy: %v", err)
	}
	if _, err := os.Stat(path + ".pre-0.20"); err == nil {
		t.Errorf("a 0.20 database got a pre-0.20 copy")
	}
	check := func() {
		t.Helper()
		if a, _ := st.Allowlist(); !slices.Equal(a, []string{"198.51.100.200/32"}) {
			t.Errorf("allowlist %q", a)
		}
		if es, _ := st.AllowEntries(); len(es) != 2 || es[0].Network != "198.51.100.200/32" || es[0].Note != "my other server" || !es[0].On || es[1].On {
			t.Errorf("entries %+v", es)
		}
		if why, ok := st.Marked("192.0.2.33", 1000); !ok || why != "you marked it as a person" {
			t.Errorf("person: %q %v", why, ok)
		}
		if m := st.Mode(modes.All); m != modes.Off {
			t.Errorf("everything: %q", m)
		}
		s, _ := st.Settings()
		if s.DryRun || !slices.Equal(s.RulesOff, []string{"web", "stray"}) {
			t.Errorf("settings dryRun %v rulesOff %q", s.DryRun, s.RulesOff)
		}
		p, _ := st.PortOff()
		if o := p["443/tcp"]; !o.Off || o.Since != 100 {
			t.Errorf("443: %+v", o)
		}
		if o := p["22/tcp"]; o.Off || o.OnSince != 200 {
			t.Errorf("22: %+v", o)
		}
		if m := st.Mode("port:443/tcp"); m != modes.Watch {
			t.Errorf("port 443: %q", m)
		}
	}
	check()
	st.Close()
	st = openAt(t, path) // again: nothing imported twice
	check()
	// Back on: the mode from before Off (dry run was off).
	if err := st.SetAllOff(false, 300); err != nil {
		t.Fatal(err)
	}
	if m := st.Mode(modes.All); m != modes.Enforce {
		t.Errorf("after on: %q", m)
	}
}

func TestNewDatabaseWatches(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	if m := st.Mode(modes.All); m != modes.Watch {
		t.Fatalf("a new bouncer starts in %q", m)
	}
	if s, _ := st.Settings(); !s.DryRun {
		t.Fatal("settings don't say dry run")
	}
}

func TestModesBehindOldSettings(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	s, _ := st.Settings()
	s.DryRun, s.RulesOff, s.RulesWatch = false, []string{"probe"}, []string{"ssh"}
	if err := st.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	for scope, want := range map[string]string{modes.All: modes.Enforce, "rule:probe": modes.Off, "rule:ssh": modes.Watch, "rule:web": modes.Enforce} {
		if m := st.Mode(scope); m != want {
			t.Errorf("%s: %q, want %q", scope, m, want)
		}
	}
	got, _ := st.Settings()
	if got.DryRun || !slices.Equal(got.RulesOff, []string{"probe"}) || !slices.Equal(got.RulesWatch, []string{"ssh"}) || !got.Watching("ssh") || got.Watching("probe") {
		t.Errorf("settings %v %q %q", got.DryRun, got.RulesOff, got.RulesWatch)
	}
	// An old page sends no rulesWatch: the rules in Watch stay there.
	got.RulesWatch = nil
	got.RulesOff = []string{}
	st.SaveSettings(got)
	if m := st.Mode("rule:ssh"); m != modes.Watch {
		t.Errorf("ssh after an old save: %q", m)
	}
	if m := st.Mode("rule:probe"); m != modes.Enforce {
		t.Errorf("probe switched on: %q", m)
	}
	// Off keeps the dry-run choice for when it is turned on again.
	st.SetAllOff(true, 10)
	got, _ = st.Settings()
	got.DryRun = true
	st.SaveSettings(got)
	if m := st.Mode(modes.All); m != modes.Off {
		t.Errorf("saving settings turned it on: %q", m)
	}
	if got, _ := st.Settings(); !got.DryRun {
		t.Error("dry run lost while off")
	}
	st.SetAllOff(false, 20)
	if m := st.Mode(modes.All); m != modes.Watch {
		t.Errorf("after on: %q", m)
	}
	// The port switches.
	st.SavePortOff(map[string]services.Off{"443/tcp": {Off: true, Since: 5}})
	if m := st.Mode("port:443/tcp"); m != modes.Watch {
		t.Errorf("port: %q", m)
	}
	st.SavePortOff(map[string]services.Off{})
	if p, _ := st.PortOff(); len(p) != 0 || st.Mode("port:443/tcp") != modes.Enforce {
		t.Errorf("port switches left: %+v", p)
	}
	// Bad scopes and modes are refused.
	for _, c := range [][2]string{{"rule:nope", modes.Watch}, {modes.All, "bogus"}, {"service:x", modes.Watch}, {"port:nope", modes.Watch}} {
		if err := st.SetMode(c[0], c[1], 30); err == nil {
			t.Errorf("SetMode(%q, %q) accepted", c[0], c[1])
		}
	}
	if err := st.SetMode("rule:web", modes.Watch, 30); err != nil || st.Mode("rule:web") != modes.Watch {
		t.Errorf("rule watch: %v", err)
	}
	// a service Off: not judged at all; Watch again keeps when it went off
	if err := st.SetMode("port:443/tcp", modes.Off, 35); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.PortOff(); !p["443/tcp"].Off || !p["443/tcp"].Silent || p["443/tcp"].Since != 35 || st.Mode("port:443/tcp") != modes.Off {
		t.Errorf("port off: %+v", p)
	}
	st.SetMode("port:443/tcp", modes.Watch, 36)
	if p, _ := st.PortOff(); !p["443/tcp"].Off || p["443/tcp"].Silent || p["443/tcp"].Since != 35 {
		t.Errorf("port off to watch: %+v", p)
	}
	if err := st.SetMode("port:22/tcp", modes.Watch, 40); err != nil {
		t.Fatal(err)
	}
	if p, _ := st.PortOff(); !p["22/tcp"].Off || p["22/tcp"].Since != 40 {
		t.Errorf("port by SetMode: %+v", p)
	}
	st.SetMode("port:22/tcp", modes.Enforce, 50)
	if p, _ := st.PortOff(); p["22/tcp"].Off || p["22/tcp"].OnSince != 50 {
		t.Errorf("port on by SetMode: %+v", p)
	}
}

func TestNeverBanTable(t *testing.T) {
	st := openAt(t, filepath.Join(t.TempDir(), "t.db"))
	st.SetAllow("203.0.113.5/32", "a friend", true)
	st.SetAllow("203.0.113.5/32", "", false) // the note stays
	st.SetAllow("friend.example.org", "", true)
	st.MarkPerson("192.0.2.0/28", "you said its ban was wrong", 1000)
	st.MarkPerson("198.51.100.9/32", "you marked it as a person", 10)
	if a, _ := st.Allowlist(); !slices.Equal(a, []string{"friend.example.org"}) {
		t.Errorf("allowlist %q", a)
	}
	if why, ok := st.Marked("192.0.2.5", 500); !ok || why != "you said its ban was wrong" {
		t.Errorf("inside a marked range: %q %v", why, ok)
	}
	if _, ok := st.Marked("198.51.100.9", 500); ok {
		t.Error("an ended mark still counts")
	}
	if ps, _ := st.People(500); len(ps) != 1 || ps[0].Network != "192.0.2.0/28" {
		t.Errorf("people %+v", ps)
	}
	es, err := st.NeverBanEntries(500)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range es {
		kinds[e.Entry] = e.Kind
	}
	if len(es) != 3 || kinds["203.0.113.5/32"] != "allowed" || kinds["friend.example.org"] != "allowed" || kinds["192.0.2.0/28"] != "person" {
		t.Errorf("entries %+v", es)
	}
	st.DeleteAllow("203.0.113.5/32")
	st.UnmarkPerson("192.0.2.0/28")
	if es, _ := st.NeverBanEntries(500); len(es) != 1 {
		t.Errorf("after removing: %+v", es)
	}
}
