package web

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bouncer/engine"
	"bouncer/readers"
	"bouncer/store"
)

func TestLogsSizesAndLines(t *testing.T) {
	dir := t.TempDir()
	cur := filepath.Join(dir, "access.log")
	os.WriteFile(cur, []byte("a\nb\nc\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "access.log.1"), make([]byte, 1000), 0o644)
	os.WriteFile(filepath.Join(dir, "access.log.2.gz"), make([]byte, 500), 0o644)
	os.WriteFile(filepath.Join(dir, "other.log"), make([]byte, 9999), 0o644) // not this log's
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "traefik", Path: cur}, {Name: "sshd", Path: filepath.Join(dir, "missing.log")}}}
	})
	var list []struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		Rotated []struct {
			File string `json:"file"`
			Size int64  `json:"size"`
		} `json:"rotated"`
		Total int64  `json:"total"`
		Error string `json:"error"`
	}
	v.get(t, "/api/v1/logs", &list)
	if len(list) != 2 || list[0].Name != "traefik" || list[0].Size != 6 || len(list[0].Rotated) != 2 || list[0].Total != 1506 {
		t.Fatalf("got %+v", list)
	}
	if list[1].Error == "" {
		t.Fatalf("no error for a missing log: %+v", list[1])
	}
	var l struct {
		Lines  []string `json:"lines"`
		Cursor string   `json:"cursor"`
	}
	v.get(t, "/api/v1/logs/lines?name=traefik&lines=2", &l)
	if strings.Join(l.Lines, "|") != "b|c" || l.Cursor == "" {
		t.Fatalf("got %+v", l)
	}
	f, _ := os.OpenFile(cur, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("d\n")
	f.Close()
	var more struct {
		Lines  []string `json:"lines"`
		Cursor string   `json:"cursor"`
	}
	v.get(t, "/api/v1/logs/lines?name=traefik&after="+l.Cursor, &more)
	if strings.Join(more.Lines, "|") != "d" || more.Cursor == l.Cursor {
		t.Fatalf("got %+v", more)
	}
	if w := v.do("GET", "/api/v1/logs/lines?name=nosuch", "", lan, nil); w.Code != 404 {
		t.Fatalf("unknown log: %d", w.Code)
	}
}

// A glob follows the newest file; the older matches are its rotated copies.
func TestLogsGlob(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "pangolin-2026-12-16.log")
	newer := filepath.Join(dir, "pangolin-2026-12-17.log")
	os.WriteFile(old, []byte("x\n"), 0o644)
	os.WriteFile(newer, []byte("y\n"), 0o644)
	past := mustTime(t, "2026-12-16T00:00:00Z")
	os.Chtimes(old, past, past)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "pangolin", Path: filepath.Join(dir, "*.log")}}}
	})
	var list []struct {
		File    string `json:"file"`
		Rotated []struct {
			File string `json:"file"`
		} `json:"rotated"`
	}
	v.get(t, "/api/v1/logs", &list)
	if len(list) != 1 || list[0].File != "pangolin-2026-12-17.log" || len(list[0].Rotated) != 1 {
		t.Fatalf("got %+v", list)
	}
}

func mustTime(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return tm
}

// Each line comes with what the rules count it as, and its addresses'
// countries, for the plain view.
func TestLogLinesKinds(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "auth.log")
	os.WriteFile(p, []byte("x probe 203.0.113.5\nnothing here\nok from 2001:db8::9 and 10.0.0.1\n"), 0o644)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "sshd", Path: p, Kind: func(l string) string {
			if strings.Contains(l, "probe") {
				return "probe"
			}
			return ""
		}}}}
	})
	var l struct {
		Lines     []string          `json:"lines"`
		Kinds     []string          `json:"kinds"`
		Countries map[string]string `json:"countries"`
		Cursor    string            `json:"cursor"`
	}
	v.get(t, "/api/v1/logs/lines?name=sshd", &l)
	if strings.Join(l.Kinds, ",") != "probe,," {
		t.Fatalf("kinds %q", l.Kinds)
	}
	for _, ip := range []string{"203.0.113.5", "2001:db8::9"} {
		if _, ok := l.Countries[ip]; !ok {
			t.Fatalf("no country for %s: %v", ip, l.Countries)
		}
	}
	if _, ok := l.Countries["10.0.0.1"]; ok {
		t.Fatalf("a private address looked up: %v", l.Countries)
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("again probe 198.51.100.4\n")
	f.Close()
	cur := l.Cursor
	l.Kinds, l.Countries = nil, nil
	v.get(t, "/api/v1/logs/lines?name=sshd&after="+cur, &l)
	if _, ok := l.Countries["198.51.100.4"]; !ok || strings.Join(l.Kinds, ",") != "probe" {
		t.Fatalf("poll: %+v", l)
	}
}

// What the rules count a line as is worked out on the whole line, also in the
// first answer: a long probe isn't harmless because the page shows it cut.
func TestLogsLongLineKind(t *testing.T) {
	cur := filepath.Join(t.TempDir(), "access.log")
	long := strings.Repeat("x", readers.MaxLineShown) + "/.env"
	os.WriteFile(cur, []byte(long+"\n"), 0o644)
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Logs: []LogFile{{Name: "traefik", Path: cur, Kind: func(l string) string {
			if strings.HasSuffix(l, "/.env") {
				return "probe"
			}
			return ""
		}}}}
	})
	var l struct{ Lines, Kinds []string }
	v.get(t, "/api/v1/logs/lines?name=traefik", &l)
	if len(l.Lines) != 1 || len(l.Lines[0]) > readers.MaxLineShown+10 || l.Kinds[0] != "probe" {
		t.Fatalf("%d bytes, %q", len(l.Lines[0]), l.Kinds)
	}
}

// Pangolin's log gives a resource by number only: the answer has the names.
func TestLogsResourceNames(t *testing.T) {
	log := filepath.Join(t.TempDir(), "pangolin.log")
	os.WriteFile(log, []byte("x\n"), 0o644)
	names := &readers.Resources{}
	names.Saw("34-My-Wiki-router@http")
	v := setupX(t, func(*store.Store, *engine.Engine) Extras {
		return Extras{Resources: names, Logs: []LogFile{{Name: "pangolin", Path: log}, {Name: "traefik", Path: log}}}
	})
	for name, want := range map[string]string{"pangolin": "My-Wiki", "traefik": ""} {
		var a struct {
			Cursor    string
			Resources map[string]string
		}
		v.get(t, "/api/v1/logs/lines?name="+name, &a)
		if a.Resources["34"] != want {
			t.Errorf("%s: %v", name, a.Resources)
		}
		if v.get(t, "/api/v1/logs/lines?name="+name+"&after="+url.QueryEscape(a.Cursor), &a); a.Resources["34"] != want {
			t.Errorf("%s, new lines: %v", name, a.Resources)
		}
	}
}
