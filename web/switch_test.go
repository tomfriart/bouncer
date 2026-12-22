package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"

	"bouncer/detect"
)

// One page, at /. Bookmarks of /new/ (0.25 and 0.26) and /old/ (0.27) lead to it.
func TestOnePage(t *testing.T) {
	v := setup(t)
	if page := v.do("GET", "/", "", lan, nil).Body.String(); !strings.Contains(page, `id="navSide"`) || strings.Contains(page, "/old/") {
		t.Error("/ is not the page, or still links the old one")
	}
	for _, p := range []string{"/new", "/new/", "/old", "/old/", "/old/app.js"} {
		if w := v.do("GET", p, "", lan, nil); w.Code != 301 || w.Header().Get("Location") != "/" {
			t.Errorf("%s: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}
}

// pageScripts are the page's own files, by name.
func pageScripts(t *testing.T) map[string]string {
	t.Helper()
	files, err := fs.Glob(static, "static/*.js")
	if err != nil || len(files) < 10 {
		t.Fatalf("%q %v", files, err)
	}
	out := map[string]string{}
	for _, f := range files {
		b, err := fs.ReadFile(static, f)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimPrefix(f, "static/")] = string(b)
	}
	return out
}

// Every file a script imports is there: a missing one is a blank page.
func TestPageScriptsImportWhatIsThere(t *testing.T) {
	v := setup(t)
	scripts := pageScripts(t)
	n := 0
	for name, js := range scripts {
		if strings.Contains(js, "/old/") {
			t.Errorf("%s links the old page", name)
		}
		for _, m := range regexp.MustCompile(`(?m)(?:^import [^;]*|\bimport\()"\./([^"]+)"`).FindAllStringSubmatch(js, -1) {
			n++
			if w := v.do("GET", "/"+m[1], "", lan, nil); w.Code != 200 {
				t.Errorf("%s imports %s: %d", name, m[1], w.Code)
			}
		}
	}
	// the map's shapes are big: Statistics fetches them when it is opened, and no script at the start
	if !strings.Contains(scripts["stats.js"], `import("./world.js")`) {
		t.Error("Statistics doesn't load the map")
	}
	for name, js := range scripts {
		if regexp.MustCompile(`(?m)^import [^;]*"\./world\.js"`).MatchString(js) {
			t.Errorf("%s loads the map with every page", name)
		}
	}
	if n < 20 {
		t.Errorf("found only %d imports", n)
	}
}

// The page calls the same evidence certain as the engine does, once, and has
// words for every rule.
func TestPageKnowsTheRules(t *testing.T) {
	var found []string
	scripts := pageScripts(t)
	for name, js := range scripts {
		for _, m := range regexp.MustCompile(`new Set\((\["probe"[^\]]*\])\)`).FindAllStringSubmatch(js, -1) {
			found = append(found, name)
			in := map[string]bool{}
			for _, r := range regexp.MustCompile(`"(\w+)"`).FindAllStringSubmatch(m[1], -1) {
				in[r[1]] = true
			}
			for r := range detect.CertainRules {
				if !in[r] {
					t.Errorf("%s: %s isn't certain", name, r)
				}
			}
			if len(in) != len(detect.CertainRules) {
				t.Errorf("%s: %v, the engine has %v", name, in, detect.CertainRules)
			}
		}
	}
	if len(found) != 1 {
		t.Errorf("the list of certain rules is in %q", found)
	}
	_, words, _ := strings.Cut(scripts["lib.js"], "export const ruleWords = {")
	words, _, _ = strings.Cut(words, "};")
	rules := []string{"scan", "ssh", "web", "login", "nohost", "owndomain", "burst", "manual"}
	for r := range detect.CertainRules {
		rules = append(rules, r)
	}
	for _, r := range rules {
		if !regexp.MustCompile(`\b` + r + `: "`).MatchString(words) {
			t.Errorf("no words for %s", r)
		}
	}
}
