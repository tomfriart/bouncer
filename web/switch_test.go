package web

import (
	"strings"
	"testing"
)

// 0.27: the new page is at /, the old one at /old/ for one release; /new/
// bookmarks land on /.
func TestNewPageAtRoot(t *testing.T) {
	v := setup(t)
	if page := v.do("GET", "/", "", lan, nil).Body.String(); !strings.Contains(page, `id="navSide"`) || !strings.Contains(page, `href="/old/"`) {
		t.Errorf("/ is not the new page")
	}
	if page := v.do("GET", "/old/", "", lan, nil).Body.String(); !strings.Contains(page, `data-tab="activity"`) || !strings.Contains(page, `src="/plainlog.js"`) {
		t.Errorf("/old/ is not the old page")
	}
	for _, p := range []string{"/app.js", "/lib.js", "/logs.js", "/plainlog.js", "/old/app.js", "/old/style.css", "/style.css", "/icon.svg"} {
		if w := v.do("GET", p, "", lan, nil); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/new/", "/new"} {
		if w := v.do("GET", p, "", lan, nil); w.Code != 301 || w.Header().Get("Location") != "/" {
			t.Errorf("%s: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}
}
