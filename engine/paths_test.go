package engine

import (
	"fmt"
	"testing"
)

func TestPaths(t *testing.T) {
	p := &Paths{}
	if p.Snapshot().Covers("/x") {
		t.Fatal("empty")
	}
	p.Saw("app.example.com", "/api/health", "198.51.100.1", 1)
	p.Saw("app.example.com", "/s/a/b/c/d/e.jpg", "198.51.100.1", 1) // kept as its first four parts
	ix := p.Snapshot()
	for path, want := range map[string]bool{
		"/api/health": true,  // answered
		"/api":        true,  // something under it was answered
		"/api/":       true,  //
		"/ap":         true,  // a prefix of an answered path
		"/app/":       false, // nothing
		"/api/x.js":   false, // a sibling
		"/s/a/b/c/":   true,  // the shortened path
		"/s/a/b/c/z":  true,  // inside the shortened folder: can't tell, so yes
		"/s/a/b/x":    false,
	} {
		if got := ix.Covers(path); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
	for i := 0; i < maxPaths+10; i++ {
		p.Saw("app.example.com", fmt.Sprintf("/f/%d", i), "198.51.100.1", int64(i))
	}
	if n := p.Len(); n > maxPaths {
		t.Fatalf("grew to %d", n)
	}
	var nilPaths *Paths
	nilPaths.Saw("app.example.com", "/x", "198.51.100.1", 1)
	if nilPaths.Snapshot().Covers("/x") {
		t.Fatal("nil")
	}
}

// A path is used when sites answered it for at least two other address
// groups (an IPv6 /64 is one).
func TestPathUsedByOthers(t *testing.T) {
	p := &Paths{}
	p.Saw("app.example.com", "/admin/", "203.0.113.5", 1) // the asker itself
	p.Saw("app.example.com", "/admin/", "2001:db8::1", 2)
	if p.UsedByOthers("/admin/", "203.0.113.5") {
		t.Fatal("one other is not enough")
	}
	p.Saw("app.example.com", "/admin/", "2001:db8::2", 3) // the same /64
	if p.UsedByOthers("/admin/", "203.0.113.5") {
		t.Fatal("one /64 counted twice")
	}
	p.Saw("app.example.com", "/admin/", "198.51.100.9", 4)
	if !p.UsedByOthers("/admin/", "203.0.113.5") || !p.UsedByOthers("/ADMIN/", "192.0.2.1") {
		t.Fatal("two others")
	}
	q := &Paths{}
	q.Saw("app.example.com", "/x", "2001:db8::1", 1)
	q.Saw("app.example.com", "/x", "198.51.100.9", 1)
	if q.UsedByOthers("/x", "2001:db8::77") { // its own /64 and one other
		t.Fatal("counted the asker's own /64")
	}
	if p.UsedByOthers("/other", "192.0.2.1") || (*Paths)(nil).UsedByOthers("/admin/", "192.0.2.1") {
		t.Fatal("unknown path")
	}
	p.Saw("app.example.com", "/a/b/c/d/deep.js", "198.51.100.9", 5)
	p.Saw("app.example.com", "/a/b/c/d/other.js", "2001:db8::1", 5)
	if !p.UsedByOthers("/a/b/c/d/x.js", "192.0.2.1") {
		t.Fatal("a deep path counts as its folder")
	}
}

// What one site answered says nothing about another: "served" is per site.
func TestPathAnsweredByItsSite(t *testing.T) {
	p := &Paths{}
	p.Saw("app.example.com", "/api/items", "203.0.113.5", 1)
	p.Saw("chat.example.com", "/api/items", "203.0.113.5", 2)
	p.Saw("app.example.com", "/a/b/c/d/deep", "203.0.113.5", 3)
	for _, c := range []struct {
		host, path string
		want       bool
	}{
		{"app.example.com", "/api/items", true}, {"chat.example.com", "/api/items", true}, {"files.example.com", "/api/items", false},
		{"app.example.com", "/api/other", false}, {"app.example.com", "/a/b/c/d/x", true}, {"chat.example.com", "/a/b/c/d/x", false}, {"", "", false},
	} {
		if got := p.Answered(c.host, c.path); got != c.want {
			t.Errorf("%s%s: %v", c.host, c.path, got)
		}
	}
	for i := 0; i < 200; i++ { // any name leads to a wildcard site: it can't fill the memory
		p.Saw(fmt.Sprintf("n%d.example.com", i), "/api/items", "203.0.113.5", 4)
	}
	if n := len(p.m["/api/items"].hosts); n > maxPathHosts {
		t.Errorf("%d names kept for one path", n)
	}
	if (*Paths)(nil).Answered("app.example.com", "/api/items") {
		t.Error("nil")
	}
}
