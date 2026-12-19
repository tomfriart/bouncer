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
	p.Saw("/api/health", "198.51.100.1", 1)
	p.Saw("/s/a/b/c/d/e.jpg", "198.51.100.1", 1) // kept as its first four parts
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
		p.Saw(fmt.Sprintf("/f/%d", i), "198.51.100.1", int64(i))
	}
	if n := p.Len(); n > maxPaths {
		t.Fatalf("grew to %d", n)
	}
	var nilPaths *Paths
	nilPaths.Saw("/x", "198.51.100.1", 1)
	if nilPaths.Snapshot().Covers("/x") {
		t.Fatal("nil")
	}
}

// A path is used when sites answered it for at least two other address
// groups (an IPv6 /64 is one).
func TestPathUsedByOthers(t *testing.T) {
	p := &Paths{}
	p.Saw("/admin/", "203.0.113.5", 1) // the asker itself
	p.Saw("/admin/", "2001:db8::1", 2)
	if p.UsedByOthers("/admin/", "203.0.113.5") {
		t.Fatal("one other is not enough")
	}
	p.Saw("/admin/", "2001:db8::2", 3) // the same /64
	if p.UsedByOthers("/admin/", "203.0.113.5") {
		t.Fatal("one /64 counted twice")
	}
	p.Saw("/admin/", "198.51.100.9", 4)
	if !p.UsedByOthers("/admin/", "203.0.113.5") || !p.UsedByOthers("/ADMIN/", "192.0.2.1") {
		t.Fatal("two others")
	}
	q := &Paths{}
	q.Saw("/x", "2001:db8::1", 1)
	q.Saw("/x", "198.51.100.9", 1)
	if q.UsedByOthers("/x", "2001:db8::77") { // its own /64 and one other
		t.Fatal("counted the asker's own /64")
	}
	if p.UsedByOthers("/other", "192.0.2.1") || (*Paths)(nil).UsedByOthers("/admin/", "192.0.2.1") {
		t.Fatal("unknown path")
	}
	p.Saw("/a/b/c/d/deep.js", "198.51.100.9", 5)
	p.Saw("/a/b/c/d/other.js", "2001:db8::1", 5)
	if !p.UsedByOthers("/a/b/c/d/x.js", "192.0.2.1") {
		t.Fatal("a deep path counts as its folder")
	}
}
