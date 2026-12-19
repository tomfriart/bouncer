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
	p.Saw("/api/health", 1)
	p.Saw("/s/a/b/c/d/e.jpg", 1) // kept as its first four parts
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
		p.Saw(fmt.Sprintf("/f/%d", i), int64(i))
	}
	if n := p.Len(); n > maxPaths {
		t.Fatalf("grew to %d", n)
	}
	var nilPaths *Paths
	nilPaths.Saw("/x", 1)
	if nilPaths.Snapshot().Covers("/x") {
		t.Fatal("nil")
	}
}
