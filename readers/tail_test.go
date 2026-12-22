package readers

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func poll(t *testing.T, tl *Tail, cur string) ([]string, string) {
	t.Helper()
	lines, next, err := tl.Poll(cur)
	if err != nil {
		t.Fatal(err)
	}
	return lines, next
}

func TestTailStartsAtEnd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "old 1\nold 2\n")
	tl := &Tail{Path: p}
	lines, next := poll(t, tl, "")
	if len(lines) != 0 {
		t.Fatalf("lines = %q, want none", lines)
	}
	appendTo(t, p, "new\n")
	lines, _ = poll(t, tl, next)
	if !reflect.DeepEqual(lines, []string{"new"}) {
		t.Fatalf("lines = %q", lines)
	}
}

func TestTailReadsNewLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "a\nb\n")
	lines, cur := poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"a", "b"}) {
		t.Fatalf("lines = %q", lines)
	}
	lines, _ = poll(t, tl, cur)
	if len(lines) != 0 {
		t.Fatalf("read again: %q", lines)
	}
}

func TestTailPartialLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "half")
	lines, cur := poll(t, tl, cur)
	if len(lines) != 0 {
		t.Fatalf("partial line returned: %q", lines)
	}
	appendTo(t, p, " done\n")
	lines, _ = poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"half done"}) {
		t.Fatalf("lines = %q", lines)
	}
}

func TestTailRotation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "one\n")
	_, cur = poll(t, tl, cur)
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "two\nthree\n")
	lines, _ := poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"two", "three"}) {
		t.Fatalf("lines = %q", lines)
	}
}

func TestTailTruncate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "a long first line\n")
	_, cur = poll(t, tl, cur)
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "x\n")
	lines, _ := poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"x"}) {
		t.Fatalf("lines = %q", lines)
	}
}

func TestTailMissingFile(t *testing.T) {
	tl := &Tail{Path: filepath.Join(t.TempDir(), "nope")}
	_, next, err := tl.Poll("12:34")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("err = %v", err)
	}
	if next != "12:34" {
		t.Fatalf("cursor changed to %q", next)
	}
}

func TestTailMaxPerPoll(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p, Max: 8}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "aaa\nbbb\nccc\n")
	lines, cur := poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"aaa", "bbb"}) {
		t.Fatalf("first poll %q", lines)
	}
	lines, _ = poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"ccc"}) {
		t.Fatalf("second poll %q", lines)
	}
}

func TestTailLongLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "")
	tl := &Tail{Path: p, Max: 4}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "abcdefg\nh\n")
	lines, cur := poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"abcd"}) {
		t.Fatalf("first poll %q", lines)
	}
	lines, _ = poll(t, tl, cur)
	if !reflect.DeepEqual(lines, []string{"efg"}) {
		t.Fatalf("second poll %q", lines)
	}
}

// Lines written just before a log was moved away are read from where it went.
func TestTailRotationKeepsLastLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	appendTo(t, p, "a\n")
	tl := &Tail{Path: p}
	_, cur := poll(t, tl, "")
	appendTo(t, p, "b\n")
	if err := os.Rename(p, p+".1"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, p, "c\n")
	var got []string
	for range 3 {
		var lines []string
		lines, cur = poll(t, tl, cur)
		got = append(got, lines...)
	}
	if !reflect.DeepEqual(got, []string{"b", "c"}) {
		t.Fatalf("lines = %q", got)
	}
}
