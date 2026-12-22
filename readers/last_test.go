package readers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLastLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	var b strings.Builder
	for i := 1; i <= 500; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	b.WriteString("partial") // not finished yet: not shown
	os.WriteFile(p, []byte(b.String()), 0o644)
	lines, cur, err := LastLines(p, 3, 1<<20)
	if err != nil || strings.Join(lines, "|") != "line 498|line 499|line 500" {
		t.Fatalf("%q %v", lines, err)
	}
	// the cursor continues after the last whole line, like Tail
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(" now\nline 502\n")
	f.Close()
	got, _, err := (&Tail{Path: p}).Poll(cur)
	if err != nil || strings.Join(got, "|") != "partial now|line 502" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestLastLinesShortAndLong(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	os.WriteFile(p, []byte("one\ntwo\n"), 0o644)
	if lines, _, _ := LastLines(p, 200, 1<<20); strings.Join(lines, "|") != "one|two" {
		t.Fatalf("%q", lines)
	}
	// only maxBytes are read from the end; a long line stays whole (the page cuts it)
	os.WriteFile(p, []byte(strings.Repeat("x", 10000)+"\nshort\n"), 0o644)
	lines, _, _ := LastLines(p, 200, 100)
	if strings.Join(lines, "|") != "short" {
		t.Fatalf("%q", lines)
	}
	os.WriteFile(p, []byte(strings.Repeat("y", 10000)+"\n"), 0o644)
	lines, _, _ = LastLines(p, 5, 1<<20)
	if len(lines) != 1 || len(lines[0]) != 10000 {
		t.Fatalf("%d lines, %d bytes", len(lines), len(lines[0]))
	}
	if _, _, err := LastLines(filepath.Join(t.TempDir(), "none"), 5, 100); err == nil {
		t.Fatal("no error for a missing file")
	}
}

// Many short lines: only the last n are split off, and the answer is right.
func TestLastLinesManyBlank(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.log")
	os.WriteFile(p, []byte(strings.Repeat("\n", 1<<20)+"end\n"), 0o644)
	lines, _, _ := LastLines(p, 3, 4<<20)
	if strings.Join(lines, "|") != "||end" {
		t.Fatalf("%q", lines)
	}
}
