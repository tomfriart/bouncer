package event

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanInvalidUTF8(t *testing.T) {
	if got := Clean("a\xffb"); !utf8.ValidString(got) || !strings.HasPrefix(got, "a") {
		t.Fatalf("Clean = %q", got)
	}
}

func TestCleanCutsOnRune(t *testing.T) {
	s := strings.Repeat("é", MaxRaw) // 2 bytes each
	got := Clean(s)
	if len(got) > MaxRaw || !utf8.ValidString(got) {
		t.Fatalf("len %d valid %v", len(got), utf8.ValidString(got))
	}
}
