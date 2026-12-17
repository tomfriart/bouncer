package readers

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

// MaxLineShown: longer lines are cut when shown on the page.
const MaxLineShown = 4000

// LastLines returns the last n complete lines of a file, reading at most
// maxBytes from its end, and a cursor (as Tail's) just after the last one, so
// Tail.Poll continues from there.
func LastLines(path string, n int, maxBytes int64) ([]string, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, "", err
	}
	var ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	size := fi.Size()
	start := max(size-maxBytes, 0)
	buf := make([]byte, size-start)
	if _, err := f.ReadAt(buf, start); err != nil && err != io.EOF {
		return nil, "", err
	}
	end := bytes.LastIndexByte(buf, '\n') + 1 // after the last whole line
	whole := buf[:end]
	if start > 0 { // the first line may be cut: drop it
		if i := bytes.IndexByte(whole, '\n'); i >= 0 {
			whole = whole[i+1:]
		}
	}
	// split off only the last n lines, from the end: a file of short lines
	// can hold millions in 4 MiB
	var parts [][]byte
	if len(whole) > 0 {
		body := bytes.TrimSuffix(whole, []byte("\n"))
		i := len(body)
		for k := 0; k < n; k++ {
			j := bytes.LastIndexByte(body[:i], '\n')
			parts = append(parts, body[j+1:i])
			if j < 0 {
				break
			}
			i = j
		}
		slices.Reverse(parts)
	}
	lines := make([]string, len(parts))
	for i, p := range parts {
		lines[i] = Shown(string(p))
	}
	return lines, fmt.Sprintf("%d:%d", ino, start+int64(end)), nil
}

// Shown cuts a line for the page.
func Shown(l string) string {
	if len(l) > MaxLineShown {
		return l[:MaxLineShown] + " …"
	}
	return l
}

// NewestMatch is the newest file matching a glob (pattern itself when none).
func NewestMatch(pattern string) string {
	ms, _ := filepath.Glob(pattern)
	best, bestT := pattern, time.Time{}
	for _, m := range ms {
		if fi, err := os.Stat(m); err == nil && !fi.IsDir() && fi.ModTime().After(bestT) {
			best, bestT = m, fi.ModTime()
		}
	}
	return best
}
