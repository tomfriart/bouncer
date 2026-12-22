// Package readers turns log lines and firewall packets into bouncer events.
package readers

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Tail follows a log file. Its position is a cursor "<inode>:<offset>" that the
// caller stores together with the events, so a restart neither loses nor repeats lines.
type Tail struct {
	Path string
	Max  int64 // bytes read per Poll; default 4 MiB
}

func parseCursor(c string) (ino uint64, off int64, ok bool) {
	a, b, found := strings.Cut(c, ":")
	if !found {
		return 0, 0, false
	}
	i, err1 := strconv.ParseUint(a, 10, 64)
	o, err2 := strconv.ParseInt(b, 10, 64)
	if err1 != nil || err2 != nil || o < 0 {
		return 0, 0, false
	}
	return i, o, true
}

// rest returns the lines written to a log after off, before it was moved away
// (rotation) to another name in its folder; false when there are none, or it is
// gone.
func (t *Tail) rest(ino uint64, off int64) ([]string, string, bool) {
	dir := filepath.Dir(t.Path)
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if !e.Type().IsRegular() {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Ino != ino {
			continue
		}
		old := &Tail{Path: filepath.Join(dir, e.Name()), Max: t.Max}
		if old.Path == t.Path {
			return nil, "", false
		}
		lines, next, err := old.Poll(fmt.Sprintf("%d:%d", ino, off))
		return lines, next, err == nil && len(lines) > 0
	}
	return nil, "", false
}

// Poll returns the complete lines written after cursor. An empty or unreadable
// cursor starts at the end of the file: old lines are not replayed. A new file
// at the path (rotation) or a file shorter than the offset (truncation) is read
// from the start, after what is left in the old one.
func (t *Tail) Poll(cursor string) ([]string, string, error) {
	f, err := os.Open(t.Path)
	if err != nil {
		return nil, cursor, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, cursor, err
	}
	var ino uint64
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		ino = st.Ino
	}
	size := fi.Size()
	cIno, off, ok := parseCursor(cursor)
	switch {
	case !ok:
		return nil, fmt.Sprintf("%d:%d", ino, size), nil
	case cIno != ino:
		if lines, next, ok := t.rest(cIno, off); ok {
			return lines, next, nil
		}
		off = 0
	case size < off:
		off = 0
	}
	max := t.Max
	if max <= 0 {
		max = 4 << 20
	}
	n := min(size-off, max)
	if n <= 0 {
		return nil, fmt.Sprintf("%d:%d", ino, off), nil
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, off); err != nil && err != io.EOF {
		return nil, cursor, err
	}
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		if n < max {
			return nil, fmt.Sprintf("%d:%d", ino, off), nil // a line still being written
		}
		// one line longer than max: take this much of it as a line
		return []string{string(buf)}, fmt.Sprintf("%d:%d", ino, off+n), nil
	}
	var lines []string
	for _, l := range bytes.Split(buf[:end], []byte{'\n'}) {
		lines = append(lines, strings.TrimSuffix(string(l), "\r"))
	}
	return lines, fmt.Sprintf("%d:%d", ino, off+int64(end)+1), nil
}
