package web

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"bouncer/readers"
)

// LogFile is one log bouncer reads; Path may be a glob (the newest match).
type LogFile struct {
	Name string
	Path string
	// Kind says what the rules count a line as ("probe", "ssh", …; "": not
	// counted), for the plain view; nil: nothing
	Kind func(line string) string
	// Read reads the lines when they aren't a text file's (CrowdSec's database
	// at Path); nil: Path is one
	Read LogReader
}

// LogReader gives the last n lines, or those after a cursor, and the next cursor.
type LogReader interface {
	LastLines(n int) (lines []string, cursor string, err error)
	LinesAfter(cursor string) (lines []string, next string, err error)
}

func (l LogFile) last(n int) ([]string, string, error) {
	if l.Read != nil {
		return l.Read.LastLines(n)
	}
	return readers.LastLines(l.current(), n, logMaxBytes)
}

func (l LogFile) after(cursor string) ([]string, string, error) {
	if l.Read != nil {
		return l.Read.LinesAfter(cursor)
	}
	return (&readers.Tail{Path: l.current(), Max: logMaxNew}).Poll(cursor)
}

type rotatedFile struct {
	File string `json:"file"`
	Size int64  `json:"size"`
}

type logInfo struct {
	Name    string        `json:"name"`
	File    string        `json:"file"` // the file read now
	Size    int64         `json:"size"`
	Rotated []rotatedFile `json:"rotated"` // older copies next to it
	Total   int64         `json:"total"`
	Error   string        `json:"error,omitempty"`
}

func isGlob(p string) bool { return strings.ContainsAny(p, "*?[") }

// info reads a log's size and that of its rotated copies: files next to it
// named after it (access.log.1, access.log.2.gz, auth.log-20261217), or for a
// glob the other matches.
func (l LogFile) info() logInfo {
	cur := l.Path
	if isGlob(cur) {
		cur = readers.NewestMatch(cur)
	}
	out := logInfo{Name: l.Name, File: filepath.Base(cur), Rotated: []rotatedFile{}}
	if fi, err := os.Stat(cur); err != nil {
		out.Error = err.Error()
	} else {
		out.Size, out.Total = fi.Size(), fi.Size()
	}
	if l.Read != nil {
		return out
	}
	dir, base := filepath.Dir(cur), filepath.Base(cur)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || name == base {
			continue
		}
		mine := strings.HasPrefix(name, base+".") || strings.HasPrefix(name, base+"-")
		if isGlob(l.Path) {
			mine, _ = filepath.Match(filepath.Base(l.Path), name)
		}
		if !mine {
			continue
		}
		if fi, err := e.Info(); err == nil {
			out.Rotated = append(out.Rotated, rotatedFile{name, fi.Size()})
			out.Total += fi.Size()
		}
	}
	sort.Slice(out.Rotated, func(i, j int) bool { return out.Rotated[i].File < out.Rotated[j].File })
	return out
}

func (l LogFile) current() string {
	if isGlob(l.Path) {
		return readers.NewestMatch(l.Path)
	}
	return l.Path
}

// listLogs: each log's file and disk use.
func (s *Server) listLogs(w http.ResponseWriter, r *http.Request) {
	out := []logInfo{}
	for _, l := range s.x.Logs {
		out = append(out, l.info())
	}
	writeJSON(w, 200, out)
}

const (
	logLines    = 200     // lines shown at first
	logMaxLines = 1000    // most lines in one answer
	logMaxBytes = 4 << 20 // read from the end at first
	logMaxNew   = 1 << 20 // read per poll after that
)

// logLines: the last lines of a log, or with after=<cursor> the lines written
// since; the answer's cursor is the next after.
func (s *Server) logLines(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var lf *LogFile
	for i := range s.x.Logs {
		if s.x.Logs[i].Name == q.Get("name") {
			lf = &s.x.Logs[i]
		}
	}
	if lf == nil {
		writeErr(w, 404, "no such log")
		return
	}
	n, _ := strconv.Atoi(q.Get("lines"))
	if n <= 0 || n > logMaxLines {
		n = logLines
	}
	if after := q.Get("after"); after != "" {
		lines, next, err := lf.after(after)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if len(lines) > logMaxLines {
			lines = lines[len(lines)-logMaxLines:]
		}
		kinds, cc := s.annotate(lf, lines) // on the whole lines
		for i := range lines {
			lines[i] = readers.Shown(lines[i])
		}
		if lines == nil {
			lines = []string{}
		}
		writeJSON(w, 200, map[string]any{"lines": lines, "cursor": next, "kinds": kinds, "countries": cc, "resources": s.resourceNames(lf)})
		return
	}
	lines, cur, err := lf.last(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if lines == nil {
		lines = []string{}
	}
	kinds, cc := s.annotate(lf, lines) // on the whole lines
	for i := range lines {
		lines[i] = readers.Shown(lines[i])
	}
	writeJSON(w, 200, map[string]any{"lines": lines, "cursor": cur, "kinds": kinds, "countries": cc, "resources": s.resourceNames(lf)})
}

// resourceNames: the names of the resources Pangolin's log gives by number.
func (s *Server) resourceNames(lf *LogFile) map[string]string {
	if lf.Name != "pangolin" {
		return map[string]string{}
	}
	return s.x.Resources.Names()
}

// addrToken: what may be an IP address in a log line
var addrToken = regexp.MustCompile(`[0-9A-Fa-f:.]{7,45}`)

// cgnat: shared addresses (100.64.0.0/10, such as Tailscale's), never a country
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// annotate: what the rules count each line as, and the country of each public
// address in the lines (for the plain view).
func (s *Server) annotate(lf *LogFile, lines []string) ([]string, map[string]string) {
	kinds := make([]string, len(lines))
	cc := map[string]string{}
	for i, l := range lines {
		if lf.Kind != nil {
			kinds[i] = lf.Kind(l)
		}
		for _, t := range addrToken.FindAllString(l, -1) {
			t = strings.Trim(t, ".:")
			if _, ok := cc[t]; ok {
				continue
			}
			a, err := netip.ParseAddr(t)
			if err != nil || !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) {
				continue
			}
			cc[t] = s.geo.Country(t)
		}
	}
	return kinds, cc
}
