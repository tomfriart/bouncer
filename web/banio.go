package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/store"
)

// banFile is what GET /bans/export gives and POST /bans/import reads back.
type banFile struct {
	Bouncer  string     `json:"bouncer"`  // version that wrote it
	Exported int64      `json:"exported"` // unix time
	Bans     []banEntry `json:"bans"`
}

type banEntry struct {
	Network string `json:"network"`
	Reason  string `json:"reason,omitempty"`
	Note    string `json:"note,omitempty"`
	Expires *int64 `json:"expires"` // null: for good
}

const (
	maxImport     = 50000 // entries in one import
	maxImportSize = 8 << 20
	maxSkipShown  = 200
	maxBanDays    = 3650 // an imported ban ends within 10 years
)

func (s *Server) exportBans(w http.ResponseWriter, r *http.Request) {
	bans, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sort.Slice(bans, func(i, j int) bool { return bans[i].Network < bans[j].Network })
	day := time.Now().UTC().Format("2006-01-02")
	if r.URL.Query().Get("format") == "txt" {
		var b strings.Builder
		fmt.Fprintf(&b, "# bouncer %s: %d bans, %s\n", s.info.Version, len(bans), day)
		for _, x := range bans {
			b.WriteString(x.Network + "\n")
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="bouncer-bans-`+day+`.txt"`)
		w.Write([]byte(b.String()))
		return
	}
	f := banFile{Bouncer: s.info.Version, Exported: now(), Bans: []banEntry{}}
	for _, x := range bans {
		f.Bans = append(f.Bans, banEntry{Network: x.Network, Reason: x.Reason, Note: x.Note, Expires: x.Expires})
	}
	w.Header().Set("Content-Disposition", `attachment; filename="bouncer-bans-`+day+`.json"`)
	writeJSON(w, 200, f)
}

type skipped struct {
	Network string `json:"network"`
	Why     string `json:"why"`
}

// cut shortens s to at most n bytes, on a character boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// parseImport reads a bouncer export, or a plain list: one address or range
// per line, anything after it (after a space, comma, semicolon or #) ignored.
// Entries of a plain list end after days.
func parseImport(text string, days int64) ([]banEntry, error) {
	text = strings.TrimPrefix(text, "\uFEFF")
	if t := strings.TrimSpace(text); strings.HasPrefix(t, "{") {
		var f banFile
		if err := json.Unmarshal([]byte(t), &f); err != nil {
			return nil, fmt.Errorf("not a bouncer export: %v", err)
		}
		return f.Bans, nil
	}
	end := now() + days*86400
	var out []banEntry
	for _, line := range strings.Split(text, "\n") {
		line, _, _ = strings.Cut(line, "#")
		f := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
		if len(f) == 0 {
			continue
		}
		e := end
		out = append(out, banEntry{Network: f[0], Expires: &e})
	}
	return out, nil
}

// later says whether end a is later than b; nil is for good.
func later(a, b *int64) bool {
	if a == nil {
		return b != nil
	}
	return b != nil && *a > *b
}

type importPlan struct {
	puts            []*store.Ban
	added, extended int
	skips           []skipped
}

// planImport decides what an import does, given the active bans by network.
func planImport(entries []banEntry, name string, allow []string, active map[string]store.Ban, t int64) importPlan {
	p := importPlan{skips: []skipped{}}
	skip := func(n, why string) { p.skips = append(p.skips, skipped{cut(n, 60), why}) }
	seen := map[string]bool{}
	for _, e := range entries {
		n, err := detect.Normalize(e.Network)
		if err != nil {
			skip(e.Network, "not an address or range")
			continue
		}
		n = detect.Household(n)
		if seen[n] {
			continue
		}
		seen[n] = true
		if why, prot := detect.Protected(n, allow); prot {
			skip(n, why)
			continue
		}
		end := e.Expires
		if end != nil && *end <= t {
			skip(n, "its ban has ended")
			continue
		}
		if limit := t + maxBanDays*86400; end != nil && *end > limit {
			end = &limit
		}
		if old, ok := active[n]; ok {
			if !later(end, old.Expires) {
				skip(n, "already banned at least as long")
				continue
			}
			p.extended++
			old.Expires, old.HandSet = end, true
			p.puts = append(p.puts, &old)
			continue
		}
		p.added++
		reason := "imported"
		if r := strings.TrimSpace(e.Reason); r != "" {
			reason = "imported: " + cut(r, 200)
		}
		note := "imported from " + name
		if x := strings.TrimSpace(e.Note); x != "" {
			note += ": " + cut(x, 500)
		}
		p.puts = append(p.puts, &store.Ban{Network: n, Source: "manual", Reason: reason, Note: note, Created: t, Expires: end, Active: true})
	}
	return p
}

func (s *Server) activeByNetwork() (map[string]store.Ban, error) {
	bans, err := s.st.ActiveBans()
	m := make(map[string]store.Ban, len(bans))
	for _, b := range bans {
		m[b.Network] = b
	}
	return m, err
}

// importBans adds the bans of a list. Without apply it only says what it
// would do. Protected addresses, ended bans and bans that would get shorter
// are skipped; an address banned already keeps the later end. Applying is
// one transaction: all of it or nothing.
func (s *Server) importBans(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string `json:"name"`
		Text  string `json:"text"`
		Days  *int64 `json:"days"`
		Apply bool   `json:"apply"`
	}
	if !decodeMax(w, r, &in, maxImportSize) {
		return
	}
	days := int64(30)
	if in.Days != nil {
		days = *in.Days
	}
	if days < 1 || days > maxBanDays {
		writeErr(w, 400, fmt.Sprintf("days: give 1 to %d", maxBanDays))
		return
	}
	entries, err := parseImport(in.Text, days)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(entries) == 0 {
		writeErr(w, 400, "no addresses or ranges in this file")
		return
	}
	if len(entries) > maxImport {
		writeErr(w, 400, fmt.Sprintf("at most %d entries in one import", maxImport))
		return
	}
	name := cut(strings.TrimSpace(in.Name), 100)
	if name == "" {
		name = "a list"
	}
	allow, err := s.eng.AllowStrings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var p importPlan
	if in.Apply {
		s.eng.Lock() // the bans can't change between the plan and the write
		active, err := s.activeByNetwork()
		if err == nil {
			p = planImport(entries, name, allow, active, now())
			err = s.st.PutBans(p.puts)
		}
		s.eng.Unlock()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	} else {
		active, err := s.activeByNetwork()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		p = planImport(entries, name, allow, active, now())
	}
	out := map[string]any{"added": p.added, "extended": p.extended, "skippedCount": len(p.skips), "applied": in.Apply}
	if len(p.skips) > maxSkipShown {
		p.skips = p.skips[:maxSkipShown]
	}
	out["skipped"] = p.skips
	if in.Apply && len(p.puts) > 0 {
		out["warning"] = s.reconcile(r)
	}
	writeJSON(w, 200, out)
}

// suggestions lists the probe patterns bouncer learned from banned scanners,
// and those it added by itself.
func (s *Server) suggestions(w http.ResponseWriter, r *http.Request) {
	learned := s.eng.Learned()
	if learned == nil {
		learned = []engine.Learned{}
	}
	writeJSON(w, 200, map[string]any{"suggestions": s.eng.Suggestions(), "learned": learned})
}

// actOnSuggestion adds a suggestion to the probe list, or never suggests it
// again.
func (s *Server) actOnSuggestion(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Pattern string `json:"pattern"`
		Action  string `json:"action"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Action != "add" && in.Action != "never" {
		writeErr(w, 400, "action: add or never")
		return
	}
	if err := s.eng.ActOnSuggestion(in.Pattern, in.Action); errors.Is(err, engine.ErrNotSuggested) {
		writeErr(w, 404, err.Error())
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"pattern": in.Pattern, "action": in.Action})
}
