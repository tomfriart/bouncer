package web

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

// A list the page shows a page at a time: at most pageMax rows, pageDefault
// when it asks for none. Lists grow with traffic; a page never loads them whole.
const (
	pageDefault = 25
	pageMax     = 200
)

type pageQ struct {
	On     bool // the caller asked for a page (offset given); otherwise the old answer (some took a limit already)
	Limit  int
	Offset int
	Q      string // search, lower case
	Since  int64  // hours=N: from N hours ago (0: all)
	Export bool   // export=csv: the whole filtered list as CSV, no page
}

// readPage reads limit, offset, q and hours.
func readPage(r *http.Request) (pageQ, error) {
	q := r.URL.Query()
	p := pageQ{Limit: pageDefault, Q: strings.ToLower(strings.TrimSpace(q.Get("q")))}
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		p.Limit = min(n, pageMax)
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return p, fmt.Errorf("offset: a number from 0")
		}
		p.On, p.Offset = true, n
	}
	switch q.Get("export") {
	case "":
	case "csv":
		p.On, p.Export = true, true
	default:
		return p, fmt.Errorf("export: csv")
	}
	if v := q.Get("hours"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 24*3650 { // up to 10 years: Statistics links its longest periods here
			return p, fmt.Errorf("hours: 1 to 87600")
		}
		p.Since = now() - int64(n)*3600
	}
	return p, nil
}

type pageOut[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Offset int `json:"offset"`
	Limit  int `json:"limit"`
}

// pageOf is one page of all.
func pageOf[T any](all []T, p pageQ) pageOut[T] {
	if p.Export {
		if all == nil {
			all = []T{}
		}
		return pageOut[T]{Items: all, Total: len(all)}
	}
	from := min(p.Offset, len(all))
	to := min(from+p.Limit, len(all))
	items := all[from:to]
	if items == nil {
		items = []T{}
	}
	return pageOut[T]{Items: items, Total: len(all), Offset: p.Offset, Limit: p.Limit}
}

// writeCSV sends rows as a CSV download named name.csv. A cell a spreadsheet
// would read as a formula gets a ' in front.
func writeCSV(w http.ResponseWriter, name string, head []string, rows [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="bouncer-`+name+`.csv"`)
	cw := csv.NewWriter(w)
	cw.Write(head)
	for _, r := range rows {
		for i, c := range r {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				r[i] = "'" + c
			}
		}
		cw.Write(r)
	}
	cw.Flush()
}

// unix is a time for a CSV cell: RFC 3339 in UTC, "" for none.
func unix(t int64) string {
	if t == 0 {
		return ""
	}
	return time.Unix(t, 0).UTC().Format(time.RFC3339)
}

// matches: q is empty or in one of the fields, case ignored.
func matches(q string, fields ...string) bool {
	if q == "" {
		return true
	}
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

// activityRow is an event with what came of its address: its result now
// (banned, review, watching, would ban, ended, pardoned; "": nothing yet),
// its score, and what this one event adds.
type activityRow struct {
	detect.Stored
	Country string  `json:"country"`
	Result  string  `json:"result"`
	Score   int     `json:"score"`
	Worth   float64 `json:"worth"`
}

// results are what Activity's addresses can be now, for its filter and counts.
var results = []string{"banned", "review", "spared", "watching", "would ban", "ended", "pardoned"}

type activityPage struct {
	pageOut[activityRow]
	Results map[string]int `json:"results"` // the last hour's addresses by what they are now
}

type addrResult struct {
	result string
	score  int
}

// resultsOf says what addresses are now: their record's state, "spared" for a
// watched one the engine spared in the last 7 days, "would ban" in Watch,
// "banned" inside a banned range. all: read every record at once (a filter
// that looks at many addresses), else one at a time.
func (s *Server) resultsOf(all bool) func(addr string) addrResult {
	would := map[string]bool{}
	for _, d := range s.eng.Pending() {
		would[d.Network] = true
	}
	spared := map[string]bool{}
	if rows, err := s.st.DB().Query(`SELECT DISTINCT network FROM triage_log WHERE time>=? AND verdict='person' AND mode<>'trial'`, now()-7*86400); err == nil {
		for rows.Next() {
			var n string
			rows.Scan(&n)
			spared[n] = true
		}
		rows.Close()
	}
	var cases map[string]addrResult
	if all {
		cases = map[string]addrResult{}
		if rows, err := s.st.DB().Query(`SELECT network, state, score FROM cases`); err == nil {
			for rows.Next() {
				var n string
				var r addrResult
				rows.Scan(&n, &r.result, &r.score)
				cases[n] = r
			}
			rows.Close()
		}
	}
	ranges := s.rangeBans()
	seen := map[string]addrResult{}
	return func(ip string) addrResult {
		if r, ok := seen[ip]; ok {
			return r
		}
		var r addrResult
		if a, err := netip.ParseAddr(ip); err == nil {
			// the engine keeps IPv6 by its /64; a ban by hand can be for one address
			key, own := detect.Key(a).String(), netip.PrefixFrom(a, a.BitLen()).String()
			record := func(n string) (x addrResult) {
				if all {
					return cases[n]
				}
				if c, _ := s.st.Case(n); c != nil {
					x = addrResult{c.State, c.Score}
				}
				return x
			}
			r = record(key)
			if own != key {
				if x := record(own); r.result == "" || x.result == "banned" {
					r = x
				}
			}
			if spared[key] && (r.result == "" || r.result == "watching") {
				r.result = "spared"
			}
			if would[key] {
				r.result = "would ban"
			}
			if covering(ranges, a) != "" { // a range ban outranks its own record
				r.result = "banned"
			}
		}
		seen[ip] = r
		return r
	}
}

// pagedActivity: one page of events, newest first, without their raw lines.
// result keeps the events of addresses that are that now.
func (s *Server) pagedActivity(w http.ResponseWriter, p pageQ, kind event.Kind, result string) {
	if result != "" && !slices.Contains(results, result) {
		writeErr(w, 400, "result is one of "+strings.Join(results, ", "))
		return
	}
	resOf := s.resultsOf(result != "")
	q := store.EventQuery{Limit: p.Limit, Offset: p.Offset, Kind: kind, Since: p.Since, Search: p.Q, NoRaw: true}
	if result != "" {
		q.Keep = func(addr string) bool { return resOf(addr).result == result }
	}
	if p.Export {
		q.Limit, q.Offset = 0, 0
	}
	evs, err := s.st.Events(q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p.Export {
		var rows [][]string
		for _, e := range evs {
			rows = append(rows, []string{unix(e.Time), string(e.Kind), e.IP, e.Detail, e.Source, s.geo.Country(e.IP)})
		}
		writeCSV(w, "activity", []string{"time", "kind", "address", "detail", "source", "country"}, rows)
		return
	}
	total, err := s.st.CountEvents(q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	items := []activityRow{}
	for _, e := range evs {
		r := resOf(e.IP)
		items = append(items, activityRow{Stored: e, Country: s.geo.Country(e.IP), Result: r.result, Score: r.score, Worth: detect.Worth(st, e.Kind)})
	}
	counts := map[string]int{"banned": 0, "review": 0, "spared": 0, "watching": 0, "would ban": 0}
	if rows, err := s.st.DB().Query(`SELECT DISTINCT addr FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf')`, now()-3600); err == nil {
		var addrs []string
		for rows.Next() {
			var a string
			rows.Scan(&a)
			addrs = append(addrs, a)
		}
		rows.Close()
		for _, a := range addrs {
			if r := resOf(a).result; r != "" {
				if _, ok := counts[r]; ok {
					counts[r]++
				}
			}
		}
	}
	writeJSON(w, 200, activityPage{pageOut[activityRow]{Items: items, Total: total, Offset: p.Offset, Limit: p.Limit}, counts})
}

// rangeBans are the active bans of more than one address.
func (s *Server) rangeBans() []netip.Prefix {
	act, err := s.st.ActiveBans()
	if err != nil {
		return nil
	}
	var out []netip.Prefix
	for _, b := range act {
		if p, err := detect.ParsePrefix(b.Network); err == nil && !p.IsSingleIP() {
			out = append(out, p)
		}
	}
	return out
}

// covering is the banned range a lies in ("": none).
func covering(ranges []netip.Prefix, a netip.Addr) string {
	for _, p := range ranges {
		if p.Contains(a) {
			return p.String()
		}
	}
	return ""
}
