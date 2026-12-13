package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

func now() int64 { return time.Now().Unix() }

func (s *Server) ctx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 5*time.Second)
}

// reconcile writes store changes to the firewall table right away; a failure is
// retried by the engine loop.
func (s *Server) reconcile(r *http.Request) string {
	ctx, cancel := s.ctx(r)
	defer cancel()
	if err := s.eng.Reconcile(ctx); err != nil {
		return "saved, but the firewall table could not be written yet (" + err.Error() + "); bouncer will retry"
	}
	return ""
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	st, _ := s.st.Settings()
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	db := s.st.DB()
	since := now() - 86400
	var newBans int
	db.QueryRow(`SELECT count(*) FROM bans WHERE active=1 AND created>=?`, since).Scan(&newBans)
	events := map[string]int{}
	for _, k := range event.Kinds {
		events[string(k)] = 0
	}
	if rows, err := db.Query(`SELECT kind, count(*) FROM events WHERE time>=? GROUP BY kind`, since); err == nil {
		for rows.Next() {
			var k string
			var n int
			rows.Scan(&k, &n)
			events[k] = n
		}
		rows.Close()
	}
	lastCheck, lastNew := s.eng.LastCheck()
	fwErr, fwErrAt := s.eng.Table.LastError()
	out := map[string]any{
		"version": s.info.Version, "now": now(), "dryRun": st.DryRun,
		"banned": len(act), "newBans24h": newBans, "events24h": events,
		"pending": len(s.eng.Pending()), "lastCheck": lastCheck, "lastNewBans": lastNew,
		"sources":  s.eng.Health(),
		"home":     []any{},
		"firewall": map[string]any{"error": fwErr, "errorAt": fwErrAt, "applied": s.eng.Table.Applied(), "listEntries": s.eng.ListCount()},
		"dropped":  s.dropped(),
	}
	if s.eng.Home != nil {
		out["home"] = s.eng.Home.Status()
	}
	if s.x.NFLogDropped != nil {
		out["nflogDropped"] = s.x.NFLogDropped()
	}
	writeJSON(w, 200, out)
}

// dropped is the packets the ban rules dropped and the scans logged: the totals
// saved before each rewrite plus the live table's counters.
func (s *Server) dropped() map[string]uint64 {
	out := map[string]uint64{"ban": 0, "scan": 0}
	for k := range out {
		if v, _ := s.st.Get("dropped:" + k); v != "" {
			var n uint64
			fmt.Sscan(v, &n)
			out[k] = n
		}
	}
	if c, err := s.eng.Table.Counters(); err == nil {
		out["ban"] += c["ban"]
		out["scan"] += c["scan"]
	}
	return out
}

type kv struct {
	Key     string `json:"key"`
	Count   int    `json:"count"`
	Country string `json:"country,omitempty"`
}

func (s *Server) top(q string, args ...any) []kv {
	rows, err := s.st.DB().Query(q, args...)
	if err != nil {
		return []kv{}
	}
	defer rows.Close()
	out := []kv{}
	for rows.Next() {
		var k kv
		rows.Scan(&k.Key, &k.Count)
		out = append(out, k)
	}
	return out
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 || days > 3650 {
		days = 90
	}
	since := now() - int64(days)*86400
	week := now() - 7*86400
	db := s.st.DB()
	type dayRow struct {
		Day    string         `json:"day"`
		ByKind map[string]int `json:"byKind"`
		Bans   int            `json:"bans"`
	}
	byDay := map[string]*dayRow{}
	get := func(d string) *dayRow {
		if byDay[d] == nil {
			byDay[d] = &dayRow{Day: d, ByKind: map[string]int{}}
		}
		return byDay[d]
	}
	if rows, err := db.Query(`SELECT date(time,'unixepoch','localtime') d, kind, count(*) FROM events WHERE time>=? GROUP BY d, kind`, since); err == nil {
		for rows.Next() {
			var d, kind string
			var n int
			rows.Scan(&d, &kind, &n)
			get(d).ByKind[kind] += n
		}
		rows.Close()
	}
	if rows, err := db.Query(`SELECT date(created,'unixepoch','localtime') d, count(*) FROM bans WHERE created>=? GROUP BY d`, since); err == nil {
		for rows.Next() {
			var d string
			var n int
			rows.Scan(&d, &n)
			get(d).Bans += n
		}
		rows.Close()
	}
	perDay := make([]*dayRow, 0, days+1)
	for t := time.Unix(since, 0); !t.After(time.Now()); t = t.AddDate(0, 0, 1) {
		perDay = append(perDay, get(t.Format("2006-01-02")))
	}
	if d := time.Now().Format("2006-01-02"); perDay[len(perDay)-1].Day != d {
		perDay = append(perDay, get(d))
	}

	topIPs := s.top(`SELECT addr, count(*) n FROM events WHERE time>=? GROUP BY addr ORDER BY n DESC, addr LIMIT 15`, since)
	for i := range topIPs {
		topIPs[i].Country = s.geo.Country(topIPs[i].Key)
	}
	kinds := s.top(`SELECT kind, count(*) n FROM events WHERE time>=? GROUP BY kind ORDER BY n DESC, kind`, since)
	ports := s.top(`SELECT detail, count(*) n FROM events WHERE kind='scan' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, week)
	paths := s.top(`SELECT detail, count(*) n FROM events WHERE kind='probe' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, since)
	users := s.top(`SELECT detail, count(*) n FROM events WHERE kind IN ('ssh','login') AND detail<>'' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, since)

	// per /24 and per country need Go-side grouping
	perIP := s.top(`SELECT addr, count(*) n FROM events WHERE time>=? GROUP BY addr`, since)
	nets, countries := map[string]int{}, map[string]int{}
	for _, x := range perIP {
		countries[s.geo.Country(x.Key)] += x.Count
		if a, err := netip.ParseAddr(x.Key); err == nil {
			bits := 24
			if a.Is6() {
				bits = 48
			}
			nets[netip.PrefixFrom(a, bits).Masked().String()] += x.Count
		}
	}
	writeJSON(w, 200, map[string]any{
		"days": days, "perDay": perDay, "topIPs": topIPs, "kinds": kinds, "ports": ports, "paths": paths, "users": users,
		"topNets": topMap(nets, 15, s), "topCountries": topMap(countries, 15, nil), "uniqueIPs": len(perIP),
	})
}

func topMap(m map[string]int, n int, s *Server) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		x := kv{Key: k, Count: v}
		if s != nil {
			x.Country = s.geo.Country(k)
		}
		out = append(out, x)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

type banRow struct {
	store.Ban
	Country   string         `json:"country"`
	FirstSeen int64          `json:"firstSeen"`
	LastSeen  int64          `json:"lastSeen"`
	Events    int            `json:"events"`
	Kinds     map[string]int `json:"kinds"`
	CoveredBy string         `json:"coveredBy,omitempty"`
	Protected string         `json:"protected,omitempty"` // why the table leaves it out
}

type addrAgg struct {
	addr        netip.Addr
	kind        string
	first, last int64
	n           int
}

func (s *Server) aggregates() []addrAgg {
	rows, err := s.st.DB().Query(`SELECT addr, kind, min(time), max(time), count(*) FROM events WHERE addr<>'' GROUP BY addr, kind`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []addrAgg
	for rows.Next() {
		var a string
		var x addrAgg
		rows.Scan(&a, &x.kind, &x.first, &x.last, &x.n)
		if p, err := netip.ParseAddr(a); err == nil {
			x.addr = p
			out = append(out, x)
		}
	}
	return out
}

func fill(row *banRow, aggs []addrAgg) {
	p, err := detect.ParsePrefix(row.Network)
	if err != nil {
		return
	}
	for _, a := range aggs {
		if !p.Contains(a.addr) {
			continue
		}
		if row.FirstSeen == 0 || a.first < row.FirstSeen {
			row.FirstSeen = a.first
		}
		row.LastSeen = max(row.LastSeen, a.last)
		row.Events += a.n
		row.Kinds[a.kind] += a.n
	}
}

func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	allow, _ := s.st.Allowlist()
	aggs := s.aggregates()
	var prefixes []netip.Prefix
	for _, b := range act {
		if p, err := detect.ParsePrefix(b.Network); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	out := []banRow{}
	for _, b := range act {
		row := banRow{Ban: b, Country: s.geo.Country(b.Network), Kinds: map[string]int{}}
		if p, err := detect.ParsePrefix(b.Network); err == nil {
			for _, o := range prefixes {
				if o.Bits() < p.Bits() && o.Contains(p.Addr()) {
					row.CoveredBy = o.String()
				}
			}
		}
		if why, prot := detect.Protected(b.Network, allow); prot {
			row.Protected = why
		}
		fill(&row, aggs)
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].Created > out[j].Created
	})
	writeJSON(w, 200, out)
}

func (s *Server) banDetail(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	b, err := s.st.BanByNetwork(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	evs, err := s.st.Events(store.EventQuery{Network: n, Limit: 1000})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if evs == nil {
		evs = []detect.Stored{}
	}
	evidence := []detect.Stored{}
	if b != nil && len(b.EvidenceIDs) > 0 {
		if ev, err := s.st.EventsByID(b.EvidenceIDs); err == nil && ev != nil {
			evidence = ev
		}
	}
	decisions := []store.Decision{}
	all, _ := s.st.Decisions(100000)
	for _, d := range all {
		if d.Network == n {
			decisions = append(decisions, d)
		}
	}
	allow, _ := s.st.Allowlist()
	why, _ := detect.Protected(n, allow)
	writeJSON(w, 200, map[string]any{"network": n, "ban": b, "evidence": evidence, "events": evs, "decisions": decisions,
		"country": s.geo.Country(n), "protected": why})
}

type banReq struct {
	Network string `json:"network"`
	Expires *int64 `json:"expires"`
	Note    string `json:"note"`
	Widen   bool   `json:"widen"`
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(v); err != nil {
		writeErr(w, 400, "bad request: "+err.Error())
		return false
	}
	return true
}

// checkBannable normalizes a network and refuses protected ones.
func (s *Server) checkBannable(raw string) (string, error) {
	n, err := detect.Normalize(raw)
	if err != nil {
		return "", err
	}
	allow, err := s.st.Allowlist()
	if err != nil {
		return "", err
	}
	if why, prot := detect.Protected(n, allow); prot {
		return "", fmt.Errorf("%s can't be banned: %s", n, why)
	}
	return n, nil
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	n, err := s.checkBannable(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Expires != nil && *req.Expires <= now() {
		writeErr(w, 400, "the expiry date is in the past")
		return
	}
	s.eng.Lock()
	old, err := s.st.BanByNetwork(n)
	if err == nil && old != nil && old.Active {
		s.eng.Unlock()
		writeErr(w, 409, n+" is already banned")
		return
	}
	b := &store.Ban{Network: n, Source: "manual", Reason: "added by hand", Note: req.Note, Created: now(), Expires: req.Expires, Active: true}
	err = s.st.PutBan(b)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"ban": b, "warning": s.reconcile(r)})
}

func (s *Server) editBan(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	n, err := s.network(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Expires != nil && *req.Expires <= now() {
		writeErr(w, 400, "the expiry date is in the past")
		return
	}
	s.eng.Lock()
	b, err := s.st.BanByNetwork(n)
	if err != nil || b == nil || !b.Active {
		s.eng.Unlock()
		writeErr(w, 404, n+" is not banned")
		return
	}
	if !sameTime(b.Expires, req.Expires) {
		b.HandSet = true // the owner chose this end date; ban length changes leave it
	}
	b.Expires, b.Note = req.Expires, req.Note
	if req.Widen {
		p, _ := detect.ParsePrefix(n)
		bits := 24
		if p.Addr().Is6() {
			bits = 48
		}
		if p.Bits() <= bits {
			s.eng.Unlock()
			writeErr(w, 400, n+" is already /"+strconv.Itoa(p.Bits()))
			return
		}
		wide, err := s.checkBannable(netip.PrefixFrom(p.Addr(), bits).Masked().String())
		if err != nil {
			s.eng.Unlock()
			writeErr(w, 400, err.Error())
			return
		}
		if err := s.st.Unban(n, now()); err != nil {
			s.eng.Unlock()
			writeErr(w, 500, err.Error())
			return
		}
		if old, err := s.st.BanByNetwork(wide); err == nil && old != nil && old.Active {
			// the wider network is banned already: keep that ban as it is
			s.eng.Unlock()
			writeJSON(w, 200, map[string]any{"ban": old, "warning": s.reconcile(r)})
			return
		}
		nb := *b
		nb.ID, nb.Network, nb.Created, nb.Unbanned = 0, wide, now(), nil
		nb.Reason = b.Reason + " (widened from " + n + ")"
		b = &nb
	}
	err = s.st.PutBan(b)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ban": b, "warning": s.reconcile(r)})
}

func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.eng.Lock()
	b, _ := s.st.BanByNetwork(n)
	if b == nil || !b.Active {
		s.eng.Unlock()
		writeErr(w, 404, n+" is not banned")
		return
	}
	if err := s.st.Unban(n, now()); err != nil {
		s.eng.Unlock()
		writeErr(w, 500, err.Error())
		return
	}
	s.st.ResetStrikes(n) // the owner lifted it: a later ban starts at the first step again
	s.eng.Unlock()
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

type protectedRow struct {
	Network string `json:"network"`
	Why     string `json:"why"`
}

func (s *Server) listAllow(w http.ResponseWriter, r *http.Request) {
	entries, err := s.st.AllowEntries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	list := []store.AllowEntry{}
	for _, e := range entries {
		if e.On {
			list = append(list, e)
		}
	}
	prot := []protectedRow{}
	if s.eng.Home != nil {
		for _, h := range s.eng.Home.Status() {
			for _, a := range h.Addrs {
				prot = append(prot, protectedRow{homeNet(a), "home connection (" + h.Name + ")"})
			}
			if h.PreviousUntil > now() {
				for _, a := range h.Previous {
					prot = append(prot, protectedRow{homeNet(a), "previous home address (" + h.Name + "), until " +
						time.Unix(h.PreviousUntil, 0).Format("2006-01-02 15:04")})
				}
			}
		}
	}
	for _, p := range detect.Protect() {
		prot = append(prot, protectedRow{p.String(), "the PROTECT setting"})
	}
	for _, p := range detect.NeverRanges() {
		prot = append(prot, protectedRow{p.String(), "private or reserved range"})
	}
	writeJSON(w, 200, map[string]any{"list": list, "protected": prot})
}

// homeNet is how a home address is protected: v4 alone, v6 as its /64.
func homeNet(a string) string {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return a
	}
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return netip.PrefixFrom(ip, 32).String()
}

func (s *Server) addAllow(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	n, err := detect.Normalize(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(req.Note) > 200 {
		writeErr(w, 400, "the note is too long")
		return
	}
	p, _ := detect.ParsePrefix(n)
	s.eng.Lock()
	lifted := []string{}
	act, _ := s.st.ActiveBans()
	for _, b := range act {
		if bp, err := detect.ParsePrefix(b.Network); err == nil && bp.Overlaps(p) {
			s.st.Unban(b.Network, now())
			s.st.ResetStrikes(b.Network)
			lifted = append(lifted, b.Network)
		}
	}
	err = s.st.SetAllow(n, req.Note, true)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"network": n, "unbanned": lifted, "warning": s.reconcile(r)})
}

func (s *Server) delAllow(w http.ResponseWriter, r *http.Request) {
	n, err := detect.Normalize(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.eng.Lock()
	err = s.st.DeleteAllow(n)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// cleanList trims a pattern list (a path start, *suffix or a word anywhere) and refuses entries with spaces.
func cleanList(name string, in []string) ([]string, error) {
	out := []string{}
	for _, p := range in {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if len(p) > 200 || strings.ContainsAny(p, " \t") {
			return nil, fmt.Errorf("%s: %q is not a valid pattern (one per line, no spaces)", name, p)
		}
		out = append(out, p)
	}
	if len(out) > 500 {
		return nil, fmt.Errorf("%s: at most 500 entries", name)
	}
	return out, nil
}

func checkSettings(st *store.Settings) error {
	for _, t := range []struct {
		name string
		th   detect.Threshold
	}{{"scan ports", st.ScanPorts}, {"scan events", st.ScanEvents}, {"ssh", st.SSH}, {"probes", st.Probe}, {"web errors", st.Web}, {"logins", st.Login}} {
		switch {
		case t.th.Count < 0 || t.th.Count > 100000:
			return fmt.Errorf("%s: the count must be between 0 and 100000 (0 turns the rule off)", t.name)
		case t.th.Count == 1:
			return fmt.Errorf("%s: a count of 1 would ban after a single mistake; use at least 2", t.name)
		case t.th.Count > 0 && (t.th.Minutes < 1 || t.th.Minutes > 7*1440):
			return fmt.Errorf("%s: the window must be between 1 minute and 7 days", t.name)
		}
	}
	if st.RangeIPs < 0 || st.RangeIPs == 1 || st.RangeIPs > 256 {
		return fmt.Errorf("range: the number of banned addresses must be 0 (off) or between 2 and 256")
	}
	if st.RangeIPs > 0 && (st.RangeDays < 1 || st.RangeDays > 365) {
		return fmt.Errorf("range: the window must be between 1 and 365 days")
	}
	if st.Escalate && (st.FirstDays < 1 || st.SecondDays < st.FirstDays || st.SecondDays > 3650) {
		return fmt.Errorf("ban lengths: the first must be at least 1 day, the second at least as long as the first, and at most 3650 days")
	}
	var err error
	if st.ProbePaths, err = cleanList("probe paths", st.ProbePaths); err != nil {
		return err
	}
	st.WebIgnore, err = cleanList("ignored paths", st.WebIgnore)
	return err
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	old, _ := s.st.Settings()
	st := old // fields the page leaves out keep their value
	st.ProbePaths, st.WebIgnore = slices.Clone(old.ProbePaths), slices.Clone(old.WebIgnore)
	if !decode(w, r, &st) {
		return
	}
	if err := checkSettings(&st); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.st.SaveSettings(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if old.Escalate != st.Escalate || old.FirstDays != st.FirstDays || old.SecondDays != st.SecondDays {
		if err := s.eng.ApplyBanLengths(); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// run the rules now, so the owner sees the effect of the new settings at once
	ctx, cancel := s.ctx(r)
	defer cancel()
	ds, err := s.eng.Evaluate(ctx)
	if err != nil {
		writeJSON(w, 200, map[string]any{"settings": st, "banned": 0, "warning": "saved; the rules will run within 30 seconds (" + err.Error() + ")"})
		return
	}
	banned := 0
	for _, d := range ds {
		if d.Applied {
			banned++
		}
	}
	writeJSON(w, 200, map[string]any{"settings": st, "banned": banned, "warning": s.reconcile(r)})
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	kind := q.Get("kind")
	if kind != "" && !slices.Contains(event.Kinds, event.Kind(kind)) {
		writeErr(w, 400, "unknown kind")
		return
	}
	evs, err := s.st.Events(store.EventQuery{Limit: limit, Kind: event.Kind(kind)})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	type evRow struct {
		detect.Stored
		Country string `json:"country"`
	}
	out := make([]evRow, 0, len(evs))
	for _, e := range evs {
		out = append(out, evRow{e, s.geo.Country(e.IP)})
	}
	ds, _ := s.st.Decisions(limit)
	if ds == nil {
		ds = []store.Decision{}
	}
	writeJSON(w, 200, map[string]any{"events": out, "decisions": ds})
}

func (s *Server) pending(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"wouldBan": s.eng.Pending(), "protected": s.eng.ProtectedHits()})
}

// network reads a network the page names. One bouncer would not accept for a new
// ban (wider than /16 or /48) is still accepted when it is on the ban list, so it
// can be shown and unbanned.
func (s *Server) network(raw string) (string, error) {
	n, err := detect.Normalize(raw)
	if err == nil {
		return n, nil
	}
	if p, perr := detect.ParsePrefix(strings.TrimSpace(raw)); perr == nil {
		if b, _ := s.st.BanByNetwork(p.String()); b != nil {
			return p.String(), nil
		}
	}
	return "", err
}

func sameTime(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
