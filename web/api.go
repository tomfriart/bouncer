package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/geo"
	"bouncer/home"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
)

func now() int64 { return time.Now().Unix() }

func (s *Server) ctx(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 5*time.Second)
}

// reconcile writes store changes to the firewall table right away; a failure is
// retried by the engine loop.
// reconcile writes the firewall table after a change, after the answer: on a small
// server with big country and blocklist sets that takes seconds. A failure shows
// in the summary's firewall error (the page's red banner); bouncer retries.
func (s *Server) reconcile(r *http.Request) string {
	s.kick()
	return ""
}

// kick has the engine's loop write the table: one write for many changes, and
// never a goroutine per change. Tests (Sync) write it before the answer.
func (s *Server) kick() {
	if s.x.Sync {
		if err := s.eng.Reconcile(context.Background()); err != nil {
			s.eng.Log.Warn("firewall table after a change", "err", err)
		}
		return
	}
	s.eng.Kick()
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
	if rows, err := db.Query(`SELECT kind, count(*) FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf') GROUP BY kind`, since); err == nil {
		for rows.Next() {
			var k string
			var n int
			rows.Scan(&k, &n)
			events[k] = n
		}
		rows.Close()
	}
	lastCheck, lastNew := s.eng.LastCheck()
	dropped := s.dropped()
	fwErr, fwErrAt := s.eng.Table.LastError()
	out := map[string]any{
		"version": s.info.Version, "now": now(), "dryRun": st.DryRun, "off": s.eng.Off(),
		"banned": len(act), "newBans24h": newBans, "events24h": events,
		"pending": len(s.eng.Pending()), "lastCheck": lastCheck, "lastNewBans": lastNew,
		"reviews": s.reviewCount(),
		"sources": s.eng.Health(), "loopAt": s.eng.LoopAt(),
		"home":     []any{},
		"firewall": map[string]any{"error": fwErr, "errorAt": fwErrAt, "applied": s.eng.Table.Applied(), "listEntries": s.eng.ListCount()},
		"dropped":  dropped,
		"watching": s.watching(), "sparedToday": s.sparedToday(), "droppedToday": s.eng.DayDropped(time.Now(), dropped),
	}
	if s.x.Update != nil && !st.NoUpdateCheck {
		u := s.x.Update.State()
		out["update"] = u
	}
	if s.eng.Home != nil {
		names := s.eng.AllowNames()
		homes := []home.NameStatus{} // the allowlist's names are shown there, not as home
		for _, h := range s.eng.Home.Status() {
			if !slices.Contains(names, h.Name) {
				homes = append(homes, h)
			}
		}
		out["home"] = homes
	}
	if s.x.NFLogDropped != nil {
		out["nflogDropped"] = s.x.NFLogDropped()
	}
	out["traefikNoAgent"] = s.x.TraefikNoAgent != nil && s.x.TraefikNoAgent()
	out["crowdsec"] = s.crowdsec()
	out["traefikNoSite"] = s.x.TraefikNoSite != nil && s.x.TraefikNoSite()
	writeJSON(w, 200, out)
}

// health is the readers' state and the loop's heartbeat, cheap enough to ask
// for every few seconds: it never waits on a table write.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"now": now(), "loopAt": s.eng.LoopAt(), "sources": s.eng.Health(), "routingDown": s.eng.RoutingDown()})
}

// dropped is the packets the ban rules dropped and the scans logged: the totals
// saved before each rewrite plus the live table's counters.
func (s *Server) dropped() map[string]uint64 { return s.eng.DroppedTotals() }

// watching is how many addresses carry evidence below a ban now.
func (s *Server) watching() int {
	var n int
	s.st.DB().QueryRow(`SELECT count(*) FROM cases WHERE state='watching' AND score>0`).Scan(&n)
	return n
}

// sparedToday is how many addresses the engine spared since the local day began:
// bot evidence, but person signs.
func (s *Server) sparedToday() int {
	t := time.Now()
	mid := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.Local).Unix()
	var n int
	s.st.DB().QueryRow(`SELECT count(DISTINCT network) FROM triage_log WHERE time>=? AND verdict='person' AND mode<>'trial'`, mid).Scan(&n)
	return n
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
	// hours=24: the last day, one bar per hour
	unit, bucket, step := "day", "date(%s,'unixepoch','localtime')", time.Duration(0)
	if r.URL.Query().Get("hours") == "24" {
		days, since, week = 1, now()-86400, now()-86400
		unit, bucket, step = "hour", "strftime('%%Y-%%m-%%d %%H:00',%s,'unixepoch','localtime')", time.Hour
	}
	label := func(t time.Time) string {
		if step == time.Hour {
			return t.Format("2006-01-02 15:00")
		}
		return t.Format("2006-01-02")
	}
	db := s.st.DB()
	type dayRow struct {
		Day    string         `json:"day"`
		ByKind map[string]int `json:"byKind"`
		Bans   int            `json:"bans"`
		// of the bans: by a certain rule, and by hand; the rest were uncertain
		Certain int `json:"bansCertain"`
		ByHand  int `json:"bansByHand"`
		// the bans of the day by the evidence that made them ("manual": by hand)
		ByRule map[string]int `json:"byRule"`
	}
	byDay := map[string]*dayRow{}
	get := func(d string) *dayRow {
		if byDay[d] == nil {
			byDay[d] = &dayRow{Day: d, ByKind: map[string]int{}, ByRule: map[string]int{}}
		}
		return byDay[d]
	}
	if rows, err := db.Query(`SELECT `+fmt.Sprintf(bucket, "time")+` d, kind, count(*) FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf') GROUP BY d, kind`, since); err == nil {
		for rows.Next() {
			var d, kind string
			var n int
			rows.Scan(&d, &kind, &n)
			get(d).ByKind[kind] += n
		}
		rows.Close()
	}
	banRules, banCountries := map[string]int{}, map[string]int{}
	if rows, err := db.Query(`SELECT `+fmt.Sprintf(bucket, "created")+` d, network, coalesce(source,''), coalesce(rule,'') FROM bans WHERE created>=?`, since); err == nil {
		for rows.Next() {
			var d, network, source, rule string
			rows.Scan(&d, &network, &source, &rule)
			x := get(d)
			x.Bans++
			if source == "manual" {
				x.ByHand++
				rule = "manual"
			} else if rule != "range" && detect.CertainRules[rule] { // as the Bans filter counts them
				x.Certain++
			}
			banRules[rule]++
			x.ByRule[rule]++
			banCountries[s.geo.Country(network)]++
		}
		rows.Close()
	}
	// what went to review in the period and how you decided; Triage's own
	// verdicts (not trial ones); the wrong bans you marked
	var reviews struct {
		Sent   int `json:"sent"`
		Bot    int `json:"bot"`
		Person int `json:"person"`
		Open   int `json:"open"` // the rest closed by themselves
	}
	db.QueryRow(`SELECT count(*), coalesce(sum(outcome='ban'),0), coalesce(sum(outcome='person'),0), coalesce(sum(decided=0),0) FROM reviews WHERE created>=?`, since).
		Scan(&reviews.Sent, &reviews.Bot, &reviews.Person, &reviews.Open)
	var triage struct {
		Bot    int `json:"bot"`
		Person int `json:"person"`
	}
	db.QueryRow(`SELECT coalesce(sum(verdict='bot'),0), coalesce(sum(verdict='person'),0) FROM triage_log WHERE time>=? AND mode<>'trial'`, since).
		Scan(&triage.Bot, &triage.Person)
	wrong := 0
	db.QueryRow(`SELECT count(*) FROM wrong_bans WHERE time>=?`, since).Scan(&wrong)
	perDay := make([]*dayRow, 0, days+1)
	if step > 0 {
		for _, l := range hourLabels(time.Unix(since, 0), time.Now()) {
			perDay = append(perDay, get(l))
		}
	} else {
		for t := time.Unix(since, 0); !t.After(time.Now()); t = t.AddDate(0, 0, 1) {
			perDay = append(perDay, get(label(t)))
		}
	}
	if d := label(time.Now()); perDay[len(perDay)-1].Day != d {
		perDay = append(perDay, get(d))
	}

	topIPs := s.top(`SELECT addr, count(*) n FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf') GROUP BY addr ORDER BY n DESC, addr LIMIT 15`, since)
	for i := range topIPs {
		topIPs[i].Country = s.geo.Country(topIPs[i].Key)
	}
	kinds := s.top(`SELECT kind, count(*) n FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf') GROUP BY kind ORDER BY n DESC, kind`, since)
	ports := s.top(`SELECT detail, count(*) n FROM events WHERE kind='scan' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, week)
	paths := s.top(`SELECT detail, count(*) n FROM events WHERE kind='probe' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, since)
	users := s.top(`SELECT detail, count(*) n FROM events WHERE kind IN ('ssh','login') AND detail<>'' AND time>=? GROUP BY detail ORDER BY n DESC, detail LIMIT 15`, since)

	// per /24 and per country need Go-side grouping
	perIP := s.top(`SELECT addr, count(*) n FROM events WHERE time>=? AND kind NOT IN ('wouldblock','crowdsec','waf') GROUP BY addr`, since)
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
	// who runs the attackers, the networks a rule caught (in Watch: would have
	// banned): hosting providers by name, other networks and unknown owners counted
	var caught []string
	if rows, err := db.Query(`SELECT DISTINCT network FROM decisions WHERE time>=? AND protected=''`, since); err == nil {
		for rows.Next() {
			var n string
			rows.Scan(&n)
			caught = append(caught, n)
		}
		rows.Close()
	}
	type ownerRow struct {
		Owner     string `json:"owner"`
		Addresses int    `json:"addresses"`
	}
	byOwner, homeAddrs, unknownAddrs := map[string]int{}, 0, 0
	for _, n := range caught {
		switch o := s.owner(n); {
		case o == "":
			unknownAddrs++
		case s.hosting(n):
			byOwner[o]++
		default:
			homeAddrs++
		}
	}
	owners := []ownerRow{}
	for o, n := range byOwner {
		owners = append(owners, ownerRow{o, n})
	}
	sort.Slice(owners, func(i, j int) bool {
		if owners[i].Addresses != owners[j].Addresses {
			return owners[i].Addresses > owners[j].Addresses
		}
		return owners[i].Owner < owners[j].Owner
	})
	if len(owners) > 10 {
		owners = owners[:10]
	}
	writeJSON(w, 200, map[string]any{
		"owners": owners, "homeAddrs": homeAddrs, "unknownAddrs": unknownAddrs,
		"days": days, "unit": unit, "perDay": perDay, "topIPs": topIPs, "kinds": kinds, "ports": ports, "paths": paths, "users": users,
		"topNets": topMap(nets, 15, s), "topCountries": topMap(countries, 15, nil), "uniqueIPs": len(perIP),
		"suggest":  s.suggest(),
		"banRules": topMap(banRules, 15, nil), "banCountries": topMap(banCountries, len(banCountries), nil), "blocked": s.blocked(since),
		"reviews": reviews, "triage": triage, "wrongBans": wrong,
	})
}

// hourLabels are the hours from..to as SQLite's localtime writes them, each
// once: when clocks go back, the repeated hour is one bar, as in the database.
func hourLabels(from, to time.Time) []string {
	var out []string
	for t := from; !t.After(to); t = t.Add(time.Hour) {
		if l := t.Format("2006-01-02 15:00"); len(out) == 0 || out[len(out)-1] != l {
			out = append(out, l)
		}
	}
	return out
}

type suggestion struct {
	Port      string `json:"port"`
	Addresses int    `json:"addresses"`
}

// suggest lists closed ports that many addresses tried in the last day: maybe a
// service that isn't found by itself.
func (s *Server) suggest() []suggestion {
	out := []suggestion{}
	res, _ := s.eng.Services() // before the query: the store has one connection
	rows, err := s.st.DB().Query(`SELECT detail, count(DISTINCT ip) n FROM events WHERE kind='scan' AND time>=?
		GROUP BY detail HAVING n >= 20 ORDER BY n DESC, detail LIMIT 40`, now()-86400)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d string
		var n int
		rows.Scan(&d, &n)
		proto, num, ok := strings.Cut(d, "/")
		port, err := strconv.ParseUint(num, 10, 16)
		if !ok || err != nil {
			continue
		}
		open := false
		for _, p := range res.Open {
			open = open || p.Contains(proto, uint16(port))
		}
		if !open && len(out) < 10 {
			out = append(out, suggestion{fmt.Sprintf("%d/%s", port, proto), n})
		}
	}
	return out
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
	Owner     string         `json:"owner,omitempty"`       // who runs the network
	Blocked   uint64         `json:"blocked"`               // packets this ban dropped
	LastBlock int64          `json:"lastBlocked,omitempty"` // when it last did
	FirstSeen int64          `json:"firstSeen"`
	LastSeen  int64          `json:"lastSeen"`
	Events    int            `json:"events"`
	Kinds     map[string]int `json:"kinds"`
	CoveredBy string         `json:"coveredBy,omitempty"`
	Protected string         `json:"protected,omitempty"` // why the table leaves it out
	Category  string         `json:"category"`            // certain, uncertain, range or manual
	Hosting   bool           `json:"hosting"`             // its network hosts servers
	Shared    bool           `json:"shared"`              // many people browse through its network
}

// listBans returns the active bans with their numbers. It reads only the
// events inside the bans, and checks protection with a binary search.
func (s *Server) listBans(w http.ResponseWriter, r *http.Request) {
	p, err := readPage(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if p.On {
		s.pagedBans(w, r, p)
		return
	}
	act, err := s.st.ActiveBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out, err := s.banRows(act, act)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].LastSeen != out[j].LastSeen {
			return out[i].LastSeen > out[j].LastSeen
		}
		return out[i].Created > out[j].Created
	})
	writeJSON(w, 200, out)
}

// pagedBans: one page of banned (the default), ended or pardoned bans, newest
// first by when that happened. Only the page's rows are looked up in full.
func (s *Server) pagedBans(w http.ResponseWriter, r *http.Request, p pageQ) {
	state := r.URL.Query().Get("state")
	if state == "" {
		state = "banned"
	}
	if state != "banned" && state != "ended" && state != "pardoned" {
		writeErr(w, 400, "state is banned, ended or pardoned")
		return
	}
	category, network, rule, country := r.URL.Query().Get("category"), r.URL.Query().Get("network"), r.URL.Query().Get("rule"), r.URL.Query().Get("country")
	if category != "" && category != "certain" && category != "uncertain" && category != "range" && category != "manual" {
		writeErr(w, 400, "category is certain, uncertain, range or manual")
		return
	}
	if network != "" && network != "hosting" && network != "home" {
		writeErr(w, 400, "network is hosting or home")
		return
	}
	if country != "" && country != "??" && !countryRe.MatchString(country) {
		writeErr(w, 400, "country is a two letter code, or ?? for unknown")
		return
	}
	all, err := s.st.AllBans()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	at := func(b store.Ban) int64 { // when it got into this state
		switch {
		case state == "pardoned" && b.Unbanned != nil && !ranOut(b):
			return *b.Unbanned
		case state == "ended" && b.Expires != nil:
			return *b.Expires
		}
		return b.Created
	}
	var act, keep []store.Ban
	for _, b := range all {
		if b.Active {
			act = append(act, b)
		}
		in := b.Active && state == "banned" || !b.Active && !ranOut(b) && state == "pardoned" || ranOut(b) && state == "ended"
		if !in || at(b) < p.Since {
			continue
		}
		if p.Q != "" && !matches(p.Q, b.Network, b.Reason, b.Rule, b.Note, b.Source, s.geo.Country(b.Network), s.owner(b.Network)) {
			continue
		}
		if category != "" && banCategory(b) != category || network != "" && s.hosting(b.Network) != (network == "hosting") || rule != "" && banRule(b) != rule || country != "" && s.geo.Country(b.Network) != country {
			continue
		}
		keep = append(keep, b)
	}
	sort.SliceStable(keep, func(i, j int) bool {
		if at(keep[i]) != at(keep[j]) {
			return at(keep[i]) > at(keep[j])
		}
		return keep[i].ID > keep[j].ID
	})
	if p.Export {
		var rows [][]string
		for _, b := range keep {
			ends := ""
			if b.Expires != nil {
				ends = unix(*b.Expires)
			}
			rows = append(rows, []string{b.Network, state, b.Rule, b.Reason, unix(b.Created), ends, s.geo.Country(b.Network), s.owner(b.Network)})
		}
		writeCSV(w, "bans-"+state, []string{"network", "state", "rule", "reason", "created", "ends", "country", "owner"}, rows)
		return
	}
	one := pageOf(keep, p)
	rows, err := s.banRows(one.Items, act)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := pageOut[banRow]{Items: rows, Total: one.Total, Offset: one.Offset, Limit: one.Limit}
	writeJSON(w, 200, out)
}

// banRows looks bans up in full: owner, packets, what they did, the range
// over them (among the active bans act), why they're protected.
func (s *Server) banRows(bans, act []store.Ban) ([]banRow, error) {
	allowP, allow, err := s.eng.Allowed()
	if err != nil {
		return nil, err
	}
	prot := detect.NewPrefixSet(allowP)
	stats, err := s.st.BanStats(bans)
	if err != nil {
		return nil, err
	}
	var ranges []netip.Prefix // only a range can cover another ban
	for _, b := range act {
		if p, err := detect.ParsePrefix(b.Network); err == nil && !p.IsSingleIP() {
			ranges = append(ranges, p)
		}
	}
	out := []banRow{}
	for _, b := range bans {
		hit := s.eng.BanHit(b.Network)
		row := banRow{Ban: b, Country: s.geo.Country(b.Network), Owner: s.owner(b.Network), Blocked: hit.Packets, LastBlock: hit.Last, Kinds: map[string]int{}, Category: banCategory(b), Hosting: s.hosting(b.Network), Shared: s.shared(b.Network)}
		if p, err := detect.ParsePrefix(b.Network); err == nil {
			for _, o := range ranges {
				if o.Bits() < p.Bits() && o.Contains(p.Addr()) {
					row.CoveredBy = o.String()
				}
			}
			if prot.Overlaps(p) {
				row.Protected, _ = detect.Protected(b.Network, allow)
			}
		}
		for _, k := range stats[b.Network] {
			if row.FirstSeen == 0 || k.First < row.FirstSeen {
				row.FirstSeen = k.First
			}
			row.LastSeen = max(row.LastSeen, k.Last)
			row.Events += k.N
			row.Kinds[k.Kind] += k.N
		}
		out = append(out, row)
	}
	return out, nil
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
	decisions, err := s.st.DecisionsFor(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if decisions == nil {
		decisions = []store.Decision{}
	}
	allow, _ := s.eng.AllowStrings()
	why, _ := detect.Protected(n, allow)
	writeJSON(w, 200, map[string]any{"network": n, "ban": b, "evidence": evidence, "events": evs, "decisions": decisions,
		"country": s.geo.Country(n), "owner": s.owner(n), "protected": why, "blocked": s.eng.BanHit(n)})
}

// banCategory is how sure a ban is: by hand (manual), a range, certain
// evidence (one hit is proof) or uncertain (a count reached).
// banRule is the evidence that made a ban: its rule, or "manual" by hand.
func banRule(b store.Ban) string {
	if b.Source == "manual" {
		return "manual"
	}
	return b.Rule
}

func banCategory(b store.Ban) string {
	switch {
	case b.Source == "manual":
		return "manual"
	case b.Rule == "range":
		return "range"
	case detect.CertainRules[b.Rule]:
		return "certain"
	}
	return "uncertain"
}

// hosting says whether a network (its first address) belongs to a hosting provider.
func (s *Server) hosting(n string) bool {
	return s.eng != nil && s.eng.Hosting != nil && s.eng.Hosting(strings.SplitN(n, "/", 2)[0])
}

// shared says whether a network (its first address) is one many people browse through.
func (s *Server) shared(n string) bool {
	return s.eng != nil && s.eng.Shared != nil && s.eng.Shared(strings.SplitN(n, "/", 2)[0])
}

// owner says who runs a network, "" when unknown.
func (s *Server) owner(n string) string {
	if s.eng == nil || s.eng.Owner == nil {
		return ""
	}
	return s.eng.Owner(strings.SplitN(n, "/", 2)[0])
}

type banReq struct {
	Network string `json:"network"`
	Expires *int64 `json:"expires"`
	Note    string `json:"note"`
	Widen   bool   `json:"widen"`
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool { return decodeMax(w, r, v, 64<<10) }

func decodeMax(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		writeErr(w, 400, "bad request: "+err.Error())
		return false
	}
	return true
}

// checkBannable normalizes a network and refuses protected ones.
// hostBits refuses a range typed with an address inside it ("203.0.113.5/16"):
// usually a typo, and it would cover far more than meant.
func hostBits(raw string) error {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || p == p.Masked() {
		return nil
	}
	return fmt.Errorf("%s is not the start of a range: did you mean %s or %s?", p, p.Masked(), p.Addr())
}

func (s *Server) checkBannable(raw string) (string, error) {
	n, err := detect.Normalize(raw)
	if err != nil {
		return "", err
	}
	n = detect.Household(n)
	allow, err := s.eng.AllowStrings()
	if err != nil {
		return "", err
	}
	if why, prot := detect.Protected(n, allow); prot {
		return "", fmt.Errorf("%s can't be banned: %s", n, why)
	}
	return n, nil
}

// standing is the active ban of a network, nil for none. One IPv6 address
// without a ban of its own has that of its /64: what banning it by hand gives.
func (s *Server) standing(n string) (*store.Ban, error) {
	b, err := s.st.BanByNetwork(n)
	if err == nil && (b == nil || !b.Active) {
		if home := detect.Household(n); home != n {
			b, err = s.st.BanByNetwork(home)
		}
	}
	if err != nil || b == nil || !b.Active {
		return nil, err
	}
	return b, nil
}

// ranOut: an inactive ban that reached its end date (the engine lifts those
// too, so Unbanned alone doesn't tell); the others were lifted: pardoned.
func ranOut(b store.Ban) bool {
	return !b.Active && (b.Unbanned == nil || b.Expires != nil && *b.Unbanned >= *b.Expires)
}

func (s *Server) addBan(w http.ResponseWriter, r *http.Request) {
	var req banReq
	if !decode(w, r, &req) {
		return
	}
	if err := hostBits(req.Network); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	n, err := s.checkBannable(req.Network)
	if err == nil && req.Widen { // the /24 or /48 around it
		p, _ := detect.ParsePrefix(n)
		if bits := map[bool]int{false: 24, true: 48}[p.Addr().Is6()]; p.Bits() > bits {
			n, err = s.checkBannable(netip.PrefixFrom(p.Addr(), bits).Masked().String())
		}
	}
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
	if err == nil && old != nil && old.Active && old.Step == 0 { // a ban on uncertain evidence gives way to yours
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
	b, err := s.standing(n)
	if err != nil || b == nil {
		s.eng.Unlock()
		writeErr(w, 404, n+" is not banned")
		return
	}
	n = b.Network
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
	b, _ := s.standing(n)
	if b == nil {
		s.eng.Unlock()
		writeErr(w, 404, n+" is not banned")
		return
	}
	err = s.st.Pardon(b.Network, now(), "unbanned") // its strikes start over
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

// maxUnbanMany: the most bans one request lifts
const maxUnbanMany = 20000

// unbanMany lifts several bans at once (the ban list's "Unban all shown"), with
// one table update. Networks that aren't banned are counted, not refused.
func (s *Server) unbanMany(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Networks []string `json:"networks"`
	}
	if !decodeMax(w, r, &in, 2<<20) {
		return
	}
	if len(in.Networks) == 0 || len(in.Networks) > maxUnbanMany {
		writeErr(w, 400, fmt.Sprintf("give 1 to %d addresses or ranges", maxUnbanMany))
		return
	}
	nets := make([]string, 0, len(in.Networks))
	for _, raw := range in.Networks {
		n, err := s.network(raw)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		nets = append(nets, n)
	}
	s.eng.Lock()
	done, err := s.st.LiftMany(nets, now(), "unbanned")
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"unbanned": done, "missing": len(nets) - done, "warning": s.reconcile(r)})
}

type protectedRow struct {
	Network string `json:"network"`
	Why     string `json:"why"`
}

// allowRow is an allowlist entry; a host name carries what it resolved to.
type allowRow struct {
	store.AllowEntry
	Addrs   []string `json:"addrs,omitempty"`   // a host name's networks (/32, IPv6 /64)
	Checked int64    `json:"checked,omitempty"` // its last good lookup
	Error   string   `json:"error,omitempty"`   // why its last lookup failed
}

func (s *Server) listAllow(w http.ResponseWriter, r *http.Request) {
	entries, err := s.st.AllowEntries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	status := map[string]home.NameStatus{}
	if s.eng.Home != nil {
		for _, h := range s.eng.Home.Status() {
			status[h.Name] = h
		}
	}
	list := []allowRow{}
	for _, e := range entries {
		if !e.On {
			continue
		}
		row := allowRow{AllowEntry: e}
		if _, err := detect.ParsePrefix(e.Network); err != nil {
			h := status[e.Network]
			row.Checked, row.Error = h.LastOK, h.Error
			for _, a := range h.Addrs {
				if n := homeNet(a); !slices.Contains(row.Addrs, n) { // IPv6 addresses share a /64
					row.Addrs = append(row.Addrs, n)
				}
			}
		}
		list = append(list, row)
	}
	allowNames := s.eng.AllowNames()
	prot := []protectedRow{}
	if s.eng.Home != nil {
		for _, h := range s.eng.Home.Status() {
			what := "home connection"
			if slices.Contains(allowNames, h.Name) {
				what = "allowlist"
			}
			for _, a := range h.Addrs {
				prot = append(prot, protectedRow{homeNet(a), what + " (" + h.Name + ")"})
			}
			if h.PreviousUntil > now() {
				for _, a := range h.Previous {
					prot = append(prot, protectedRow{homeNet(a), "previous address of " + h.Name + ", until " +
						time.Unix(h.PreviousUntil, 0).Format("2006-01-02 15:04")})
				}
			}
		}
	}
	for _, p := range detect.EnvProtect() {
		prot = append(prot, protectedRow{p.String(), "the PROTECT setting"})
	}
	for _, p := range detect.PageProtect() {
		prot = append(prot, protectedRow{p.String(), "protected on the page"})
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
	if len(req.Note) > 200 {
		writeErr(w, 400, "the note is too long")
		return
	}
	var until int64
	if req.Expires != nil {
		if until = *req.Expires; until <= now() {
			writeErr(w, 400, "the end date has passed")
			return
		}
	}
	if name, ok := hostName(req.Network); ok {
		if until > 0 {
			writeErr(w, 400, "a host name can't have an end date")
			return
		}
		s.addAllowName(w, r, name, req.Note)
		return
	}
	if err := hostBits(req.Network); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	n, err := detect.Normalize(req.Network)
	if err != nil {
		writeErr(w, 400, err.Error()+"; or give a host name like home.example.com")
		return
	}
	p, _ := detect.ParsePrefix(n)
	s.eng.Lock()
	lifted := []string{}
	act, err := s.st.ActiveBans()
	for _, b := range act {
		if bp, perr := detect.ParsePrefix(b.Network); perr == nil && bp.Overlaps(p) {
			if err = s.lift(b.Network); err != nil {
				break
			}
			lifted = append(lifted, b.Network)
		}
	}
	if err == nil {
		err = s.st.SetAllowUntil(n, req.Note, until)
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"network": n, "unbanned": lifted, "warning": s.reconcile(r)})
}

func (s *Server) delAllow(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("network")
	name, isName := hostName(q)
	n := name
	if !isName {
		var err error
		if n, err = detect.Normalize(q); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	s.eng.Lock()
	err := s.st.DeleteAllow(n)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if isName {
		if err := s.eng.HostsChanged(r.Context()); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

// hostName returns s as a host name for the allowlist (lower case, without a
// trailing dot) when it is one and not an address.
func hostName(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	return s, domainRe.MatchString(s)
}

// addAllowName puts a host name on the allowlist: it is looked up now and every
// few minutes, and bans on its addresses are lifted.
func (s *Server) addAllowName(w http.ResponseWriter, r *http.Request, name, note string) {
	if s.eng.Home == nil {
		writeErr(w, 500, "host names can't be looked up here")
		return
	}
	s.eng.Lock()
	err := s.st.SetAllow(name, note, true)
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.eng.HostsChanged(r.Context()); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var nets []netip.Prefix
	for _, h := range s.eng.Home.Status() {
		if h.Name == name {
			for _, a := range h.Addrs {
				if p, err := netip.ParsePrefix(homeNet(a)); err == nil {
					nets = append(nets, p)
				}
			}
		}
	}
	lifted := []string{}
	s.eng.Lock()
	act, err := s.st.ActiveBans()
	for _, b := range act {
		bp, perr := detect.ParsePrefix(b.Network)
		if perr != nil || err != nil {
			continue
		}
		for _, p := range nets {
			if bp.Overlaps(p) {
				if err = s.lift(b.Network); err == nil {
					lifted = append(lifted, b.Network)
				}
				break
			}
		}
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"network": name, "unbanned": lifted, "warning": s.reconcile(r)})
}

// lift ends a ban and its strikes, for an address that is now allowed.
func (s *Server) lift(network string) error { return s.st.Pardon(network, now(), "never ban") }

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

// cleanEntries checks a list whose entries may hold spaces (user agents, exploit
// strings). With trim, entries lose their outer spaces; without, an exploit
// string like ";cat " keeps them.
func cleanEntries(name string, in []string, trim bool) ([]string, error) {
	out := []string{}
	for _, p := range in {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if trim {
			p = strings.TrimSpace(p)
		}
		if len(p) > 200 || strings.ContainsAny(p, "\r\n") {
			return nil, fmt.Errorf("%s: %q is too long (at most 200 characters, one per line)", name, p)
		}
		out = append(out, p)
	}
	if len(out) > 500 {
		return nil, fmt.Errorf("%s: at most 500 entries", name)
	}
	return out, nil
}

var countryRe = regexp.MustCompile(`^[A-Z]{2}$`)

func checkSettings(st *store.Settings, known []geo.Country) error {
	switch st.Triage {
	case "", "off", "trial", "on":
	default:
		return fmt.Errorf("triage is off, trial or on")
	}
	switch st.Engine {
	case "", detect.EngineNew:
	default:
		return fmt.Errorf("the rules engine was removed in 0.26: engine is new")
	}
	switch st.BotSigns {
	case "", "less", "normal", "more":
	default:
		return fmt.Errorf("bot signs are less, normal or more")
	}
	for _, t := range []struct {
		name string
		th   detect.Threshold
		min  int
	}{{"scan ports", st.ScanPorts, 1}, {"scan events", st.ScanEvents, 1}, {"ssh", st.SSH, 2}, {"probes", st.Probe, 1},
		{"web errors", st.Web, 2}, {"logins", st.Login, 2}, {"CrowdSec's web firewall", st.WAF, 2}, {"trap ports", st.Trap, 1}, {"no matching site", st.NoHost, 1}, {"no matching site, your domains", st.NoHostOwn, 1},
		{"exploit strings", st.Exploit, 1}, {"scanner tools", st.Agent, 1}, {"unused user names", st.SSHUser, 1},
		{"trap names", st.TrapName, 1}} {
		switch {
		case t.th.Count < 0 || t.th.Count > 100000:
			return fmt.Errorf("%s: the count must be between 0 and 100000 (0 turns the rule off)", t.name)
		case t.th.Count > 0 && t.th.Count < t.min:
			return fmt.Errorf("%s: a count of 1 would ban after a single mistake; use at least 2", t.name)
		case t.th.Count > 0 && (t.th.Minutes < 1 || t.th.Minutes > 7*1440):
			return fmt.Errorf("%s: the window must be between 1 minute and 7 days", t.name)
		}
	}
	if b := st.Burst; b.Count < 0 || b.Count == 1 || b.Count > 1000 || (b.Count > 0 && (b.Seconds < 1 || b.Seconds > 60)) {
		return fmt.Errorf("burst: give a count of 0 (off) or 2 to 1000, within 1 to 60 seconds")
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
	if st.Escalate && (st.HomeFirstDays < 1 || st.HomeSecondDays < st.HomeFirstDays || st.HomeSecondDays > 3650) {
		return fmt.Errorf("home network ban lengths: the first must be at least 1 day, the second at least as long as the first, and at most 3650 days")
	}
	if len(st.UnsureMinutes) != len(detect.DefaultUnsureMinutes) {
		return fmt.Errorf("ban lengths for uncertain evidence: give all %d", len(detect.DefaultUnsureMinutes))
	}
	for i, m := range st.UnsureMinutes {
		if m < 1 || m > 3650*1440 {
			return fmt.Errorf("ban lengths for uncertain evidence: between 1 minute and 3650 days")
		}
		if i > 0 && m < st.UnsureMinutes[i-1] {
			return fmt.Errorf("ban lengths for uncertain evidence: each at least as long as the one before")
		}
	}
	var err error
	if st.ProbePaths, err = cleanList("probe paths", st.ProbePaths); err != nil {
		return err
	}
	if st.WebIgnore, err = cleanList("ignored paths", st.WebIgnore); err != nil {
		return err
	}
	if st.CatchAll, err = cleanList("catch-all routers", st.CatchAll); err != nil {
		return err
	}
	domains := []string{}
	for _, d := range st.OwnDomains {
		d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if d == "" || slices.Contains(domains, d) {
			continue
		}
		if !domainRe.MatchString(d) {
			return fmt.Errorf("your domains: %q is not a domain like example.com", d)
		}
		domains = append(domains, d)
	}
	if len(domains) > 50 {
		return fmt.Errorf("your domains: at most 50")
	}
	st.OwnDomains = domains
	traps := []string{}
	for _, n := range st.TrapNames {
		n = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(n), "."))
		if n == "" || slices.Contains(traps, n) {
			continue
		}
		if !domainRe.MatchString(strings.TrimPrefix(n, "*.")) {
			return fmt.Errorf("trap names: %q is not a name like test.example.com or *.test.example.com", n)
		}
		traps = append(traps, n)
	}
	if len(traps) > 100 {
		return fmt.Errorf("trap names: at most 100")
	}
	st.TrapNames = traps
	if st.SSHUsers, err = cleanList("unused user names", st.SSHUsers); err != nil {
		return err
	}
	if st.Agents, err = cleanEntries("scanner tools", st.Agents, true); err != nil {
		return err
	}
	if st.Exploits, err = cleanEntries("exploit strings", st.Exploits, false); err != nil {
		return err
	}
	ports, err := services.ParsePorts(strings.Join(st.TrapPorts, ","))
	if err != nil {
		return fmt.Errorf("trap ports: %w", err)
	}
	st.TrapPorts = portStrings(ports)
	if len(st.WebCodes) == 0 || len(st.WebCodes) > 50 {
		return fmt.Errorf("web errors: give between 1 and 50 status codes")
	}
	for _, c := range st.WebCodes {
		if c < 100 || c > 599 {
			return fmt.Errorf("web errors: %d is not an HTTP status code", c)
		}
	}
	if st.ScanRate < 1 || st.ScanRate > 1000 {
		return fmt.Errorf("scan logging: the rate must be between 1 and 1000 a minute")
	}
	if st.ScanBurst < st.ScanRate || st.ScanBurst > 5000 {
		return fmt.Errorf("scan logging: the burst must be at least the rate and at most 5000")
	}
	if st.Protect, err = cleanList("protected", st.Protect); err != nil {
		return err
	}
	if len(st.Protect) > 100 {
		return fmt.Errorf("protected: at most 100 entries")
	}
	if _, _, err := detect.SplitProtect(st.Protect); err != nil {
		return err
	}
	codes := []string{}
	for _, c := range st.Countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" || slices.Contains(codes, c) {
			continue
		}
		ok := countryRe.MatchString(c)
		if ok && len(known) > 0 {
			ok = slices.ContainsFunc(known, func(k geo.Country) bool { return k.Code == c })
		}
		if !ok {
			return fmt.Errorf("countries: %q is not a country code of the database", c)
		}
		codes = append(codes, c)
	}
	st.Countries = codes
	switch st.CountryMode {
	case "":
		st.CountryMode = "block"
	case "block", "allow":
	default:
		return fmt.Errorf("countryMode: %q is not block or allow", st.CountryMode)
	}
	off := []string{}
	for _, k := range st.RulesOff {
		if k = strings.TrimSpace(k); k == "" || slices.Contains(off, k) {
			continue
		}
		if !slices.Contains(detect.RuleKeys, k) {
			return fmt.Errorf("rules off: %q is not a rule", k)
		}
		off = append(off, k)
	}
	st.RulesOff = off
	if st.RulesWatch != nil {
		watch := []string{}
		for _, k := range st.RulesWatch {
			if k = strings.TrimSpace(k); k == "" || slices.Contains(watch, k) {
				continue
			}
			if !slices.Contains(detect.RuleKeys, k) {
				return fmt.Errorf("rules in watch: %q is not a rule", k)
			}
			if !slices.Contains(off, k) { // off and in watch: off wins
				watch = append(watch, k)
			}
		}
		st.RulesWatch = watch
	}
	return nil
}

// runRules runs the rules now, so the owner sees what a change does at once:
// how many bans it gave. late says that they run a little later instead.
func (s *Server) runRules(r *http.Request) (banned int, late string) {
	ctx, cancel := s.ctx(r)
	defer cancel()
	ds, err := s.eng.Evaluate(ctx)
	if err != nil {
		return 0, "saved; the rules will run within 30 seconds (" + err.Error() + ")"
	}
	for _, d := range ds {
		if d.Applied {
			banned++
		}
	}
	return banned, ""
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	s.setMu.Lock()
	defer s.setMu.Unlock()
	old, err := s.st.Settings()
	if err != nil { // never merge the change into empty settings
		writeErr(w, 500, err.Error())
		return
	}
	var st store.Settings // fields the page leaves out keep their value
	b, _ := json.Marshal(old)
	json.Unmarshal(b, &st)
	if !decode(w, r, &st) {
		return
	}
	var known []geo.Country
	if s.geo != nil {
		known = s.geo.Countries()
	}
	if err := checkSettings(&st, known); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := tooBroad(old, st); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := trapsCoverSites(st.TrapNames, s.eng.Sites.Names()); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.st.SaveSettings(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ctx0, cancel0 := s.ctx(r)
	err = s.eng.SettingsChanged(ctx0, st)
	cancel0()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if old.Escalate != st.Escalate || old.FirstDays != st.FirstDays || old.SecondDays != st.SecondDays ||
		old.HomeFirstDays != st.HomeFirstDays || old.HomeSecondDays != st.HomeSecondDays || !slices.Equal(old.UnsureMinutes, st.UnsureMinutes) {
		if err := s.eng.ApplyBanLengths(); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	banned, late := s.runRules(r)
	if late != "" {
		writeJSON(w, 200, map[string]any{"settings": st, "banned": 0, "warning": late})
		return
	}
	warning := s.reconcile(r)
	if home := s.homeCountry(st.Countries, st.CountryMode == "allow"); home != "" {
		warning = strings.TrimSpace(warning + " Your home address is in " + home + ". It stays protected.")
	}
	writeJSON(w, 200, map[string]any{"settings": st, "banned": banned, "warning": warning})
}

// homeAffected returns the first home country that the country rule would hit:
// a blocked one, or in allow mode one that isn't allowed. "" for none.
func homeAffected(home, chosen []string, allow bool) string {
	if len(chosen) == 0 {
		return ""
	}
	for _, c := range home {
		if c != "" && slices.Contains(chosen, c) != allow {
			return c
		}
	}
	return ""
}

// homeCountry returns the name of a home address's country that the country
// rule would hit.
func (s *Server) homeCountry(codes []string, allow bool) string {
	if s.geo == nil || s.eng.Home == nil || len(codes) == 0 {
		return ""
	}
	for _, h := range s.eng.Home.Status() {
		for _, a := range h.Addrs {
			c := homeAffected([]string{s.geo.Country(a)}, codes, allow)
			if c == "" {
				continue
			}
			for _, k := range s.geo.Countries() {
				if k.Code == c {
					return k.Name
				}
			}
			return c
		}
	}
	return ""
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	kind := q.Get("kind")
	if kind != "" && !slices.Contains(event.Kinds, event.Kind(kind)) && event.Kind(kind) != event.WouldBlock && event.Kind(kind) != event.CrowdSec && event.Kind(kind) != event.WAF {
		writeErr(w, 400, "unknown kind")
		return
	}
	var after int64
	if a := q.Get("after"); a != "" {
		n, err := strconv.ParseInt(a, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "after: give an event id")
			return
		}
		after = n
	}
	if p, err := readPage(r); err != nil {
		writeErr(w, 400, err.Error())
		return
	} else if p.On {
		s.pagedActivity(w, p, event.Kind(kind), q.Get("result"))
		return
	}
	evs, err := s.st.Events(store.EventQuery{Limit: limit, Kind: event.Kind(kind), AfterID: after})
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

var domainRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// trapsCoverSites refuses a "*." trap name that covers one of the owner's
// sites: every visitor of it would be banned. A site listed as a trap name of
// its own is the owner's choice (a decoy that only exists to be a trap).
func trapsCoverSites(traps, sites []string) error {
	for _, t := range traps {
		if !strings.HasPrefix(t, "*.") {
			continue
		}
		for _, site := range sites {
			if readers.IsTrapName(site, []string{t}) && !slices.Contains(traps, site) {
				return fmt.Errorf("trap names: %s covers your site %s; its visitors would be banned. Narrow it, or list %s on its own if it is a decoy", t, site, site)
			}
		}
	}
	return nil
}

// dismissProtected hides a "would be banned, but protected" row until its
// network does something new.
func (s *Server) dismissProtected(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Network string `json:"network"`
	}
	if !decodeMax(w, r, &in, 4096) {
		return
	}
	n, err := s.network(in.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.eng.DismissProtected(n); errors.Is(err, engine.ErrNotListed) {
		writeErr(w, 404, err.Error())
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"dismissed": n})
}
