package web

import (
	"net/http"
	"slices"

	"bouncer/detect"
	"bouncer/store"
)

// address is everything about one address or range, for its page: its record
// and history, ban and its length, the last judgement, never-ban entry, its range, and one page
// of its log lines (limit, offset).
func (s *Server) address(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p, err := readPage(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c, err := s.st.Case(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	b, err := s.st.BanByNetwork(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	record := n
	if pfx, err := detect.ParsePrefix(n); err == nil && pfx.IsSingleIP() && c == nil && b == nil {
		if record = detect.Key(pfx.Addr()).String(); record != n { // the engine weighs and bans IPv6 by its /64
			if c, err = s.st.Case(record); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	hist, err := s.st.CaseHistory(record)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slices.Reverse(hist) // newest first
	if hist == nil {
		hist = []store.CaseEvent{}
	}
	length, err := s.eng.Length(b)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	decisions, err := s.st.DecisionsFor(record)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if decisions == nil {
		decisions = []store.Decision{}
	}
	q := store.EventQuery{Network: n, Limit: p.Limit, Offset: p.Offset, Since: p.Since, Search: p.Q}
	evs, err := s.st.Events(q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := s.st.CountEvents(q)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if evs == nil {
		evs = []detect.Stored{}
	}
	judgement := s.eng.Judgement(n, b)
	if judgement == nil && record != n {
		kb, err := s.st.BanByNetwork(record)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		judgement = s.eng.Judgement(record, kb)
	}
	hit, listed := s.eng.NeverBan(n, now())
	st, _ := s.st.Settings()
	pfx, _ := detect.ParsePrefix(n)
	bits, need := 24, st.RangeIPs
	if pfx.Addr().Is6() {
		bits, need = 48, 0 // what "Ban the /48" bans; the range rule is for IPv4
	}
	rng, _ := pfx.Addr().Prefix(bits)
	if !s.hosting(rng.String()) {
		need = 0 // where people are, no number of bans takes the range
	}
	banned := 0
	if act, err := s.st.ActiveBans(); err == nil {
		for _, ab := range act {
			if bp, err := detect.ParsePrefix(ab.Network); err == nil && (bp.IsSingleIP() || bp.Addr().Is6() && bp.Bits() > bits) && rng.Contains(bp.Addr()) {
				banned++
			}
		}
	}
	allow, _ := s.eng.AllowStrings()
	why, _ := detect.Protected(n, allow)
	coveredBy := ""
	if pfx.IsSingleIP() {
		coveredBy = covering(s.rangeBans(), pfx.Addr())
	}
	writeJSON(w, 200, map[string]any{"network": n, "country": s.geo.Country(n), "owner": s.owner(n), "hosting": s.hosting(n), "shared": s.shared(n), "coveredBy": coveredBy,
		"case": c, "history": hist, "ban": b, "length": length, "decisions": decisions, "blocked": s.eng.BanHit(n), "protected": why,
		"note": s.addressNote(n, b), "judgement": judgement, "never": map[string]any{"listed": listed, "kind": hit.Kind, "why": hit.Why},
		"crowdsec": s.crowdsecOn(r.Context(), n),
		"events":   pageOut[detect.Stored]{Items: evs, Total: total, Offset: p.Offset, Limit: p.Limit},
		"range":    map[string]any{"network": rng.String(), "banned": banned, "need": need}})
}

// addressNote is your note on an address ("": none). A banned address's ban
// note stands in until you write one.
func (s *Server) addressNote(n string, b *store.Ban) string {
	if v, _ := s.st.Get("note:" + n); v != "" {
		return v
	}
	if b != nil && b.Active {
		return b.Note
	}
	return ""
}

// putAddressNote keeps your note on an address, and on its ban when it is banned.
func (s *Server) putAddressNote(w http.ResponseWriter, r *http.Request) {
	var in struct{ Network, Note string }
	if !decodeMax(w, r, &in, 8192) {
		return
	}
	n, err := s.network(in.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len([]rune(in.Note)) > 2000 {
		writeErr(w, 400, "the note is longer than 2000 characters")
		return
	}
	if err := s.st.Put("note:"+n, in.Note); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.eng.Lock()
	b, err := s.st.BanByNetwork(n)
	if err == nil && b != nil && b.Active && b.Note != in.Note {
		b.Note = in.Note
		err = s.st.PutBan(b)
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"network": n, "note": in.Note})
}
