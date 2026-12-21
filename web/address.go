package web

import (
	"net/http"
	"slices"

	"bouncer/detect"
	"bouncer/store"
	"bouncer/verdict"
)

type judgementOut struct {
	Evidence []verdict.Evidence `json:"evidence"`
	Bot      []string           `json:"bot"`
	Strong   []string           `json:"strong"`
	Weak     []string           `json:"weak"`
	verdict.Out
}

// address is everything about one address or range, for its page: its record
// and history, ban, the last judgement, never-ban entry, its range, and one page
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
	hist, err := s.st.CaseHistory(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	slices.Reverse(hist) // newest first
	if hist == nil {
		hist = []store.CaseEvent{}
	}
	b, err := s.st.BanByNetwork(n)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	decisions, err := s.st.DecisionsFor(n)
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
	var judgement *judgementOut
	if in, out, ok := s.eng.Judgement(n); ok {
		judgement = &judgementOut{Evidence: in.Evidence, Bot: in.Bot, Strong: in.Strong, Weak: in.Weak, Out: out}
	}
	hit, listed := s.eng.NeverBan(n, now())
	st, _ := s.st.Settings()
	pfx, _ := detect.ParsePrefix(n)
	bits := 24
	if pfx.Addr().Is6() {
		bits = 64
	}
	rng, _ := pfx.Addr().Prefix(bits)
	banned := 0
	if act, err := s.st.ActiveBans(); err == nil {
		for _, ab := range act {
			if bp, err := detect.ParsePrefix(ab.Network); err == nil && bp.IsSingleIP() && rng.Contains(bp.Addr()) {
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
	hosting := false
	if s.eng.Hosting != nil && pfx.IsSingleIP() {
		hosting = s.eng.Hosting(pfx.Addr().String())
	}
	writeJSON(w, 200, map[string]any{"network": n, "country": s.geo.Country(n), "owner": s.owner(n), "hosting": hosting, "coveredBy": coveredBy,
		"case": c, "history": hist, "ban": b, "decisions": decisions, "blocked": s.eng.BanHit(n), "protected": why,
		"judgement": judgement, "never": map[string]any{"listed": listed, "kind": hit.Kind, "why": hit.Why},
		"events": pageOut[detect.Stored]{Items: evs, Total: total, Offset: p.Offset, Limit: p.Limit},
		"range":  map[string]any{"network": rng.String(), "banned": banned, "need": st.RangeIPs}})
}
