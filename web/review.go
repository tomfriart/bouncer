package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"

	"bouncer/engine"
	"bouncer/store"
)

type reviewRequest struct {
	Time   int64  `json:"time"`
	Host   string `json:"host"`
	Path   string `json:"path"`
	Method string `json:"method"`
	Status int    `json:"status"`
	Proto  string `json:"proto"`
	UA     string `json:"ua"`
	Detail string `json:"detail,omitempty"` // when the line can't be read
}

type reviewCard struct {
	store.Review
	Signs    json.RawMessage `json:"signs"`
	Country  string          `json:"country"`
	Owner    string          `json:"owner"`
	Hosting  bool            `json:"hosting"`
	Shared   bool            `json:"shared"`
	Requests []reviewRequest `json:"requests"`
	SoFar    []int64         `json:"soFar"`       // the bans it had on uncertain evidence, in minutes
	Next     int64           `json:"nextMinutes"` // the one your "ban" gives; 0: for good
}

// review is the Review tab: open reviews, what Triage did, people marks and
// wrong bans.
func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	mode := "on" // the engine always weighs people and bots (0.26)
	p, err := readPage(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	open, err := s.st.OpenReviews()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p.On { // one page of open reviews, searched; the rest of the answer is in the old one
		var keep []store.Review
		for _, rv := range open {
			if (p.Since == 0 || rv.Created >= p.Since) && matches(p.Q, rv.Network, rv.Reason, rv.Rule, s.geo.Country(rv.Network), s.owner(rv.Network)) {
				keep = append(keep, rv)
			}
		}
		if p.Export {
			var rows [][]string
			for _, rv := range keep {
				rows = append(rows, []string{rv.Network, unix(rv.Created), rv.Rule, rv.Reason, rv.Why})
			}
			writeCSV(w, "review", []string{"network", "created", "rule", "reason", "why"}, rows)
			return
		}
		one := pageOf(keep, p)
		cards := []reviewCard{}
		for _, rv := range one.Items {
			cards = append(cards, s.reviewCard(rv))
		}
		decided := s.decidedLately()
		writeJSON(w, 200, map[string]any{"mode": mode, "items": cards, "total": one.Total, "offset": one.Offset, "limit": one.Limit, "decided": decided})
		return
	}
	cards := []reviewCard{}
	for _, rv := range open {
		cards = append(cards, s.reviewCard(rv))
	}
	since := now() - 7*86400
	entries, _ := s.st.TriageLog(since, mode)
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Verdict]++
	}
	if len(entries) > 200 {
		entries = entries[:200]
	}
	people, _ := s.st.People(now())
	wrong, _ := s.st.WrongBans(now()-90*86400, now()+1)
	writeJSON(w, 200, map[string]any{"mode": mode, "open": cards, "log": entries, "counts": counts, "since": since,
		"people": people, "wrongBans": wrong})
}

// reviewCard is an open review with what the page shows of it.
func (s *Server) reviewCard(rv store.Review) reviewCard {
	{
		ip := strings.SplitN(rv.Network, "/", 2)[0]
		c := reviewCard{Review: rv, Signs: json.RawMessage(rv.Signs), Country: s.geo.Country(rv.Network), Owner: s.owner(rv.Network), Requests: []reviewRequest{}}
		if !json.Valid(c.Signs) {
			c.Signs = json.RawMessage("{}")
		}
		c.Hosting, c.Shared = s.hosting(ip), s.shared(ip)
		c.SoFar, c.Next, _ = s.eng.ReviewLengths(rv)
		evs, _ := s.st.EventsByID(rv.Evidence)
		for _, ev := range evs {
			var l struct {
				RequestHost, RequestPath, RequestMethod, RequestProtocol string
				DownstreamStatus                                         int
				UA                                                       string `json:"request_User-Agent"`
			}
			q := reviewRequest{Time: ev.Time}
			if json.Unmarshal([]byte(ev.Raw), &l) == nil && (l.RequestHost != "" || l.RequestPath != "") {
				q.Host, q.Method, q.Status, q.Proto, q.UA = l.RequestHost, l.RequestMethod, l.DownstreamStatus, l.RequestProtocol, l.UA
				q.Path, _, _ = strings.Cut(l.RequestPath, "?")
			} else {
				q.Detail = string(ev.Kind) + " " + ev.Detail
			}
			c.Requests = append(c.Requests, q)
		}
		return c
	}
}

func (s *Server) decideReview(w http.ResponseWriter, r *http.Request) {
	var in struct{ Network, Decision string }
	if !decode(w, r, &in) {
		return
	}
	if in.Decision != "ban" && in.Decision != "person" {
		writeErr(w, 400, "decision is ban or person")
		return
	}
	n, err := s.network(in.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.eng.DecideReview(n, in.Decision); err != nil {
		if errors.Is(err, engine.ErrNoReview) {
			writeErr(w, 404, n+" has no open review")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) wrongBan(w http.ResponseWriter, r *http.Request) {
	var in struct{ Network string }
	if !decode(w, r, &in) {
		return
	}
	n, err := s.network(in.Network)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.eng.WrongBan(n); err != nil {
		if errors.Is(err, engine.ErrNotBanned) {
			writeErr(w, 404, n+" is not banned")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) unmarkPerson(w http.ResponseWriter, r *http.Request) {
	n, err := s.network(r.URL.Query().Get("network"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.st.UnmarkPerson(n); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) reviewCount() int {
	open, _ := s.st.OpenReviews()
	return len(open)
}

// decidedLately: your decisions and Triage's real ones of the last 7 days,
// newest first, 20 at most. Trial verdicts did nothing and unsure ones are
// still open, so neither counts.
func (s *Server) decidedLately() []store.TriageEntry {
	since := now() - 7*86400
	out, _ := s.st.DecidedReviews(since)
	log, _ := s.st.TriageLog(since, "")
	for _, e := range log {
		if e.Mode != "trial" && e.Verdict != "unsure" {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	if len(out) > 20 {
		out = out[:20]
	}
	if out == nil {
		out = []store.TriageEntry{}
	}
	return out
}
