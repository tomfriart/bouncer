package web

import (
	"encoding/json"
	"errors"
	"net/http"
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
	Requests []reviewRequest `json:"requests"`
}

// review is the Review tab: open reviews, what Triage did or would have done,
// people marks and wrong bans.
func (s *Server) review(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	mode := st.Triage
	if mode == "" {
		mode = "trial"
	}
	open, err := s.st.OpenReviews()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cards := []reviewCard{}
	for _, rv := range open {
		ip := strings.SplitN(rv.Network, "/", 2)[0]
		c := reviewCard{Review: rv, Signs: json.RawMessage(rv.Signs), Country: s.geo.Country(rv.Network), Owner: s.owner(rv.Network), Requests: []reviewRequest{}}
		if !json.Valid(c.Signs) {
			c.Signs = json.RawMessage("{}")
		}
		if s.eng.Hosting != nil {
			c.Hosting = s.eng.Hosting(ip)
		}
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
		cards = append(cards, c)
	}
	since := now() - 7*86400
	logMode := mode
	if mode == "off" {
		logMode = ""
	}
	entries, _ := s.st.TriageLog(since, logMode)
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Verdict]++
	}
	if len(entries) > 200 {
		entries = entries[:200]
	}
	people, _ := s.st.People(now())
	wrong, _ := s.st.WrongBans(now() - 90*86400)
	writeJSON(w, 200, map[string]any{"mode": mode, "open": cards, "log": entries, "counts": counts, "since": since,
		"people": people, "wrongBans": wrong})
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
