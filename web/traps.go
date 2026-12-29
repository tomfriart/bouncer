package web

import (
	"net/http"
	"slices"
	"strings"

	"bouncer/ctlog"
	"bouncer/readers"
)

// trapName is a name from the certificate logs, and whether it can be a trap.
type trapName struct {
	ctlog.Name
	Suggest bool   `json:"suggest"`
	Why     string `json:"why,omitempty"` // why not: served, valid certificate, trap, home connection
}

// trapSuggest reads the certificate logs for the owner's domains. A name is
// suggested as a trap only when every certificate for it expired, Traefik
// hasn't served it within 30 days, and it isn't a trap or a protected name
// already: scanners know it from the logs, and nobody else uses it.
func (s *Server) trapSuggest(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(st.OwnDomains) == 0 {
		writeErr(w, 400, "add your domains first: the certificate logs are searched for names under them")
		return
	}
	c := s.x.CTLog
	if c == nil {
		c = &ctlog.Client{UA: "bouncer/" + s.info.Version + " (+https://github.com/tomfriart/bouncer)"}
	}
	protected := append([]string{}, s.eng.EnvProtectHosts...)
	protected = append(protected, s.eng.AllowNames()...)
	if s.eng.Home != nil {
		for _, h := range s.eng.Home.Status() {
			protected = append(protected, h.Name)
		}
	}
	for i, p := range protected {
		protected[i] = readers.SiteName(p)
	}
	out := []trapName{}
	seen := map[string]bool{}
	for _, d := range st.OwnDomains {
		names, err := c.Names(r.Context(), d)
		if err != nil {
			writeErr(w, notAnswered, d+": "+err.Error())
			return
		}
		for _, n := range names {
			if seen[n.Name] {
				continue
			}
			seen[n.Name] = true
			x := trapName{Name: n}
			switch {
			case readers.IsTrapName(n.Name, st.TrapNames):
				x.Why = "trap"
			case slices.Contains(protected, n.Name):
				x.Why = "home connection"
			case s.eng.Sites.Known(n.Name):
				x.Why = "served"
			case !n.Expired:
				x.Why = "valid certificate"
			case slices.Contains(st.OwnDomains, n.Name) || strings.HasPrefix(n.Name, "www."):
				x.Why = "your domain"
			default:
				x.Suggest = true
			}
			out = append(out, x)
		}
	}
	writeJSON(w, 200, map[string]any{"names": out})
}
