package web

import (
	"net/http"
	"slices"

	"bouncer/detect"
)

// The page's own choices, kept by bouncer so every browser opens on them.

var statsPeriods = []string{"24h", "7", "30", "90", "365", "3650"} // the Period list on the page

// activityKinds: the Show list on the Activity tab ("" is everything)
var activityKinds = []string{"", "decision", "scan", "ssh", "probe", "exploit", "agent", "nohost", "trapname", "web", "login", "wouldblock", "crowdsec", "waf"}

type pref struct {
	key, def string
	ok       func(s *Server, v string) bool
	err      string
}

func oneOf(list []string) func(*Server, string) bool {
	return func(_ *Server, v string) bool { return slices.Contains(list, v) }
}

var prefs = []pref{
	{"statsPeriod", "90", oneOf(statsPeriods), "unknown period"},
	{"activityKind", "", oneOf(activityKinds), "unknown activity filter"},
	{"logView", "plain", oneOf([]string{"plain", "raw"}), "unknown log view"},
	{"activityView", "plain", oneOf([]string{"plain", "raw"}), "unknown activity view"},
	{"logName", "", func(s *Server, v string) bool {
		return v == "" || slices.ContainsFunc(s.x.Logs, func(l LogFile) bool { return l.Name == v })
	}, "bouncer reads no log of that name"},
	{"theme", "auto", oneOf([]string{"auto", "light", "dark"}), "theme is auto, light or dark"},
}

// rows per page on the new page, per list ("": the default, 25 or 15 on phones)
func init() {
	for _, l := range []string{"Bans", "Review", "Activity", "Address", "Never"} {
		prefs = append(prefs, pref{"rows" + l, "", oneOf([]string{"", "25", "50", "100", "200"}), "rows are 25, 50, 100 or 200"})
	}
}

func (s *Server) getPrefs(w http.ResponseWriter, r *http.Request) {
	out := map[string]string{}
	for _, p := range prefs {
		v, err := s.st.Get("pref:" + p.key)
		if err != nil || !p.ok(s, v) { // never saved, or no longer offered
			v = p.def
		}
		out[p.key] = v
	}
	writeJSON(w, 200, out)
}

// putPrefs takes the fields to change; all are checked before any is kept.
func (s *Server) putPrefs(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if !decode(w, r, &in) {
		return
	}
	for k, v := range in {
		i := slices.IndexFunc(prefs, func(p pref) bool { return p.key == k })
		if i < 0 {
			writeErr(w, 400, "unknown choice "+k)
			return
		}
		if !prefs[i].ok(s, v) {
			writeErr(w, 400, prefs[i].err)
			return
		}
	}
	for k, v := range in {
		if err := s.st.Put("pref:"+k, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.getPrefs(w, r)
}

// settingsDefaults: the settings a new install starts with, so the page can
// offer what an older install's saved settings lack.
func (s *Server) settingsDefaults(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, detect.DefaultSettings)
}
