package web

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"

	"bouncer/detect"
)

type levelOut struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Level string `json:"level"` // careful, normal, strict or custom
}

// getLevels: how sure each category must be, read from its counts.
func (s *Server) getLevels(w http.ResponseWriter, r *http.Request) {
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []levelOut{}
	for _, c := range detect.Categories {
		out = append(out, levelOut{c.ID, c.Name, detect.Level(st, c.ID)})
	}
	writeJSON(w, 200, out)
}

// putLevels sets categories to careful, normal or strict: {"web": "strict"}.
// It saves through putSettings, so every check and effect of a settings change applies.
// Counts of categories not named are sent as they were read; the level only changes those named.
func (s *Server) putLevels(w http.ResponseWriter, r *http.Request) {
	var in map[string]string
	if !decode(w, r, &in) {
		return
	}
	st, err := s.st.Settings()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for cat, level := range in {
		if !detect.SetLevel(&st, cat, level) {
			writeErr(w, 400, "a category is web, logins, ssh or firewall, its level careful, normal or strict")
			return
		}
	}
	// only the counts a level sets: putSettings merges them over the settings it
	// reads under its lock, so a change saved meanwhile stays
	b, _ := json.Marshal(map[string]any{"web": st.Web, "nohost": st.NoHost, "nohostOwn": st.NoHostOwn, "burst": st.Burst,
		"login": st.Login, "ssh": st.SSH, "scanPorts": st.ScanPorts, "scanEvents": st.ScanEvents})
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(b))
	r2.ContentLength = int64(len(b))
	s.putSettings(w, r2)
}
