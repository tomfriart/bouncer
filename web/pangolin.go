package web

import (
	"context"
	"net/http"
	"strings"
	"time"

	"bouncer/pangolin"
)

// pangolinInfo is the connection without its key, and the last read.
func (s *Server) pangolinInfo() map[string]any {
	c := pangolin.Load(s.st)
	url := c.URL
	if url == "" {
		url = pangolin.DefaultURL
	}
	return map[string]any{"url": url, "org": c.Org, "keySet": c.Key != "", "state": s.eng.Pangolin()}
}

func (s *Server) getPangolin(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.pangolinInfo())
}

// putPangolin saves the connection; a key left out is kept, an empty address
// and key disconnect.
func (s *Server) putPangolin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL *string `json:"url"`
		Key *string `json:"key"`
		Org *string `json:"org"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := pangolin.Load(s.st)
	for _, f := range []struct {
		in  *string
		out *string
	}{{req.URL, &c.URL}, {req.Key, &c.Key}, {req.Org, &c.Org}} {
		if f.in != nil {
			*f.out = strings.TrimSpace(*f.in)
		}
	}
	if c.Key == "" {
		c = pangolin.Config{}
	} else if c.URL == "" {
		c.URL = pangolin.DefaultURL
	}
	if err := c.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pangolin.Save(s.st, c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c.Key == "" {
		s.eng.ReadPangolin(r.Context()) // forget the last read
	}
	writeJSON(w, 200, s.pangolinInfo())
}

// testPangolin reads Pangolin now.
func (s *Server) testPangolin(w http.ResponseWriter, r *http.Request) {
	if pangolin.Load(s.st).Key == "" {
		writeErr(w, 400, "save the API key first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	s.eng.ReadPangolin(ctx)
	writeJSON(w, 200, s.pangolinInfo())
}
