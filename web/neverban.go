package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"bouncer/detect"
	"bouncer/modes"
	"bouncer/store"
)

// neverBanRow is one entry of the never-ban list, stored or worked out.
type neverBanRow struct {
	Entry string   `json:"entry"`
	Kind  string   `json:"kind"` // allowed, person, home, mail provider, regular, reserved
	Note  string   `json:"note"`
	Until int64    `json:"until,omitempty"`
	On    bool     `json:"on"`
	Addrs []string `json:"addrs,omitempty"`
}

// neverBan lists the never-ban list, or with ?network= says whether one
// network is on it and why.
func (s *Server) neverBan(w http.ResponseWriter, r *http.Request) {
	t := now()
	if n := strings.TrimSpace(r.URL.Query().Get("network")); n != "" {
		if _, err := detect.ParsePrefix(n); err != nil {
			writeErr(w, 400, "give an address or range")
			return
		}
		hit, ok := s.eng.NeverBan(n, t)
		writeJSON(w, 200, map[string]any{"network": n, "listed": ok, "kind": hit.Kind, "why": hit.Why})
		return
	}
	stored, err := s.st.NeverBanEntries(t)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := []neverBanRow{}
	for _, e := range stored {
		out = append(out, neverBanRow{Entry: e.Entry, Kind: e.Kind, Note: e.Note, Until: e.Until, On: e.On})
	}
	allowNames := s.eng.AllowNames()
	if s.eng.Home != nil {
		for _, h := range s.eng.Home.Status() {
			var addrs []string
			for _, a := range h.Addrs {
				if n := homeNet(a); !slices.Contains(addrs, n) {
					addrs = append(addrs, n)
				}
			}
			if slices.Contains(allowNames, h.Name) { // an allowed name: its addresses on its entry
				for i := range out {
					if out[i].Entry == h.Name && out[i].Kind == store.KindAllowed {
						out[i].Addrs = addrs
					}
				}
				continue
			}
			out = append(out, neverBanRow{Entry: h.Name, Kind: "home", Note: "your home name, followed", On: true, Addrs: addrs})
		}
	}
	if s.x.MailProviders != nil && s.eng.MailActive() {
		for _, p := range s.x.MailProviders.Status() {
			if p.On {
				out = append(out, neverBanRow{Entry: p.Name, Kind: "mail provider", Note: fmt.Sprintf("%d networks", p.Networks), On: true})
			}
		}
	}
	if s.x.Cloudflare != nil && s.x.Cloudflare.On() {
		out = append(out, neverBanRow{Entry: "Cloudflare", Kind: store.KindAllowed, Note: fmt.Sprintf("%d networks, for its certificate checks and proxy", s.x.Cloudflare.Status().Networks), On: true})
	}
	for _, p := range detect.EnvProtect() {
		out = append(out, neverBanRow{Entry: p.String(), Kind: store.KindAllowed, Note: "the PROTECT setting", On: true})
	}
	for _, p := range detect.PageProtect() {
		out = append(out, neverBanRow{Entry: p.String(), Kind: store.KindAllowed, Note: "protected on the page", On: true})
	}
	if s.eng.Served != nil {
		for _, rv := range s.eng.Served.Regulars() {
			out = append(out, neverBanRow{Entry: rv.Network, Kind: "regular", Note: fmt.Sprintf("answered on %d days in 30", rv.Days), On: true})
		}
	}
	for _, p := range detect.NeverRanges() {
		out = append(out, neverBanRow{Entry: p.String(), Kind: "reserved", Note: "private or reserved range", On: true})
	}
	p, err := readPage(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if p.On { // one page, by kind and search
		kind := r.URL.Query().Get("kind")
		var keep []neverBanRow
		for _, e := range out {
			if (kind == "" || e.Kind == kind) && matches(p.Q, append([]string{e.Entry, e.Kind, e.Note}, e.Addrs...)...) {
				keep = append(keep, e)
			}
		}
		if p.Export {
			var rows [][]string
			for _, e := range keep {
				until := ""
				if e.Until > 0 {
					until = unix(e.Until)
				}
				rows = append(rows, []string{e.Entry, e.Kind, e.Note, until, strconv.FormatBool(e.On)})
			}
			writeCSV(w, "never-ban", []string{"entry", "kind", "note", "until", "on"}, rows)
			return
		}
		writeJSON(w, 200, pageOf(keep, p))
		return
	}
	writeJSON(w, 200, map[string]any{"entries": out})
}

// showCloudflare: whether Cloudflare's networks are allowed, and how fresh they are.
func (s *Server) showCloudflare(w http.ResponseWriter, r *http.Request) {
	if s.x.Cloudflare == nil {
		writeErr(w, 404, "Cloudflare's networks aren't available")
		return
	}
	writeJSON(w, 200, s.x.Cloudflare.Status())
}

// switchCloudflare allows Cloudflare's networks, or no longer. Bans on them stay
// listed and end by themselves; they just aren't applied meanwhile.
func (s *Server) switchCloudflare(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On bool `json:"on"`
	}
	if !decode(w, r, &in) {
		return
	}
	if s.x.Cloudflare == nil {
		writeErr(w, 404, "Cloudflare's networks aren't available")
		return
	}
	if err := s.x.Cloudflare.Set(in.On); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.background(func(ctx context.Context) {
		if s.x.Cloudflare.Refresh(ctx) {
			s.kick()
		}
	})
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

// listModes answers every switch: everything, each rule, each port.
func (s *Server) listModes(w http.ResponseWriter, r *http.Request) {
	ms, err := s.st.Modes()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	all, ok := ms[modes.All]
	if !ok {
		all = store.ModeRow{Mode: modes.Enforce}
	}
	rules := map[string]string{}
	for _, k := range detect.RuleKeys {
		rules[k] = modes.Enforce
		if m, ok := ms["rule:"+k]; ok {
			rules[k] = m.Mode
		}
	}
	ports := map[string]store.ModeRow{}
	for k, m := range ms {
		if p, ok := strings.CutPrefix(k, "port:"); ok {
			ports[p] = m
		}
	}
	writeJSON(w, 200, map[string]any{"all": all, "rules": rules, "ports": ports})
}

// putMode sets one switch: {"scope": "all" | "rule:<rule>" | "port:<port>/<proto>", "mode": "off" | "watch" | "enforce"}.
func (s *Server) putMode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Scope string `json:"scope"`
		Mode  string `json:"mode"`
	}
	if !decode(w, r, &in) {
		return
	}
	bad := func(err error) {
		writeErr(w, 400, err.Error())
	}
	fail := func(err error) { // 400 for a wrong request, 500 otherwise
		var bm store.BadModeError
		if errors.As(err, &bm) {
			bad(err)
			return
		}
		writeErr(w, 500, err.Error())
	}
	// from Watch to Enforce: who was listed meanwhile is banned before the answer
	answer := func() {
		banned, warning := 0, ""
		if in.Mode == modes.Enforce {
			banned, warning = s.runRules(r)
		}
		s.kick()
		writeJSON(w, 200, map[string]any{"ok": true, "banned": banned, "warning": warning})
	}
	switch {
	case in.Scope == modes.All:
		if !modes.Valid(in.Mode) {
			bad(fmt.Errorf("%q is not off, watch or enforce", in.Mode))
			return
		}
		s.setMu.Lock()
		defer s.setMu.Unlock()
		wasOff := s.eng.Off()
		if in.Mode != modes.Off { // before it is on again: from Off to Watch nothing may ban in between
			if err := s.st.SetMode(modes.All, in.Mode, now()); err != nil {
				fail(err)
				return
			}
		}
		if in.Mode == modes.Off || wasOff {
			if err := s.eng.SetOff(r.Context(), in.Mode == modes.Off); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
		answer()
	case strings.HasPrefix(in.Scope, "rule:"):
		s.setMu.Lock()
		defer s.setMu.Unlock()
		if err := s.st.SetMode(in.Scope, in.Mode, now()); err != nil {
			fail(err)
			return
		}
		answer()
	case strings.HasPrefix(in.Scope, "port:"):
		s.eng.Lock()
		err := s.st.SetMode(in.Scope, in.Mode, now())
		s.eng.Unlock()
		if err != nil {
			fail(err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
	default:
		bad(fmt.Errorf("%q is not a scope: all, rule:<rule> or port:<port>/<proto>", in.Scope))
	}
}
