package web

import (
	"context"
	"net/http"
	"strings"

	"bouncer/geo"
	"bouncer/services"
	"bouncer/spf"
)

func (s *Server) apiInfo(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"version": s.info.Version, "api": 1})
}

func portStrings(ps []services.Port) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func (s *Server) listServices(w http.ResponseWriter, r *http.Request) {
	res, msg := s.eng.Services()
	list := res.Services
	if list == nil {
		list = []services.Service{}
	}
	writeJSON(w, 200, map[string]any{"services": list, "new": portStrings(res.New), "error": msg, "read": s.eng.Read()})
}

type serviceIn struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Ports   *string `json:"ports"`
	Country bool    `json:"country"`
	Lists   bool    `json:"lists"`
	Bouncer *bool   `json:"bouncer"` // nil: unchanged
}

// setBouncer turns bouncer off or on for a service's ports. Turning it on
// records when: the traffic from while it was off never leads to a ban.
func (s *Server) setBouncer(ports []services.Port, on *bool) error {
	if on == nil {
		return nil
	}
	offs, err := s.st.PortOff()
	if err != nil {
		return err
	}
	t := now()
	for _, p := range ports {
		o := offs[p.String()]
		switch {
		case !*on && !o.Off:
			o.Off, o.Since = true, t
		case *on && o.Off:
			o.Off, o.OnSince, o.Silent = false, t, false
		}
		offs[p.String()] = o
	}
	return s.st.SavePortOff(offs)
}

// sameSwitch gives the ports a service gets the mode it is in: Off when one of
// its ports is, then Watch, as the page shows it. A port with a switch of its
// own keeps that.
func (s *Server) sameSwitch(old, ports []services.Port) error {
	offs, err := s.st.PortOff()
	if err != nil {
		return err
	}
	var is services.Off
	for _, p := range old {
		o := offs[p.String()]
		is.Off, is.Silent, is.Since = is.Off || o.Off, is.Silent || o.Silent, max(is.Since, o.Since)
	}
	if !is.Off {
		return nil
	}
	for _, p := range ports {
		if _, has := offs[p.String()]; !has {
			offs[p.String()] = is
		}
	}
	return s.st.SavePortOff(offs)
}

func checkService(in serviceIn) ([]services.Port, string) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 {
		return nil, "give the service a name (at most 100 characters)"
	}
	if in.Ports == nil {
		return nil, "give the service at least one port, like 25/tcp"
	}
	ps, err := services.ParsePorts(*in.Ports)
	if err != nil {
		return nil, err.Error()
	}
	if len(ps) == 0 {
		return nil, "give the service at least one port, like 25/tcp"
	}
	if len(ps) > 200 {
		return nil, "at most 200 ports or ranges in one service"
	}
	return ps, ""
}

func (s *Server) addService(w http.ResponseWriter, r *http.Request) {
	var in serviceIn
	if !decode(w, r, &in) {
		return
	}
	ps, msg := checkService(in)
	if msg != "" {
		writeErr(w, 400, msg)
		return
	}
	sv := services.Service{Name: strings.TrimSpace(in.Name), Ports: ps, Country: in.Country, Lists: in.Lists}
	s.eng.Lock()
	err := s.st.PutService(&sv)
	if err == nil {
		err = s.setBouncer(ps, in.Bouncer)
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"service": sv, "warning": s.reconcile(r)})
}

// editService changes a service added by hand, or the name and switches of a
// found one (kept per port, so they survive a new forward destination).
func (s *Server) editService(w http.ResponseWriter, r *http.Request) {
	var in serviceIn
	if !decode(w, r, &in) {
		return
	}
	s.eng.Lock()
	code, msg := s.applyServiceEdit(in)
	s.eng.Unlock()
	if code != 200 {
		writeErr(w, code, msg)
		return
	}
	writeJSON(w, 200, map[string]any{"warning": s.reconcile(r)})
}

func (s *Server) applyServiceEdit(in serviceIn) (int, string) {
	if strings.HasPrefix(in.ID, "manual:") {
		manual, err := s.st.ManualServices()
		if err != nil {
			return 500, err.Error()
		}
		for _, m := range manual {
			if m.ID != in.ID {
				continue
			}
			if in.Ports == nil {
				p := strings.Join(portStrings(m.Ports), ",")
				in.Ports = &p
			}
			ps, msg := checkService(in)
			if msg != "" {
				return 400, msg
			}
			old := m.Ports
			if in.Bouncer == nil { // its new ports take the switch it has
				if err := s.sameSwitch(old, ps); err != nil {
					return 500, err.Error()
				}
			}
			m.Name, m.Ports, m.Country, m.Lists = strings.TrimSpace(in.Name), ps, in.Country, in.Lists
			if err := s.st.PutService(&m); err != nil {
				return 500, err.Error()
			}
			if err := s.forgetOff(old); err != nil {
				return 500, err.Error()
			}
			if err := s.setBouncer(ps, in.Bouncer); err != nil {
				return 500, err.Error()
			}
			return 200, ""
		}
		return 404, "no such service"
	}
	res, _ := s.eng.Services()
	for _, sv := range res.Services {
		if sv.ID != in.ID || sv.Source == "manual" {
			continue
		}
		name := strings.TrimSpace(in.Name)
		if len(name) > 100 {
			return 400, "the name can have at most 100 characters"
		}
		prefs, err := s.st.PortPrefs()
		if err != nil {
			return 500, err.Error()
		}
		all := append(append([]services.Port{}, sv.Ports...), sv.Gone...)
		for _, p := range all {
			prefs[p.String()] = services.Pref{Country: in.Country, Lists: in.Lists, Answered: true, Name: name}
		}
		if err := s.st.SavePortPrefs(prefs); err != nil {
			return 500, err.Error()
		}
		if err := s.setBouncer(all, in.Bouncer); err != nil {
			return 500, err.Error()
		}
		return 200, ""
	}
	return 404, "no such service"
}

func (s *Server) delService(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if !strings.HasPrefix(id, "manual:") {
		writeErr(w, 400, "found services can't be removed; remove the forward instead")
		return
	}
	s.eng.Lock()
	var old []services.Port
	if manual, err := s.st.ManualServices(); err == nil {
		for _, m := range manual {
			if m.ID == id {
				old = m.Ports
			}
		}
	}
	err := s.st.DeleteService(id)
	if err == nil {
		err = s.forgetOff(old)
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"warning": s.reconcile(r)})
}

// answerPorts records the owner's answer to "new forwarded ports: exempt them
// from country blocking?".
func (s *Server) answerPorts(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ports  []string `json:"ports"`
		Exempt bool     `json:"exempt"`
	}
	if !decode(w, r, &in) {
		return
	}
	ps, err := services.ParsePorts(strings.Join(in.Ports, ","))
	if err != nil || len(ps) == 0 {
		writeErr(w, 400, "name the ports, like 25/tcp")
		return
	}
	s.eng.Lock()
	prefs, err := s.st.PortPrefs()
	if err == nil {
		for _, p := range ps {
			pf, ok := prefs[p.String()]
			if !ok {
				pf = services.Pref{Country: true, Lists: true}
			}
			pf.Country, pf.Answered = !in.Exempt, true
			prefs[p.String()] = pf
		}
		err = s.st.SavePortPrefs(prefs)
	}
	s.eng.Unlock()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"warning": s.reconcile(r)})
}

func (s *Server) countries(w http.ResponseWriter, r *http.Request) {
	list := []geo.Country{}
	if s.geo != nil {
		list = append(list, s.geo.Countries()...)
	}
	writeJSON(w, 200, list)
}

// power turns bouncer off (its firewall table is deleted and stays gone) or on.
func (s *Server) power(w http.ResponseWriter, r *http.Request) {
	var in struct {
		On *bool `json:"on"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.On == nil {
		writeErr(w, 400, `send {"on": true} or {"on": false}`)
		return
	}
	if err := s.eng.SetOff(r.Context(), !*in.On); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"off": s.eng.Off()})
}

// listMail: the mail providers, and whether their networks are allowed now
// (only while this server receives mail: 25/tcp is a service).
func (s *Server) listMail(w http.ResponseWriter, r *http.Request) {
	list := []spf.Status{}
	if s.x.MailProviders != nil {
		list = s.x.MailProviders.Status()
	}
	writeJSON(w, 200, map[string]any{"active": s.eng.MailActive(), "providers": list})
}

func (s *Server) switchMail(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
		On bool   `json:"on"`
	}
	if !decode(w, r, &in) {
		return
	}
	if s.x.MailProviders == nil {
		writeErr(w, 500, "mail providers aren't available")
		return
	}
	if err := s.x.MailProviders.Set(in.ID, in.On); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.background(func(ctx context.Context) {
		s.x.MailProviders.Refresh(ctx, false)
		s.eng.Rewrite()
		s.kick()
	})
	writeJSON(w, 200, map[string]any{"ok": true, "warning": s.reconcile(r)})
}

func (s *Server) refreshMail(w http.ResponseWriter, r *http.Request) {
	if s.x.MailProviders == nil {
		writeErr(w, 500, "mail providers aren't available")
		return
	}
	s.background(func(ctx context.Context) {
		s.x.MailProviders.Refresh(ctx, true)
		s.eng.Rewrite()
		s.kick()
	})
	writeJSON(w, 200, map[string]any{"ok": true})
}

// forgetOff drops the off switch of ports no service has any more, so the
// next service on such a port starts with bouncer on.
func (s *Server) forgetOff(old []services.Port) error {
	offs, err := s.st.PortOff()
	if err != nil || len(offs) == 0 {
		return err
	}
	kept := map[string]bool{}
	manual, err := s.st.ManualServices()
	if err != nil {
		return err
	}
	for _, m := range manual {
		for _, p := range m.Ports {
			kept[p.String()] = true
		}
	}
	res, _ := s.eng.Services()
	for _, sv := range res.Services {
		if sv.Source == "manual" {
			continue // the store's list above is the current one
		}
		for _, p := range append(append([]services.Port{}, sv.Ports...), sv.Gone...) {
			kept[p.String()] = true
		}
	}
	changed := false
	for _, p := range old {
		if k := p.String(); !kept[k] {
			if _, ok := offs[k]; ok {
				delete(offs, k)
				changed = true
			}
		}
	}
	if !changed {
		return nil
	}
	return s.st.SavePortOff(offs)
}
