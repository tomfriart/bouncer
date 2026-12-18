package web

import (
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"bouncer/engine"
	"bouncer/event"
	"bouncer/services"
	"bouncer/store"
)

type offService struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Ports    []string `json:"ports"`
	OffSince int64    `json:"offSince"`
}

type offBan struct {
	engine.OffHit
	Country string `json:"country"`
}

type wouldBlock struct {
	IP       string   `json:"ip"`
	Country  string   `json:"country"`
	By       []string `json:"by"`       // its ban, a blocklist's name, country blocking
	Services []string `json:"services"` // where it got through
	Count    int      `json:"count"`    // connections logged (at most 6 a minute)
	Last     int64    `json:"last"`
}

// offDay: how far back the page lists what got through
const offDay = 86400

// offReport: the services with bouncer off, what their traffic would have
// banned, and who got through to them that a ban, a blocklist or country
// blocking would have stopped (the last day).
func (s *Server) offReport(w http.ResponseWriter, r *http.Request) {
	res, _ := s.eng.Services()
	out := map[string]any{"logging": s.eng.OffLogGroup > 0}
	svcs := []offService{}
	for _, sv := range res.Services {
		if !sv.Bouncer {
			svcs = append(svcs, offService{sv.ID, sv.Name, portStrings(append(append([]services.Port{}, sv.Ports...), sv.Gone...)), sv.OffSince})
		}
	}
	out["services"] = svcs
	bans := []offBan{}
	for _, h := range s.eng.OffHits() {
		bans = append(bans, offBan{h, s.geo.Country(h.Network)})
	}
	out["wouldBan"] = bans

	evs, err := s.st.Events(store.EventQuery{Since: now() - offDay, Kind: event.WouldBlock, Limit: 50000, NoRaw: true})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	lists := map[string]string{}
	if bl, err := s.st.Blocklists(); err == nil {
		for _, b := range bl {
			lists["l"+strconv.FormatInt(b.ID, 10)] = b.Name
		}
	}
	byIP := map[string]*wouldBlock{}
	for _, ev := range evs {
		wb := byIP[ev.IP]
		if wb == nil {
			wb = &wouldBlock{IP: ev.IP, Country: s.geo.Country(ev.IP), By: []string{}, Services: []string{}}
			byIP[ev.IP] = wb
		}
		wb.Count++
		wb.Last = max(wb.Last, ev.Time)
		what, port, _ := strings.Cut(ev.Detail, " ")
		by := map[string]string{"ban": "its ban", "country": "country blocking"}[what]
		if by == "" {
			by = lists[what]
		}
		if by == "" {
			by = "a blocklist that is gone"
		}
		if !slices.Contains(wb.By, by) {
			wb.By = append(wb.By, by)
		}
		if proto, n, ok := strings.Cut(port, "/"); ok {
			if p, err := strconv.ParseUint(n, 10, 16); err == nil {
				if name := res.ServiceName(proto, uint16(p)); name != "" && !slices.Contains(wb.Services, name) {
					wb.Services = append(wb.Services, name)
				}
			}
		}
	}
	list := make([]wouldBlock, 0, len(byIP))
	for _, wb := range byIP {
		// the ban first, then blocklists, then country blocking
		rank := func(s string) int {
			switch s {
			case "its ban":
				return 0
			case "country blocking":
				return 2
			}
			return 1
		}
		sort.SliceStable(wb.By, func(i, j int) bool {
			if rank(wb.By[i]) != rank(wb.By[j]) {
				return rank(wb.By[i]) < rank(wb.By[j])
			}
			return wb.By[i] < wb.By[j]
		})
		list = append(list, *wb)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Last != list[j].Last {
			return list[i].Last > list[j].Last
		}
		return list[i].IP < list[j].IP
	})
	out["wouldBlock"] = list
	writeJSON(w, 200, out)
}
