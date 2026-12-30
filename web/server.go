// Package web serves bouncer's page and JSON API through the tunnel.
package web

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"bouncer/engine"
	"bouncer/geo"
	"bouncer/store"
)

//go:embed static
var static embed.FS

// Info is shown on the page.
type Info struct {
	Version string
}

type Server struct {
	info  Info
	x     Extras
	st    *store.Store
	eng   *engine.Engine
	geo   *geo.DB
	allow []netip.Prefix
	hosts map[string]bool
	token string // API token; "": none

	csec  crowdsecCache
	setMu sync.Mutex // one settings change at a time: each reads, changes and writes them all
}

// allowNets are the client networks that may use the page; hosts are the Host
// header values it may be opened with (DNS rebinding guard); token lets scripts
// change things without the page (sent as "Authorization: Bearer <token>").
func NewServer(info Info, x Extras, st *store.Store, eng *engine.Engine, g *geo.DB, allowNets []netip.Prefix, hosts []string, token string) http.Handler {
	s := &Server{info: info, x: x, st: st, eng: eng, geo: g, allow: allowNets, hosts: map[string]bool{}, token: token}
	for _, h := range hosts {
		s.hosts[strings.ToLower(strings.TrimSpace(h))] = true
	}
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET /", http.FileServerFS(sub))
	for _, p := range []string{"/new", "/old"} { // the page was at /new/ in 0.25 and 0.26, the one before it at /old/ in 0.27
		mux.Handle("GET "+p, http.RedirectHandler("/", http.StatusMovedPermanently))
		mux.Handle("GET "+p+"/", http.RedirectHandler("/", http.StatusMovedPermanently))
	}
	mux.HandleFunc("GET /api/v1/summary", s.summary)
	mux.HandleFunc("GET /api/v1/health", s.health)
	mux.HandleFunc("GET /api/v1/off", s.offReport)
	mux.HandleFunc("GET /api/v1/prefs", s.getPrefs)
	mux.HandleFunc("PUT /api/v1/prefs", s.putPrefs)
	mux.HandleFunc("GET /api/v1/logs", s.listLogs)
	mux.HandleFunc("GET /api/v1/logs/lines", s.logLines)
	mux.HandleFunc("GET /api/v1/stats", s.stats)
	mux.HandleFunc("GET /api/v1/bans", s.listBans)
	mux.HandleFunc("GET /api/v1/bans/detail", s.banDetail)
	mux.HandleFunc("GET /api/v1/address", s.address)
	mux.HandleFunc("GET /api/v1/crowdsec/blocks", s.crowdsecBlocks)
	mux.HandleFunc("DELETE /api/v1/crowdsec/blocks", s.crowdsecLift)
	mux.HandleFunc("PUT /api/v1/address/note", s.putAddressNote)
	mux.HandleFunc("POST /api/v1/bans", s.addBan)
	mux.HandleFunc("PUT /api/v1/bans", s.editBan)
	mux.HandleFunc("DELETE /api/v1/bans", s.unban)
	mux.HandleFunc("POST /api/v1/bans/unban", s.unbanMany)
	mux.HandleFunc("GET /api/v1/review", s.review)
	mux.HandleFunc("POST /api/v1/review", s.decideReview)
	mux.HandleFunc("POST /api/v1/bans/wrong", s.wrongBan)
	mux.HandleFunc("DELETE /api/v1/people", s.unmarkPerson)
	mux.HandleFunc("GET /api/v1/bans/export", s.exportBans)
	mux.HandleFunc("POST /api/v1/bans/import", s.importBans)
	mux.HandleFunc("GET /api/v1/suggestions", s.suggestions)
	mux.HandleFunc("POST /api/v1/suggestions", s.actOnSuggestion)
	mux.HandleFunc("GET /api/v1/learned", s.learned)
	mux.HandleFunc("POST /api/v1/learned", s.undoLearned)
	mux.HandleFunc("GET /api/v1/allow", s.listAllow)
	mux.HandleFunc("GET /api/v1/neverban", s.neverBan)
	mux.HandleFunc("GET /api/v1/modes", s.listModes)
	mux.HandleFunc("PUT /api/v1/modes", s.putMode)
	mux.HandleFunc("POST /api/v1/allow", s.addAllow)
	mux.HandleFunc("DELETE /api/v1/allow", s.delAllow)
	mux.HandleFunc("GET /api/v1/settings", s.getSettings)
	mux.HandleFunc("GET /api/v1/settings/defaults", s.settingsDefaults)
	mux.HandleFunc("GET /api/v1/settings/levels", s.getLevels)
	mux.HandleFunc("PUT /api/v1/settings/levels", s.putLevels)
	mux.HandleFunc("PUT /api/v1/settings", s.putSettings)
	mux.HandleFunc("GET /api/v1/activity", s.activity)
	mux.HandleFunc("GET /api/v1/pending", s.pending)
	mux.HandleFunc("POST /api/v1/pending/dismiss", s.dismissProtected)
	mux.HandleFunc("GET /api/v1/blocklists", s.listBlocklists)
	mux.HandleFunc("POST /api/v1/blocklists", s.addBlocklist)
	mux.HandleFunc("PUT /api/v1/blocklists", s.switchBlocklist)
	mux.HandleFunc("DELETE /api/v1/blocklists", s.delBlocklist)
	mux.HandleFunc("POST /api/v1/blocklists/refresh", s.refreshBlocklists)
	mux.HandleFunc("GET /api/v1/notify", s.getNotify)
	mux.HandleFunc("PUT /api/v1/notify", s.putNotify)
	mux.HandleFunc("POST /api/v1/notify/test", s.testNotify)
	mux.HandleFunc("POST /api/v1/notify/summary", s.summaryNow)
	mux.HandleFunc("POST /api/v1/traps/suggest", s.trapSuggest)
	mux.HandleFunc("GET /api/v1/info", s.apiInfo)
	mux.HandleFunc("GET /api/v1/services", s.listServices)
	mux.HandleFunc("POST /api/v1/services", s.addService)
	mux.HandleFunc("PUT /api/v1/services", s.editService)
	mux.HandleFunc("DELETE /api/v1/services", s.delService)
	mux.HandleFunc("POST /api/v1/services/answer", s.answerPorts)
	mux.HandleFunc("GET /api/v1/countries", s.countries)
	mux.HandleFunc("POST /api/v1/power", s.power)
	mux.HandleFunc("GET /api/v1/cloudflare", s.showCloudflare)
	mux.HandleFunc("PUT /api/v1/cloudflare", s.switchCloudflare)
	mux.HandleFunc("GET /api/v1/mailproviders", s.listMail)
	mux.HandleFunc("PUT /api/v1/mailproviders", s.switchMail)
	mux.HandleFunc("POST /api/v1/mailproviders/refresh", s.refreshMail)
	return s.guard(mux)
}

func (s *Server) allowed(a netip.Addr) bool {
	for _, p := range s.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// guard admits only clients inside the allowed subnets, judged by the TCP peer
// address, and refuses state changes that do not come from this page.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !s.allowed(ap.Addr().Unmap()) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !s.hostAllowed(r.Host) {
			http.Error(w, "unknown host name; add it to ALLOWED_HOSTS", http.StatusForbidden)
			return
		}
		if h := r.Header.Get("Authorization"); h != "" {
			// a script: the token replaces the page check; a wrong one never falls back to it
			if s.token == "" || subtle.ConstantTimeCompare([]byte(h), []byte("Bearer "+s.token)) != 1 {
				writeErr(w, http.StatusUnauthorized, "wrong or missing API token")
				return
			}
		} else if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			writeErr(w, http.StatusForbidden, "request did not come from the bouncer page")
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func sameOrigin(r *http.Request) bool {
	src := r.Header.Get("Origin")
	if src == "" {
		src = r.Header.Get("Referer")
	}
	if src == "" {
		return false
	}
	u, err := url.Parse(src)
	return err == nil && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// hostAllowed accepts the configured names and any IP literal: DNS rebinding
// needs a host name, so an address typed as an IP is safe.
func (s *Server) hostAllowed(host string) bool {
	host = strings.ToLower(host)
	if s.hosts[host] {
		return true
	}
	if ap, err := netip.ParseAddrPort(host); err == nil && ap.Addr().IsValid() {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}
