package web

import (
	"bouncer/alerts"
	"bouncer/ctlog"
	"bouncer/update"
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"bouncer/blocklist"
	"bouncer/cloudflare"
	"bouncer/firewall"
	"bouncer/notify"
	"bouncer/readers"
	"bouncer/spf"
)

// Extras are the optional parts: the blocklists and the NFLOG reader's drop count.
type Extras struct {
	Blocklists     *blocklist.Manager
	NFLogDropped   func() uint64      // firewall log messages lost because bouncer fell behind
	TraefikNoAgent func() bool        // Traefik logs lines but never a User-Agent
	TraefikNoSite  func() bool        // Traefik's log leaves out which site a request was for
	Client         *http.Client       // for test alerts
	Cloudflare     *cloudflare.List   // Cloudflare's networks, which may be allowed
	Resources      *readers.Resources // the names of Pangolin's resources, for its log
	MailProviders  *spf.Providers     // mail providers whose networks may be allowed
	Sync           bool               // run background work before answering (tests)
	Logs           []LogFile          // the logs bouncer reads, for the Logs tab
	CTLog          *ctlog.Client      // the certificate logs, for trap suggestions; nil: crt.sh
	CrowdSec       *readers.CrowdSec  // nil: bouncer doesn't read CrowdSec
	Update         *update.Checker    // the daily check for a newer release; nil: none
}

// background runs work that may take a while (fetching lists) after the answer.
func (s *Server) background(f func(ctx context.Context)) {
	if s.x.Sync {
		f(context.Background())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		f(ctx)
	}()
}

// refreshLists fetches what needs fetching and writes the table again.
func (s *Server) refreshLists(force bool) {
	s.background(func(ctx context.Context) {
		if err := s.x.Blocklists.Refresh(ctx, force); err != nil && s.x.Blocklists.Log != nil {
			s.x.Blocklists.Log.Warn("blocklists", "err", err)
		}
		s.kick()
	})
}

func (s *Server) listBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	ls, err := s.st.Blocklists()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if c, err := s.eng.Table.Counters(); err == nil {
		for name, n := range c {
			if id, ok := firewall.ListID(name); ok {
				for i := range ls {
					if ls[i].ID == id {
						ls[i].Dropped += n
					}
				}
			}
		}
	}
	for i := range ls {
		ls[i].URL = strings.TrimSpace(ls[i].URL)
	}
	fwErr, _ := s.eng.Table.LastError()
	writeJSON(w, 200, map[string]any{"lists": ls, "firewall": map[string]any{"entries": s.eng.ListCount(), "error": fwErr, "applied": s.eng.Table.Applied()}})
}

func (s *Server) addBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	var req struct{ Name, URL string }
	if !decode(w, r, &req) {
		return
	}
	req.Name, req.URL = strings.TrimSpace(req.Name), strings.TrimSpace(req.URL)
	u, err := url.Parse(req.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		writeErr(w, 400, "the list address must be an http or https URL")
		return
	}
	if req.Name == "" {
		req.Name = u.Host
	}
	if len(req.Name) > 80 {
		writeErr(w, 400, "the name is too long")
		return
	}
	id, err := s.st.AddBlocklist(req.Name, req.URL)
	if err != nil {
		writeErr(w, 409, "that list is already added")
		return
	}
	s.refreshLists(false)
	writeJSON(w, 201, map[string]any{"id": id})
}

func (s *Server) switchBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	var req struct {
		ID int64
		On bool
	}
	if !decode(w, r, &req) {
		return
	}
	if b, _ := s.st.Blocklist(req.ID); b == nil {
		writeErr(w, 404, "no such list")
		return
	}
	if err := s.st.SetBlocklistOn(req.ID, req.On); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// a list switched on for the first time is fetched; otherwise the stored copy is used
	s.refreshLists(false)
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) delBlocklist(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	b, _ := s.st.Blocklist(id)
	if b == nil {
		writeErr(w, 404, "no such list")
		return
	}
	if b.Builtin {
		writeErr(w, 400, "built-in lists can be switched off, not removed")
		return
	}
	if err := s.st.DeleteBlocklist(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.kick()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) refreshBlocklists(w http.ResponseWriter, r *http.Request) {
	if s.x.Blocklists == nil {
		writeErr(w, 404, "blocklists are not available")
		return
	}
	s.refreshLists(true)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// The alert channels are write-only: the page learns whether each is set, never
// the URL or token (an ntfy topic or a Discord webhook URL is itself a secret).
func (s *Server) getNotify(w http.ResponseWriter, r *http.Request) {
	c := notify.Load(s.st)
	host := ""
	if u, err := url.Parse(c.NtfyURL); err == nil {
		host = u.Host
	}
	writeJSON(w, 200, map[string]any{"ntfy": c.NtfyURL != "", "ntfyHost": host, "ntfyToken": c.NtfyToken != "", "discord": c.DiscordURL != ""})
}

func (s *Server) putNotify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NtfyURL    *string `json:"ntfyURL"`
		NtfyToken  *string `json:"ntfyToken"`
		DiscordURL *string `json:"discordURL"`
	}
	if !decode(w, r, &req) {
		return
	}
	c := notify.Load(s.st)
	for _, f := range []struct {
		in  *string
		out *string
	}{{req.NtfyURL, &c.NtfyURL}, {req.NtfyToken, &c.NtfyToken}, {req.DiscordURL, &c.DiscordURL}} {
		if f.in != nil {
			*f.out = strings.TrimSpace(*f.in)
		}
	}
	if c.NtfyURL == "" {
		c.NtfyToken = ""
	}
	if err := c.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := notify.Save(s.st, c); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.getNotify(w, r)
}

func (s *Server) testNotify(w http.ResponseWriter, r *http.Request) {
	s.sendTo(w, r, func() notify.Message {
		return notify.Message{Title: "bouncer test alert", Text: "Alerts from bouncer arrive here."}
	})
}

// summaryNow sends the summary of the last 24 hours to one channel, now.
func (s *Server) summaryNow(w http.ResponseWriter, r *http.Request) {
	s.sendTo(w, r, func() notify.Message {
		title, text := alerts.FormatSummary(s.eng.SummaryNow())
		if title == "" {
			title, text = "bouncer: no new bans · nothing to look at", "Nothing happened in the last 24 hours."
		}
		return notify.Message{Title: title, Text: text}
	})
}

// sendTo sends one message to the channel the request names.
func (s *Server) sendTo(w http.ResponseWriter, r *http.Request, msg func() notify.Message) {
	var req struct{ Channel string }
	if !decode(w, r, &req) {
		return
	}
	one, ok := notify.Split(notify.Load(s.st))[req.Channel]
	if !ok || !one.Configured() {
		writeErr(w, 400, "save an address for "+req.Channel+" first")
		return
	}
	cl := s.x.Client
	if cl == nil {
		cl = &http.Client{Timeout: 20 * time.Second}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := notify.Send(ctx, cl, one, msg()); err != nil {
		writeErr(w, notAnswered, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
