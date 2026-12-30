// bouncer reads a VPS's logs and bans repeat attackers in its own nftables
// table. See README.md.
package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"

	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"bouncer/alerts"
	"bouncer/blocklist"
	"bouncer/checks"
	"bouncer/cloudflare"
	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/geo"
	"bouncer/home"
	"bouncer/notify"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/spf"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/update"
	"bouncer/web"
)

// version is set at build time (-ldflags "-X main.version=1.2.3").
var version = "dev"

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func list(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// apiToken reads API_TOKEN_FILE (it wins when set) or API_TOKEN; "" means no token.
func apiToken(getenv func(string) string) (string, error) {
	if p := strings.TrimSpace(getenv("API_TOKEN_FILE")); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("API_TOKEN_FILE: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return strings.TrimSpace(getenv("API_TOKEN")), nil
}

// seedOpenPorts turns OPEN_PORTS (0.1's list of open ports) into one service
// added by hand, once per database: removing it on the page keeps it removed.
func seedOpenPorts(st *store.Store, value string) error {
	ports, err := services.ParsePorts(value)
	if err != nil {
		return fmt.Errorf("OPEN_PORTS: %w", err)
	}
	if done, _ := st.Get("seeded:open_ports"); done != "" || len(ports) == 0 {
		return nil
	}
	sv := services.Service{Name: "From OPEN_PORTS", Ports: ports, Country: true, Lists: true}
	if err := st.PutService(&sv); err != nil {
		return err
	}
	return st.Put("seeded:open_ports", "1")
}

// listening reads the host's listening sockets (bouncer runs in the host's
// network namespace).
func listening() ([]services.Port, error) {
	var files []io.Reader
	for _, n := range []string{"tcp", "tcp6", "udp", "udp6"} {
		f, err := os.Open("/proc/net/" + n)
		if err != nil {
			if n == "tcp" {
				return nil, err
			}
			files = append(files, nil)
			continue
		}
		defer f.Close()
		files = append(files, f)
	}
	return services.ParseProcNet(files[0], files[1], files[2], files[3]), nil
}

// learnSites reads the site names in the end of Traefik's log, so a new
// install knows the owner's sites before a Pangolin restart can make their
// visitors look like name guessers, and who is using a site before their odd
// 404 can look like a scan. request: what else to hand each request to, if set.
func learnSites(st *store.Store, path string, sites *engine.Sites, served *engine.Served, paths *engine.Paths, fields *readers.Fields, resources *readers.Resources, request func(readers.Request)) {
	s, err := st.Settings()
	if err != nil {
		return
	}
	lines, _, err := readers.LastLines(path, 100000, 8<<20)
	if err != nil {
		return
	}
	r := readers.WebRules{CatchAll: s.CatchAll, Ignore: s.WebIgnore, Routed: sites.Saw, Served: served.Saw, Answered: paths.Saw, Request: request, Fields: fields, Router: resources.Saw}
	caught := map[string]map[int64]bool{}
	r.Caught = func(host string, at int64) {
		if caught[host] == nil {
			caught[host] = map[int64]bool{}
		}
		caught[host][at] = true
	}
	for _, l := range lines {
		readers.ParseTraefik(l, r)
	}
	sites.Forget(st, caught) // a failure: they go at the next start, or after 30 days
}

// startProfiles makes Triage's profiles with what was saved of the last 24
// hours, and stores new logins and known apps as they are seen. fromLog takes
// the requests in the end of the log; nil when there was something saved: the
// reader goes on where it was, and those would count twice.
func startProfiles(st *store.Store, now int64) (p *triage.Profiles, fromLog func(readers.Request)) {
	p = triage.New()
	saved, _ := st.Profiles(now - triage.Window)
	fromLog = p.Saw
	for _, s := range saved {
		if p.Load(s) == nil {
			fromLog = nil
		}
	}
	signs, _ := st.Signs(now - triage.Window)
	for _, g := range signs {
		if k, err := netip.ParsePrefix(g.Network); err == nil {
			p.Restore(k, g.Sign, g.At)
		}
	}
	p.OnSign = func(k netip.Prefix, sign string, at int64) { st.SaveSign(k.String(), sign, at) }
	return p, fromLog
}

// crowdsec is the reader of CrowdSec's database, nil unless CROWDSEC is on.
func crowdsec() (*readers.CrowdSec, error) {
	switch v := strings.ToLower(env("CROWDSEC", "")); v {
	case "on", "true", "yes", "1":
		return &readers.CrowdSec{Path: env("CROWDSEC_DB", "/host/crowdsec/crowdsec.db"), API: env("CROWDSEC_API", "http://127.0.0.1:8080"),
			Login: env("CROWDSEC_LOGIN", "bouncer"), Password: env("CROWDSEC_PASSWORD", "")}, nil
	case "", "off", "false", "no", "0":
		return nil, nil
	default:
		return nil, fmt.Errorf("CROWDSEC is on or off, not %q", v)
	}
}

// globSource follows the newest file matching a pattern.
type globSource struct {
	pattern string
	tail    *readers.Tail
	inner   engine.Source
}

func (g *globSource) Name() string { return g.inner.Name() }
func (g *globSource) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	g.tail.Path = readers.NewestMatch(g.pattern)
	return g.inner.Poll(ctx, cursor)
}

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	listen := env("LISTEN", ":47233")
	allowNets, defNets, err := allowNets(os.Getenv)
	if err != nil {
		return err
	}
	if defNets {
		log.Warn("ALLOW_NET is not set: any client on a private network may use the page; set it to your tunnel's network")
	}
	var allowStr []string
	for _, p := range allowNets {
		allowStr = append(allowStr, p.String())
	}
	nets, hosts, err := detect.SplitProtect(list(os.Getenv("PROTECT")))
	if err != nil {
		return err
	}
	if err := detect.SetProtected(nets); err != nil {
		return err
	}
	token, err := apiToken(os.Getenv)
	if err != nil {
		return err
	}
	group := 0 // off: scans come from UFW's log; a group turns bouncer's own scan log on
	if g := env("NFLOG_GROUP", "0"); g != "" {
		if group, err = strconv.Atoi(g); err != nil || group < 0 || group > 65535 {
			return fmt.Errorf("NFLOG_GROUP: %q is not a group number (0 turns it off)", g)
		}
	}
	// what bouncer lets through to services it is off for, and a ban, a
	// blocklist or country blocking would have dropped, is logged to this
	// group (the scan log's when that is on)
	offGroup := group
	if group == 0 {
		g := env("OFF_LOG_GROUP", "4725")
		if offGroup, err = strconv.Atoi(g); err != nil || offGroup < 0 || offGroup > 65535 {
			return fmt.Errorf("OFF_LOG_GROUP: %q is not a group number (0 turns it off)", g)
		}
	}
	sshPort, webPort, err := logPorts(os.Getenv)
	if err != nil {
		return err
	}
	dataDir := env("DATA_DIR", "/data")

	st, err := store.Open(filepath.Join(dataDir, "bouncer.db"))
	if err != nil {
		return fmt.Errorf("opening the database: %w", err)
	}
	defer st.Close()
	if err := seedOpenPorts(st, os.Getenv("OPEN_PORTS")); err != nil {
		return err
	}
	g := geo.Open(dataDir, log)
	owners := geo.OpenOwners(dataDir, log)
	hosting := func(ip string) bool { return !geo.IsShared(ip) && geo.IsHosting(owners.Owner(ip)) }
	var eng *engine.Engine // set below; the readers call it
	bg := context.Background()
	now := func() int64 { return time.Now().Unix() }

	res := &home.Resolver{Names: hosts, KV: st, Now: now}
	detect.SetHome(res.Covers)

	client := &http.Client{Timeout: 60 * time.Second}
	ua := "bouncer/" + version + " (+https://github.com/tomfriart/bouncer)"
	al := &alerts.Alerter{KV: st, Now: now, Loc: time.Local, Hour: 8, Log: log,
		Channels: func() []alerts.Channel {
			var out []alerts.Channel
			for name, c := range notify.Split(notify.Load(st)) {
				if !c.Configured() {
					continue
				}
				out = append(out, alerts.Channel{Name: name, Send: func(ctx context.Context, title, text string, urgent bool) error {
					return notify.Send(ctx, client, c, notify.Message{Title: title, Text: text, Urgent: urgent})
				}})
			}
			return out
		}}

	// the readers; an empty path turns one off
	var sources []engine.Source
	var logs []web.LogFile // for the Logs tab
	if p := env("SSH_LOG", "/host/log/auth.log"); p != "" {
		logs = append(logs, web.LogFile{Name: "sshd", Path: p, Kind: kindOf(func(l string) (event.Event, bool) { return readers.ParseSSH(l, time.Now()) })})
		sources = append(sources, engine.FileSource("sshd", &readers.Tail{Path: p}, func(l string) (event.Event, bool) {
			if login, ok := readers.ParseSSHLogin(l, time.Now()); ok {
				go eng.SeenLogin(bg, login) // may send an alert: not while reading
				return event.Event{}, false
			}
			return readers.ParseSSH(l, time.Now())
		}))
	}
	// connections UFW blocked: scans
	if p := env("UFW_LOG", "/host/log/ufw.log"); p != "" {
		logs = append(logs, web.LogFile{Name: "ufw", Path: p, Kind: kindOf(func(l string) (event.Event, bool) { return readers.ParseUFW(l, time.Now()) })})
		sources = append(sources, engine.FileSource("ufw", &readers.Tail{Path: p}, func(l string) (event.Event, bool) {
			return readers.ParseUFW(l, time.Now())
		}))
	}
	var traefikLines, traefikAgents atomic.Int64
	fields := &readers.Fields{} // whether Traefik's log says which site a request was for
	// the owner's site names: Traefik's routed requests (see engine.Sites)
	sites := &engine.Sites{Now: now}
	served := &engine.Served{Now: now}
	paths := &engine.Paths{}
	resources := &readers.Resources{KV: st} // the names of Pangolin's resources
	if err := resources.Load(); err != nil {
		log.Warn("read the names of Pangolin's resources", "err", err)
	}
	profiles, fromLog := startProfiles(st, time.Now().Unix()) // what each address did lately: Triage tells people from bots by it
	if err := sites.Load(st); err != nil {
		log.Warn("read site names", "err", err)
	}
	if err := served.LoadDays(st); err != nil {
		log.Warn("read regular visitors", "err", err)
	}
	if err := paths.Load(st, time.Now().Unix()); err != nil {
		log.Warn("read the sites that answer anything", "err", err)
	}
	if p := env("TRAEFIK_LOG", "/host/traefik/access.log"); p != "" {
		learnSites(st, p, sites, served, paths, fields, resources, fromLog)
		rules := &webRules{st: st}
		logs = append(logs, web.LogFile{Name: "traefik", Path: p, Kind: kindOf(func(l string) (event.Event, bool) {
			r := rules.get() // without Routed: the page's view teaches no site or resource names
			r.Fields = fields.View()
			return readers.ParseTraefik(l, r)
		})})
		sources = append(sources, engine.FileSource("traefik", &readers.Tail{Path: p}, func(l string) (event.Event, bool) {
			if traefikLines.Add(1); strings.Contains(l, `"request_User-Agent"`) {
				traefikAgents.Add(1)
			}
			r := rules.get()
			r.Routed, r.Fields, r.Router = sites.Saw, fields, resources.Saw
			r.Served, r.Answered, r.Request = served.Saw, paths.Saw, profiles.Saw
			return readers.ParseTraefik(l, r)
		}))
	}
	if p := env("PANGOLIN_LOG", "/host/pangolin/pangolin.log"); p != "" {
		logs = append(logs, web.LogFile{Name: "pangolin", Path: p, Kind: kindOf(func(l string) (event.Event, bool) { return readers.ParsePangolin(l, time.Now()) })})
		t := &readers.Tail{Path: p}
		sources = append(sources, &globSource{pattern: p, tail: t, inner: engine.FileSource("pangolin", t, func(l string) (event.Event, bool) {
			return readers.ParsePangolin(l, time.Now())
		})})
	}
	cs, err := crowdsec()
	if err != nil {
		return err
	}
	if cs != nil { // of its alerts only its web firewall's blocks count
		logs = append(logs, web.LogFile{Name: cs.Name(), Path: cs.Path, Read: cs})
		sources = append(sources, cs)
	}
	var nfl *readers.NFLog
	if group > 0 {
		nfl = &readers.NFLog{Group: uint16(group), Log: log}
		sources = append(sources, engine.NFLogSource(nfl))
	}
	for _, s := range sources {
		log.Info("reader", "name", s.Name())
	}

	bl := &blocklist.Manager{St: st, Client: client, UA: ua, Now: now, Log: log}
	eng = &engine.Engine{St: st, Sources: sources, Home: res, Alerts: al, Lists: bl.Lists,
		LogGroup: uint16(group), Log: log, Now: now, Listening: listening, Countries: g.Networks, Country: g.Country, Owner: owners.Owner, Hosting: hosting, Shared: geo.IsShared,
		EnvProtectHosts: hosts, PageURL: pageURL(listen), Sites: sites, Served: served, Paths: paths, Triage: profiles,
		CrowdSec: cs, SourcePorts: sourcePorts(sshPort, webPort), OffLogGroup: uint16(offGroup)}
	if group == 0 && offGroup > 0 { // its own reader
		eng.OffLog = &readers.NFLog{Group: uint16(offGroup), Log: log}
	}
	nft := firewall.NFT{Bin: env("NFT_BIN", "nft")}
	eng.Table = &firewall.Table{R: nft, Log: log, OnReset: eng.SaveDropped, OnResetHits: eng.SaveBanHits, OnResetTries: eng.SaveTries}
	if eng.Checks, err = buildChecks(os.Getenv, listening, nft); err != nil {
		return err
	}
	// mail providers' sending networks (allowed only while 25/tcp is a service)
	mail := &spf.Providers{KV: st, Lookup: spf.SystemLookup, Now: now}
	eng.Mail = mail
	cf := &cloudflare.List{KV: st, Client: client, Now: now}
	eng.Cloudflare = cf

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if s, err := st.Settings(); err == nil {
		// the page's protected addresses and names, and the first home lookup:
		// before the first table, which must hold them in its allow set
		if err := eng.SettingsChanged(ctx, s); err != nil {
			log.Warn("protected entries from the page", "err", err)
			res.Refresh(ctx)
		}
	} else {
		res.Refresh(ctx)
	}
	go every(ctx, 5*time.Minute, 5*time.Minute, func() { res.Refresh(ctx) })
	al.Start(ctx) // alerts go out in the background from here on
	stopped := make(chan struct{})
	go func() {
		eng.Run(ctx)
		close(stopped)
	}()
	go every(ctx, 5*time.Second, time.Minute, func() { eng.RunChecks(ctx) })
	go every(ctx, time.Second, time.Minute, func() { eng.DroppedToday(time.Now()) }) // the day's start, for "dropped today"
	go every(ctx, time.Minute, time.Minute, func() { eng.MaybeNight(time.Now()) })   // learns once a day

	upd := &update.Checker{Current: version, UA: ua, KV: st, Alert: func(title, text string) {
		al.Notify(context.Background(), "bouncer: "+strings.TrimPrefix(title, "bouncer "), text)
	}}
	go every(ctx, 2*time.Minute, time.Hour, func() { // a newer release? 4 times a day, unless switched off
		if s, err := st.Settings(); err == nil && !s.NoUpdateCheck && upd.Due() {
			if err := upd.Check(ctx); err != nil {
				log.Info("update check failed", "err", err)
			}
		}
	})
	for _, r := range []*readers.NFLog{nfl, eng.OffLog} {
		if r == nil {
			continue
		}
		go func() {
			for ctx.Err() == nil {
				if err := r.Run(ctx); err != nil && ctx.Err() == nil {
					log.Warn("firewall log reader stopped; retrying in a minute", "group", r.Group, "err", err)
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Minute):
				}
			}
		}()
	}
	go every(ctx, time.Minute, time.Hour, func() { mail.Refresh(ctx, false) }) // stale after a day
	go every(ctx, time.Minute, time.Hour, func() {
		if cf.Refresh(ctx) {
			eng.Kick()
		}
	})
	go every(ctx, 30*time.Second, time.Hour, func() {
		if err := bl.Refresh(ctx, false); err != nil {
			log.Warn("blocklists", "err", err)
		}
	})

	var dropped func() uint64
	if nfl != nil {
		dropped = nfl.Dropped
	}
	srv := &http.Server{
		Addr: listen,
		Handler: web.NewServer(web.Info{Version: version}, web.Extras{Blocklists: bl, Update: upd, NFLogDropped: dropped, Client: client, MailProviders: mail, Cloudflare: cf, Resources: resources, Logs: logs,
			TraefikNoAgent: func() bool { return traefikLines.Load() >= 100 && traefikAgents.Load() == 0 }, TraefikNoSite: fields.Missing, CrowdSec: cs},
			st, eng, g, allowNets, list(os.Getenv("ALLOWED_HOSTS")), token),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("bouncer started", "version", version, "listen", listen, "allow", strings.Join(allowStr, ","),
		"home", strings.Join(hosts, ","), "apiToken", token != "")
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = srv.Shutdown(shut)
	select {
	case <-stopped: // it saves what it keeps in memory
	case <-shut.Done():
	}
	return err
}

// defaultAllowNet: private networks, without 172.16.0.0/12 where Docker puts its
// containers (a container must not reach the page).
const defaultAllowNet = "10.0.0.0/8,192.168.0.0/16,fc00::/7"

// allowNets reads ALLOW_NET: the client networks that may use the page. def
// reports that it wasn't set.
func allowNets(getenv func(string) string) (nets []netip.Prefix, def bool, err error) {
	v := strings.TrimSpace(getenv("ALLOW_NET"))
	if v == "" {
		v, def = defaultAllowNet, true
	}
	for _, s := range list(v) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, def, fmt.Errorf("ALLOW_NET: %w", err)
		}
		nets = append(nets, p.Masked())
	}
	return nets, def, nil
}

// buildChecks says how each reader's program is checked: SSH_PORT (22) and
// TRAEFIK_PORT (443) are the ports sshd and Traefik answer on.
func buildChecks(getenv func(string) string, listening func() ([]services.Port, error), nft firewall.NFT) (map[string]engine.Check, error) {
	ssh, web, err := logPorts(getenv)
	if err != nil {
		return nil, err
	}
	return map[string]engine.Check{
		"sshd":     {What: fmt.Sprintf("sshd listens on %d/tcp", ssh), Run: checks.Listens(listening, "tcp", ssh)},
		"traefik":  {What: fmt.Sprintf("Traefik answers on %d/tcp", web), Run: checks.TLS(checks.Addr("127.0.0.1", web))},
		"ufw":      {What: "UFW is on and logs what it blocks", Run: checks.UFWLogs(func() ([]byte, error) { return nft.ListTable("ip", "filter") })},
		"pangolin": {What: "Its log can be read. bouncer can't see Pangolin itself."},
		"crowdsec": {What: "Reading its database"},
		"nflog":    {What: "Receiving the firewall's log."},
	}, nil
}

// webRules: Traefik's rules from the settings, read again after a save and
// every 30 seconds; used by the reader and by the Logs tab at once.
type webRules struct {
	st     *store.Store
	mu     sync.Mutex
	r      readers.WebRules
	loaded time.Time
	saves  int64
}

func (w *webRules) get() readers.WebRules {
	w.mu.Lock()
	defer w.mu.Unlock()
	if n := w.st.SettingsSaves(); n != w.saves || time.Since(w.loaded) > 30*time.Second {
		if s, err := w.st.Settings(); err == nil {
			w.saves = n
			w.r, w.loaded = readers.WebRules{ProbePaths: s.ProbePaths, Ignore: s.WebIgnore, Exploits: s.Exploits,
				Agents: s.Agents, CatchAll: s.CatchAll, Codes: s.WebCodes, TrapNames: s.TrapNames}, time.Now()
			// with its rule off a trap name is no trap: the request counts as
			// whatever else it is
			if s.Off("trapName") || s.TrapName.Count <= 0 {
				w.r.TrapNames = nil
			}
		}
	}
	return w.r
}

// kindOf: what a reader's parser counts a line as ("": nothing), for the
// Logs tab.
func kindOf(parse func(string) (event.Event, bool)) func(string) string {
	return func(l string) string {
		if ev, ok := parse(l); ok {
			return string(ev.Kind)
		}
		return ""
	}
}

// logPorts: the ports sshd (SSH_PORT, 22) and Traefik (TRAEFIK_PORT, 443)
// answer on.
func logPorts(getenv func(string) string) (ssh, web uint16, err error) {
	port := func(name string, def uint16) (uint16, error) {
		s := strings.TrimSpace(getenv(name))
		if s == "" {
			return def, nil
		}
		n, err := strconv.ParseUint(s, 10, 16)
		if err != nil || n == 0 {
			return 0, fmt.Errorf("%s: %q is not a port", name, s)
		}
		return uint16(n), nil
	}
	if ssh, err = port("SSH_PORT", 22); err != nil {
		return
	}
	web, err = port("TRAEFIK_PORT", 443)
	return
}

// sourcePorts: the port each log reader's traffic arrives on, to tell which
// service an event belongs to.
func sourcePorts(ssh, web uint16) map[string][]services.Port {
	tcp := func(n uint16) []services.Port { return []services.Port{{Proto: "tcp", From: n, To: n}} }
	return map[string][]services.Port{"sshd": tcp(ssh), "traefik": tcp(web), "pangolin": tcp(web), "crowdsec": tcp(web)}
}

// every runs f after first, then every interval, until ctx ends.
func every(ctx context.Context, first, interval time.Duration, f func()) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f()
			t.Reset(interval)
		}
	}
}

// pageURL is the page's address for links in messages, from LISTEN; "" when it
// listens on every address (no single one to link to).
func pageURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return ""
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.IsUnspecified() {
		return ""
	}
	return "http://" + net.JoinHostPort(host, port) + "/"
}
