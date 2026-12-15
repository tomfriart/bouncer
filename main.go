// bouncer reads a VPS's logs and bans repeat attackers in its own nftables
// table. See README.md.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"bouncer/alerts"
	"bouncer/blocklist"
	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/geo"
	"bouncer/home"
	"bouncer/notify"
	"bouncer/readers"
	"bouncer/store"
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

// parseOpenPorts reads "22/tcp,443/tcp,51820/udp": the ports this server
// answers on. A new connection to any other port is logged as a scan.
func parseOpenPorts(s string) (tcp, udp []uint16, err error) {
	for _, x := range list(s) {
		num, proto, ok := strings.Cut(strings.ToLower(x), "/")
		n, perr := strconv.Atoi(num)
		if !ok || perr != nil || n < 1 || n > 65535 || (proto != "tcp" && proto != "udp") {
			return nil, nil, fmt.Errorf("OPEN_PORTS: %q is not a port like 443/tcp", x)
		}
		if proto == "tcp" {
			tcp = append(tcp, uint16(n))
		} else {
			udp = append(udp, uint16(n))
		}
	}
	return tcp, udp, nil
}

var hostRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)

// splitProtect separates PROTECT into addresses or networks and host names
// (resolved again every few minutes, e.g. a home connection's dynamic DNS name).
func splitProtect(entries []string) (nets, hosts []string, err error) {
	for _, e := range entries {
		if strings.ContainsAny(e, ":/") || (e != "" && e[0] >= '0' && e[0] <= '9' && strings.Count(e, ".") == 3) {
			if _, err := detect.ParsePrefix(e); err != nil {
				return nil, nil, fmt.Errorf("PROTECT: %q: %w", e, err)
			}
			nets = append(nets, e)
			continue
		}
		h := strings.TrimSuffix(strings.ToLower(e), ".")
		if !hostRe.MatchString(h) {
			return nil, nil, fmt.Errorf("PROTECT: %q is not an address, a network or a host name", e)
		}
		hosts = append(hosts, h)
	}
	return nets, hosts, nil
}

// newestMatch returns the most recently changed file matching pattern, or
// pattern itself when nothing matches.
func newestMatch(pattern string) string {
	ms, _ := filepath.Glob(pattern)
	best, bestT := pattern, time.Time{}
	for _, m := range ms {
		if fi, err := os.Stat(m); err == nil && !fi.IsDir() && fi.ModTime().After(bestT) {
			best, bestT = m, fi.ModTime()
		}
	}
	return best
}

// globSource follows the newest file matching a pattern.
type globSource struct {
	pattern string
	tail    *readers.Tail
	inner   engine.Source
}

func (g *globSource) Name() string { return g.inner.Name() }
func (g *globSource) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	g.tail.Path = newestMatch(g.pattern)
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
	var allowNets []netip.Prefix
	var allowStr []string
	for _, s := range list(env("ALLOW_NET", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("ALLOW_NET: %w", err)
		}
		allowNets = append(allowNets, p.Masked())
		allowStr = append(allowStr, p.Masked().String())
	}
	nets, hosts, err := splitProtect(list(os.Getenv("PROTECT")))
	if err != nil {
		return err
	}
	if err := detect.SetProtected(nets); err != nil {
		return err
	}
	openTCP, openUDP, err := parseOpenPorts(env("OPEN_PORTS", "22/tcp,80/tcp,443/tcp,51820/udp,21820/udp"))
	if err != nil {
		return err
	}
	group := 7
	if g := env("NFLOG_GROUP", "7"); g != "" {
		if group, err = strconv.Atoi(g); err != nil || group < 0 || group > 65535 {
			return fmt.Errorf("NFLOG_GROUP: %q is not a group number (0 turns it off)", g)
		}
	}
	dataDir := env("DATA_DIR", "/data")

	st, err := store.Open(filepath.Join(dataDir, "bouncer.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	g := geo.Open(dataDir, log)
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
	if p := env("SSH_LOG", "/host/log/auth.log"); p != "" {
		sources = append(sources, engine.FileSource("sshd", &readers.Tail{Path: p}, func(l string) (event.Event, bool) {
			return readers.ParseSSH(l, time.Now())
		}))
	}
	if p := env("TRAEFIK_LOG", "/host/traefik/access.log"); p != "" {
		var rules readers.WebRules
		var loaded time.Time
		sources = append(sources, engine.FileSource("traefik", &readers.Tail{Path: p}, func(l string) (event.Event, bool) {
			if time.Since(loaded) > 30*time.Second { // the paths come from the settings
				if s, err := st.Settings(); err == nil {
					rules, loaded = readers.WebRules{ProbePaths: s.ProbePaths, Ignore: s.WebIgnore}, time.Now()
				}
			}
			return readers.ParseTraefik(l, rules)
		}))
	}
	if p := env("PANGOLIN_LOG", "/host/pangolin/pangolin.log"); p != "" {
		t := &readers.Tail{Path: p}
		sources = append(sources, &globSource{pattern: p, tail: t, inner: engine.FileSource("pangolin", t, func(l string) (event.Event, bool) {
			return readers.ParsePangolin(l, time.Now())
		})})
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
	eng := &engine.Engine{St: st, Sources: sources, Home: res, Alerts: al, Lists: bl.Lists,
		OpenTCP: openTCP, OpenUDP: openUDP, LogGroup: uint16(group), Log: log, Now: now}
	eng.Table = &firewall.Table{R: firewall.NFT{Bin: env("NFT_BIN", "nft")}, Log: log, OnReset: eng.SaveDropped}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	res.Refresh(ctx) // before the first table: the home address must be in its allow set
	go every(ctx, 5*time.Minute, 5*time.Minute, func() { res.Refresh(ctx) })
	go eng.Run(ctx)
	if nfl != nil {
		go func() {
			for ctx.Err() == nil {
				if err := nfl.Run(ctx); err != nil && ctx.Err() == nil {
					log.Warn("firewall log reader stopped; retrying in a minute", "group", group, "err", err)
				}
				select {
				case <-ctx.Done():
				case <-time.After(time.Minute):
				}
			}
		}()
	}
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
		Addr:              listen,
		Handler:           web.NewServer(web.Info{Version: version}, web.Extras{Blocklists: bl, NFLogDropped: dropped, Client: client}, st, eng, g, allowNets, list(os.Getenv("ALLOWED_HOSTS")), ""),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("bouncer started", "version", version, "listen", listen, "allow", strings.Join(allowStr, ","),
		"open", env("OPEN_PORTS", "22/tcp,80/tcp,443/tcp,51820/udp,21820/udp"), "home", strings.Join(hosts, ","))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shut)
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
