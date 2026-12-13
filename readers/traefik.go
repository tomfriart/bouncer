package readers

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"bouncer/event"
)

// WebRules say which web requests count against an address.
type WebRules struct {
	ProbePaths []string // case-insensitive; "/x" matches a path prefix, "*.php" a suffix, "x" a substring
	Ignore     []string // path prefixes never counted as refused requests (Pangolin's own login pages…)
}

var DefaultProbePaths = []string{"/.env", "/.git", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "phpmyadmin", "/cgi-bin/",
	"/vendor/phpunit", "/boaform", "/HNAP1", "/actuator", "/.aws", "/server-status", "/owa/", "/remote/login", "*.php"}

var DefaultIgnore = []string{"/api/v1/", "/auth/", "/_next/", "/favicon.ico", "/robots.txt", "/apple-touch-icon"}

// IsProbe reports whether path matches one of the probe patterns.
func IsProbe(path string, patterns []string) bool {
	p := strings.ToLower(path)
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		switch {
		case pat == "":
		case strings.HasPrefix(pat, "*"):
			if strings.HasSuffix(p, pat[1:]) {
				return true
			}
		case strings.HasPrefix(pat, "/"):
			if strings.HasPrefix(p, pat) {
				return true
			}
		default:
			if strings.Contains(p, pat) {
				return true
			}
		}
	}
	return false
}

// ParseTraefik reads one line of Traefik's JSON access log. Only ClientHost (the
// connection's source) is trusted; forwarded-for headers are ignored.
func ParseTraefik(line string, r WebRules) (event.Event, bool) {
	var in struct {
		ClientHost       string
		RequestPath      string
		DownstreamStatus int
		StartUTC         string
	}
	if err := json.Unmarshal([]byte(line), &in); err != nil {
		return event.Event{}, false
	}
	a, err := netip.ParseAddr(in.ClientHost)
	if err != nil {
		return event.Event{}, false
	}
	path, _, _ := strings.Cut(strings.ToValidUTF8(in.RequestPath, "�"), "?")
	ev := event.Event{IP: a.Unmap().String(), Source: "traefik", Raw: event.Clean(line), Time: time.Now().Unix()}
	if t, err := time.Parse(time.RFC3339Nano, in.StartUTC); err == nil {
		ev.Time = t.Unix()
	}
	switch {
	case IsProbe(path, r.ProbePaths):
		ev.Kind, ev.Detail = event.Probe, cut(path, maxDetail)
	case in.DownstreamStatus == 400 || in.DownstreamStatus == 401 || in.DownstreamStatus == 403 || in.DownstreamStatus == 404:
		for _, ig := range r.Ignore {
			if ig = strings.TrimSpace(ig); ig != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(ig)) {
				return event.Event{}, false
			}
		}
		ev.Kind, ev.Detail = event.Web, cut(fmt.Sprintf("%d %s", in.DownstreamStatus, path), maxDetail)
	default:
		return event.Event{}, false
	}
	return ev, true
}
