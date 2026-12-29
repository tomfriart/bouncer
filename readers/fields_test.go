package readers

import (
	"strings"
	"testing"

	"bouncer/event"
)

// a request as Traefik logs it; Pangolin's CrowdSec setup drops RequestHost
// and RouterName from the log
func traefikLine(path, status, fields string) string {
	return `{"ClientAddr":"203.0.113.50:4000","ClientHost":"203.0.113.50","DownstreamStatus":` + status + `,"RequestMethod":"GET","RequestPath":"` + path +
		`","RequestProtocol":"HTTP/2.0","StartUTC":"2026-12-29T21:00:00Z","request_User-Agent":"Mozilla/5.0 Chrome/140"` + fields + `}`
}

const (
	served    = `,"ServiceName":"1-service@http"`
	namedSite = `,"RequestHost":"app.example.com","RouterName":"1-router@http"`
)

func TestLogWithoutSiteNames(t *testing.T) {
	f := &Fields{}
	r := WebRules{ProbePaths: DefaultProbePaths, Exploits: DefaultExploits, Agents: DefaultAgents, Codes: DefaultCodes, Fields: f}
	kind := func(l string) event.Kind {
		ev, ok := ParseTraefik(l, r)
		if !ok {
			return ""
		}
		return ev.Kind
	}
	for _, c := range []struct {
		what, line string
		want       event.Kind
	}{
		{"an answered page", traefikLine("/", "200", served), ""},
		{"a missing picture", traefikLine("/missing.png", "404", served), event.Web},
		{"refused by a middleware (a login, CrowdSec's plugin)", traefikLine("/", "403", ""), ""},
		{"no route while Pangolin restarts, or an unknown name", traefikLine("/about", "404", ""), ""},
		{"a probe", traefikLine("/.env", "404", ""), event.Probe},
		{"an exploit string", traefikLine("/?x=${jndi:ldap://x/a}", "404", ""), event.Exploit},
	} {
		if got := kind(c.line); got != c.want {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
	if !f.Missing() {
		t.Error("the log names no routers and no sites: Missing should say so")
	}

	// the owner adds the two fields: unknown names count again
	if got := kind(traefikLine("/", "200", served+namedSite)); got != "" {
		t.Errorf("a named, answered page: %q", got)
	}
	if f.Missing() {
		t.Error("both fields are there now")
	}
	for _, l := range []string{traefikLine("/", "404", `,"RequestHost":"x.example.org"`), traefikLine("/", "404", "")} {
		if got := kind(l); got != event.NoHost {
			t.Errorf("no site, in a log that names them: %q, want nohost", got)
		}
	}
}

// only one of the two fields kept is not enough either
func TestLogWithHalfTheSiteNames(t *testing.T) {
	for _, c := range []struct{ what, routed, unrouted string }{
		{"no RouterName", served + `,"RequestHost":"app.example.com"`, `,"RequestHost":"app.example.com"`},
		{"no RequestHost", served + `,"RouterName":"1-router@http"`, ""},
	} {
		f := &Fields{}
		r := WebRules{Fields: f}
		ParseTraefik(traefikLine("/", "200", c.routed), r)
		if ev, ok := ParseTraefik(traefikLine("/about", "404", c.unrouted), r); ok {
			t.Errorf("%s: counted as %s", c.what, ev.Kind)
		}
		if !f.Missing() {
			t.Errorf("%s: not Missing", c.what)
		}
	}
}

// before the log has shown anything, nothing is known and nothing is missing
func TestFieldsUnknown(t *testing.T) {
	f := &Fields{}
	if ev, ok := ParseTraefik(traefikLine("/about", "404", `,"RequestHost":"x.example.org"`), WebRules{Fields: f}); ok || f.Missing() {
		t.Errorf("first line of a log: %v %v, missing %v", ok, ev.Kind, f.Missing())
	}
	if !strings.Contains(traefikLine("/", "200", served), "ServiceName") {
		t.Fatal("the fixture lost its service")
	}
}
