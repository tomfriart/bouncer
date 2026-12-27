package readers

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"bouncer/event"
)

var webRules = WebRules{ProbePaths: DefaultProbePaths, Ignore: DefaultIgnore}

func tline(ip, path string, status int) string {
	return fmt.Sprintf(`{"ClientHost":%q,"RequestHost":"app.example.com","RouterName":"app@docker","RequestMethod":"GET","RequestPath":%q,"DownstreamStatus":%d,"StartUTC":"2026-12-13T09:00:01.5Z"}`, ip, path, status)
}

func mustWeb(t *testing.T, line string) event.Event {
	t.Helper()
	ev, ok := ParseTraefik(line, webRules)
	if !ok {
		t.Fatalf("not matched: %s", line)
	}
	if ev.Source != "traefik" || ev.Raw == "" || ev.Time != 1797152401 {
		t.Fatalf("got %+v", ev)
	}
	return ev
}

func TestProbeEnv(t *testing.T) {
	ev := mustWeb(t, tline("203.0.113.5", "/.env", 404))
	if ev.Kind != event.Probe || ev.Detail != "/.env" || ev.IP != "203.0.113.5" {
		t.Fatalf("got %+v", ev)
	}
}

func TestProbeAnyStatus(t *testing.T) {
	if ev := mustWeb(t, tline("203.0.113.5", "/wp-login.php", 200)); ev.Kind != event.Probe {
		t.Fatalf("got %+v", ev)
	}
}

func TestProbeCaseInsensitive(t *testing.T) {
	if ev := mustWeb(t, tline("203.0.113.5", "/PHPMyAdmin/index.html", 404)); ev.Kind != event.Probe {
		t.Fatalf("got %+v", ev)
	}
}

func TestWeb404(t *testing.T) {
	ev := mustWeb(t, tline("2001:db8::5", "/nothing-here", 404))
	if ev.Kind != event.Web || ev.Detail != "404 /nothing-here" || ev.IP != "2001:db8::5" {
		t.Fatalf("got %+v", ev)
	}
}

func TestIgnoredAuthPath(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/auth/login", 401), webRules); ok {
		t.Fatal("Pangolin auth path counted")
	}
}

func TestOK200(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/index.html", 200), webRules); ok {
		t.Fatal("200 counted")
	}
}

func TestServerErrorNotCounted(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/x", 502), webRules); ok {
		t.Fatal("502 counted")
	}
}

func TestQueryStripped(t *testing.T) {
	ev := mustWeb(t, tline("203.0.113.5", "/index.php?x=1", 404))
	if ev.Kind != event.Probe || ev.Detail != "/index.php" {
		t.Fatalf("got %+v", ev)
	}
}

func TestXFFIgnored(t *testing.T) {
	l := `{"ClientHost":"203.0.113.5","request_X-Forwarded-For":"192.0.2.99","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`
	if ev := mustWeb(t, l); ev.IP != "203.0.113.5" {
		t.Fatalf("ip %q", ev.IP)
	}
}

func TestTraefikGarbage(t *testing.T) {
	for _, l := range []string{
		"",
		"not json",
		`{"ClientHost":"","RequestPath":"/.env","DownstreamStatus":404}`,
		`{"ClientHost":"evil.example.com","RequestPath":"/.env","DownstreamStatus":404}`,
		`{"ClientHost":"203.0.113.5:4433","RequestPath":"/.env","DownstreamStatus":404}`,
		"{\"ClientHost\":\"203.0.113.5\",\"RequestPath\":\"/\xff.env\",\"DownstreamStatus\":\"x\"}",
	} {
		if ev, ok := ParseTraefik(l, webRules); ok {
			t.Fatalf("matched garbage %q: %+v", l, ev)
		}
	}
}

func TestTraefikMissingTimeUsesNow(t *testing.T) {
	ev, ok := ParseTraefik(`{"ClientHost":"203.0.113.5","RequestPath":"/.env","DownstreamStatus":404}`, webRules)
	if !ok || ev.Time == 0 {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

var rules02 = WebRules{ProbePaths: DefaultProbePaths, Ignore: DefaultIgnore, Exploits: DefaultExploits, Agents: DefaultAgents}

func parse02(t *testing.T, line string, r WebRules) (event.Event, bool) {
	t.Helper()
	return ParseTraefik(line, r)
}

func jline(fields map[string]any) string {
	fields["ClientHost"] = "203.0.113.5"
	fields["StartUTC"] = "2026-12-13T09:00:01.5Z"
	b, _ := json.Marshal(fields)
	return string(b)
}

func TestParseTraefikExploitInQuery(t *testing.T) {
	ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/search?q=${jndi:ldap://x}", "RouterName": "r", "DownstreamStatus": 200}), rules02)
	if !ok || ev.Kind != event.Exploit || !strings.HasPrefix(ev.Detail, "${jndi:") {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

func TestParseTraefikAgent(t *testing.T) {
	ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/", "RouterName": "r", "DownstreamStatus": 200, "request_User-Agent": "Mozilla/5.0 zgrab/0.x"}), rules02)
	if !ok || ev.Kind != event.Agent {
		t.Fatalf("got %+v %v", ev, ok)
	}
	if _, ok := parse02(t, jline(map[string]any{"RequestPath": "/", "RouterName": "r", "DownstreamStatus": 200, "request_User-Agent": "Go-http-client/1.1"}), rules02); ok {
		t.Fatal("Go-http-client counted")
	}
}

func TestParseTraefikNoHost(t *testing.T) {
	ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/", "RequestHost": "203.0.113.9", "DownstreamStatus": 404}), rules02)
	if !ok || ev.Kind != event.NoHost || ev.Detail != "203.0.113.9" {
		t.Fatalf("missing router: %+v %v", ev, ok)
	}
	r := rules02
	r.CatchAll = []string{"catchall@file"}
	if ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/", "RequestHost": "x.example.net", "RouterName": "catchall@file", "DownstreamStatus": 404}), r); !ok || ev.Kind != event.NoHost {
		t.Fatalf("catch-all: %+v %v", ev, ok)
	}
	if ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/missing", "RouterName": "app@docker", "DownstreamStatus": 404}), rules02); !ok || ev.Kind != event.Web {
		t.Fatalf("routed 404: %+v %v", ev, ok)
	}
}

func TestParseTraefikPrecedence(t *testing.T) {
	if ev, _ := parse02(t, jline(map[string]any{"RequestPath": "/.env?x=../../etc/passwd", "RouterName": "r", "DownstreamStatus": 404}), rules02); ev.Kind != event.Exploit {
		t.Fatalf("want exploit, got %+v", ev)
	}
	if ev, _ := parse02(t, jline(map[string]any{"RequestPath": "/.env", "DownstreamStatus": 404}), rules02); ev.Kind != event.Probe {
		t.Fatalf("want probe, got %+v", ev)
	}
}

func TestParseTraefikCodes(t *testing.T) {
	r := rules02
	r.Codes = []int{429}
	if ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/x", "RouterName": "r", "DownstreamStatus": 429}), r); !ok || ev.Kind != event.Web {
		t.Fatalf("429: %+v %v", ev, ok)
	}
	if _, ok := parse02(t, jline(map[string]any{"RequestPath": "/x", "RouterName": "r", "DownstreamStatus": 404}), r); ok {
		t.Fatal("404 counted with codes [429]")
	}
}

func TestParseTraefikHostile(t *testing.T) {
	big := strings.Repeat("A", 1<<20) + " nuclei"
	ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/", "RouterName": "r", "DownstreamStatus": 200, "request_User-Agent": big}), rules02)
	if !ok || ev.Kind != event.Agent || len(ev.Detail) > 120 {
		t.Fatalf("big UA: kind %v ok %v len %d", ev.Kind, ok, len(ev.Detail))
	}
	if ev, ok := parse02(t, jline(map[string]any{"RequestPath": "/%zz/../x", "RouterName": "r", "DownstreamStatus": 200}), rules02); !ok || ev.Kind != event.Exploit {
		t.Fatalf("bad escape: %+v %v", ev, ok)
	}
	parse02(t, "{\"ClientHost\":\"203.0.113.5\",\"RequestPath\":\"/\xff\xfe\",\"DownstreamStatus\":404}", rules02)
}

func TestExploitKeepsSpaces(t *testing.T) {
	r := WebRules{Exploits: []string{";cat "}, Codes: []int{404}}
	line := `{"ClientHost":"203.0.113.5","RequestPath":"/shop;category=1","DownstreamStatus":200,"RouterName":"app@docker","time":"2026-12-15T10:00:00Z"}`
	if ev, ok := ParseTraefik(line, r); ok {
		t.Fatalf("a normal path matched %q as %s", ev.Detail, ev.Kind)
	}
	line = `{"ClientHost":"203.0.113.5","RequestPath":"/x?a=1;cat%20/etc/passwd","DownstreamStatus":200,"RouterName":"app@docker","time":"2026-12-15T10:00:00Z"}`
	if ev, ok := ParseTraefik(line, r); !ok || ev.Kind != "exploit" {
		t.Fatalf("exploit missed: %+v %v", ev, ok)
	}
}

// "*.php" would hit every Nextcloud user: suffix patterns count only when the
// file doesn't exist (404). Prefix and plain patterns count on any answer.
func TestProbeSuffixNeeds404(t *testing.T) {
	r := WebRules{ProbePaths: []string{"*.php", "/.env"}}
	line := func(path string, status int) string {
		return `{"ClientHost":"203.0.113.5","RequestHost":"cloud.example.com","RequestPath":"` + path + `","DownstreamStatus":` + strconv.Itoa(status) + `,"RouterName":"cloud@docker","time":"2026-12-15T10:00:00Z"}`
	}
	for _, c := range []struct {
		path   string
		status int
	}{{"/index.php", 200}, {"/remote.php", 207}, {"/status.php", 200}, {"/ocs/v2.php", 401}, {"/index.php", 302}} {
		if ev, ok := ParseTraefik(line(c.path, c.status), r); ok && ev.Kind == "probe" {
			t.Errorf("Nextcloud %s answered %d counted as a probe", c.path, c.status)
		}
	}
	if ev, ok := ParseTraefik(line("/ops.php", 404), r); !ok || ev.Kind != "probe" {
		t.Errorf("missing php file: %+v %v", ev, ok)
	}
	if ev, ok := ParseTraefik(line("/.env", 200), r); !ok || ev.Kind != "probe" {
		t.Errorf("prefix pattern needs any answer: %+v %v", ev, ok)
	}
}

// Nextcloud's file paths can hold any name: a sync that asks for a deleted
// old.php or backup.zip gets a 404 and must never count as a probe.
func TestProbeNotUnderIgnoredPaths(t *testing.T) {
	for _, p := range []string{"/remote.php/dav/files/me/site/old.php", "/remote.php/dav/files/me/backup.zip",
		"/remote.php/webdav/Documents/config.ini", "/public.php/webdav/Thumbs.db", "/index.php/s/AbC123/download/x.zip", "/s/AbC123/old.php",
		"/public.php/dav/files/abc/notes.log", "/remote.php/dav/files/me/project/.env"} {
		if ev, ok := ParseTraefik(tline("203.0.113.5", p, 404), webRules); ok {
			t.Errorf("%s counted: %+v", p, ev)
		}
	}
	withExploits := WebRules{ProbePaths: DefaultProbePaths, Ignore: DefaultIgnore, Exploits: DefaultExploits}
	if ev, ok := ParseTraefik(tline("203.0.113.5", "/remote.php/dav/../../etc/passwd", 404), withExploits); !ok || ev.Kind != event.Exploit {
		t.Errorf("exploit under an ignored path not counted: %+v", ev)
	}
}

// Paths scanners asked a real server for, all to be caught by the defaults.
func TestDefaultProbesCatchSecretHunts(t *testing.T) {
	for _, p := range []string{"/.ssh/id_rsa", "/.aws/credentials", "/.azure/accessTokens.json", "/.kube/config",
		"/.docker/config.json", "/.config/gcloud/application_default_credentials.json", "/.vscode/sftp.json",
		"/.idea/workspace.xml", "/.svn/entries", "/.hg/hgrc", "/CVS/Root", "/.DS_Store", "/.htpasswd",
		"/.claude/.credentials.json", "/.cursor/mcp.json", "/.mcp.json", "/.circleci/config.yml", "/.drone.yml",
		"/.terraform.d/credentials.tfrc.json", "/.vault-token", "/.netrc", "/wp-config.php.bak", "/wp-config.txt",
		"/id_rsa", "/authorized_keys", "/_profiler/phpinfo", "/phpinfo", "/elmah.axd", "/run/secrets/db-password",
		"/var/run/secrets/kubernetes.io/serviceaccount/token", "/terraform.tfstate", "/docker-compose.prod.yml",
		"/secrets.yml", "/credentials.json", "/aws-exports.js", "/aws_credentials.txt", "/storage/logs/laravel.log",
		"/app/etc/local.xml", "/sftp-config.json", "/filezilla.xml", "/web.config", "/appsettings.json",
		"/dump.sql", "/backup.zip", "/site.tar.gz", "/db.sqlite", "/server.key", "/key.pem", "/error.log",
		"/config.yml", "/settings.ini", "/index.php~", "/config.php.save", "/.env.production"} {
		if ev := mustWeb(t, tline("203.0.113.5", p, 404)); ev.Kind != event.Probe {
			t.Errorf("%s: %s", p, ev.Kind)
		}
	}
}

// What real sites ask for stays a plain web error or nothing.
func TestDefaultProbesLeaveSitesAlone(t *testing.T) {
	for _, c := range []struct {
		path   string
		status int
	}{{"/", 404}, {"/assets/index-C4yFJBMX.js", 404}, {"/.well-known/caldav", 404}, {"/.well-known/acme-challenge/abc", 404},
		{"/index.php/apps/files/", 200}, {"/status.php", 200}, {"/ocs/v2.php/apps/notifications/api/v2/notifications", 200},
		{"/web/index.html", 200}, {"/Items/12/Images/Primary", 404}, {"/manifest.json", 404}, {"/socket.io/", 400},
		{"/config.json", 404}, {"/settings/user", 200}, {"/apps/files_sharing/publicpreview/x", 404}} {
		if ev, ok := ParseTraefik(tline("203.0.113.5", c.path, c.status), webRules); ok && ev.Kind == event.Probe {
			t.Errorf("%s (%d) counted as a probe", c.path, c.status)
		}
	}
}

// A request Traefik routed to a site of its own reports the site's name; one
// with no route or a catch-all route does not.
func TestTraefikRoutedSite(t *testing.T) {
	var got []string
	r := WebRules{ProbePaths: DefaultProbePaths, Exploits: DefaultExploits, CatchAll: []string{"catchall@file"}, Routed: func(h string, _ int64) { got = append(got, h) }}
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"Cloud.Example.com:443","RouterName":"cloud@http","DownstreamStatus":200,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"x.example.com","RouterName":"","DownstreamStatus":404,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"y.example.com","RouterName":"catchall@file","DownstreamStatus":404,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"cloud.example.com","RouterName":"cloud@http","DownstreamStatus":403,"RequestPath":"/.env"}`, r)
	if strings.Join(got, ",") != "cloud.example.com,cloud.example.com" {
		t.Fatalf("%q", got)
	}
}

// Traefik's own routes (the http to https redirect, ACME) match any name, and a
// 404 or a server error doesn't show a site answered: none of them teach a site.
func TestTraefikRoutedNotInternal(t *testing.T) {
	var got []string
	r := WebRules{Routed: func(h string, _ int64) { got = append(got, h) }}
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"made-up.example.com","RouterName":"web-to-websecure@internal","DownstreamStatus":308,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":404,"RequestPath":"/x"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"b.example.com","RouterName":"b@http","DownstreamStatus":502,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientHost":"203.0.113.5","RequestHost":"c.example.com","RouterName":"c@http","DownstreamStatus":302,"RequestPath":"/"}`, r)
	if strings.Join(got, ",") != "c.example.com" {
		t.Fatalf("%q", got)
	}
}

// Normalising a name twice changes nothing.
func TestSiteNameIdempotent(t *testing.T) {
	for _, h := range []string{"Cloud.Example.com..", "cloud.example.com:443", "[2001:db8::1]:443", "cloud.example.com."} {
		if a := SiteName(h); SiteName(a) != a {
			t.Fatalf("%q → %q → %q", h, a, SiteName(a))
		}
	}
	if SiteName("cloud.example.com..") == "cloud.example.com" {
		t.Fatal("two dots made a known name")
	}
}

// Traefik fills ClientHost from a request's X-Forwarded-For header when its
// entrypoint trusts it; ClientAddr is the connection itself and wins.
func TestClientAddrWins(t *testing.T) {
	for _, c := range []struct{ line, want string }{
		{`{"ClientAddr":"203.0.113.5:40000","ClientHost":"192.0.2.99","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`, "203.0.113.5"},
		{`{"ClientAddr":"[2001:db8::7]:40000","ClientHost":"192.0.2.99","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`, "2001:db8::7"},
		{`{"ClientAddr":"203.0.113.6:1","ClientHost":"192.0.2.99, 203.0.113.6","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`, "203.0.113.6"},
		{`{"ClientHost":"203.0.113.8","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`, "203.0.113.8"}, // no ClientAddr: older logs
	} {
		if ev := mustWeb(t, c.line); ev.IP != c.want {
			t.Fatalf("ip %q, want %q: %s", ev.IP, c.want, c.line)
		}
	}
}

// Served hears each request a site answered (2xx, or 304 from a cache), with its address:
// someone using a site gets these between the odd 404. Refusals, server
// errors, Traefik's own routes and requests for no site don't count.
func TestTraefikServed(t *testing.T) {
	var got []string
	r := WebRules{CatchAll: []string{"catchall@file"}, Served: func(ip, page string, at int64) { got = append(got, fmt.Sprintf("%s%s@%d", ip, page, at)) }}
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1000","RequestHost":"plex.example.com","RouterName":"plex@http","DownstreamStatus":200,"RequestPath":"/library","StartUTC":"2026-12-18T20:24:05Z"}`, r)
	ParseTraefik(`{"ClientAddr":"[2001:db8::7]:1000","RequestHost":"plex.example.com","RouterName":"plex@http","DownstreamStatus":304,"RequestPath":"/","StartUTC":"2026-12-18T20:24:06Z"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.6:1000","RequestHost":"plex.example.com","RouterName":"plex@http","DownstreamStatus":404,"RequestPath":"/media/providers"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.7:1000","RequestHost":"plex.example.com","RouterName":"plex@http","DownstreamStatus":502,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.8:1000","RequestHost":"x.example.com","RouterName":"web-to-websecure@internal","DownstreamStatus":308,"RequestPath":"/"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.9:1000","RequestHost":"y.example.com","RouterName":"catchall@file","DownstreamStatus":200,"RequestPath":"/"}`, r)
	// a redirect (to a login page, say) is what a scanner gets for asking for /: it shows nobody using the site
	ParseTraefik(`{"ClientAddr":"203.0.113.10:1000","RequestHost":"plex.example.com","RouterName":"plex@http","DownstreamStatus":302,"RequestPath":"/"}`, r)
	if want := "203.0.113.5/library@1797625445,2001:db8::7/@1797625446"; strings.Join(got, ",") != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// A request for a trap name counts as one before anything else, routed or
// not, any status. "*.x" covers every name under x, not x itself.
func TestTraefikTrapName(t *testing.T) {
	r := WebRules{ProbePaths: DefaultProbePaths, Exploits: DefaultExploits, Agents: DefaultAgents,
		TrapNames: []string{"test.example.com", "*.lab.example.com"}}
	for _, c := range []struct{ line, kind, detail string }{
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"Test.Example.com:443","RouterName":"","DownstreamStatus":404,"RequestPath":"/"}`, "trapname", "test.example.com"},
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"test.example.com.","RouterName":"t@http","DownstreamStatus":200,"RequestPath":"/.env"}`, "trapname", "test.example.com"},
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.b.lab.example.com","DownstreamStatus":404,"RequestPath":"/","request_User-Agent":"zgrab"}`, "trapname", "a.b.lab.example.com"},
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"lab.example.com","DownstreamStatus":404,"RequestPath":"/"}`, "nohost", "lab.example.com"},
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"mytest.example.com","DownstreamStatus":404,"RequestPath":"/"}`, "nohost", "mytest.example.com"},
		{`{"ClientAddr":"203.0.113.5:1","RequestHost":"test.example.com.evil.net","DownstreamStatus":404,"RequestPath":"/"}`, "nohost", "test.example.com.evil.net"},
	} {
		ev, ok := ParseTraefik(c.line, r)
		if !ok || string(ev.Kind) != c.kind || ev.Detail != c.detail {
			t.Errorf("%s: got %v %q %q, want %s %q", c.line, ok, ev.Kind, ev.Detail, c.kind, c.detail)
		}
	}
}

// A made-up HTTP method that gets refused is a probe: no browser or app
// sends one. Methods of WebDAV, CalDAV and CardDAV (Nextcloud) are real.
func TestTraefikOddMethod(t *testing.T) {
	line := func(method, router string, status int) string {
		return fmt.Sprintf(`{"ClientAddr":"203.0.113.5:1","RequestHost":"x.example.com","RouterName":%q,"DownstreamStatus":%d,"RequestMethod":%q,"RequestPath":"/"}`, router, status, method)
	}
	for _, c := range []struct {
		method, router string
		status         int
		want           event.Kind // "" for no event
	}{
		{"ODGF", "", 404, event.Probe},
		{"odgf", "site@http", 405, event.Probe},
		{"FOO", "site@http", 501, event.Probe},
		{"ODGF", "site@http", 200, ""}, // answered: the site knows it
		{"GET", "", 404, event.NoHost},
		{"PROPFIND", "cloud@http", 404, event.Web},
		{"MKCALENDAR", "cloud@http", 405, ""},
		{"PRI", "", 404, event.NoHost},
		{"FOO", "site@http", 401, ""},           // a login answer: not a probe
		{"FOO", "site@http", 502, ""},           // the backend broke: not a probe
		{"PURGE", "cache@http", 404, event.Web}, // real verbs
		{"M-SEARCH", "", 404, event.NoHost},
	} {
		ev, ok := ParseTraefik(line(c.method, c.router, c.status), WebRules{})
		if got := map[bool]event.Kind{true: ev.Kind}[ok]; got != c.want {
			t.Errorf("%s %s %d: got %q, want %q", c.method, c.router, c.status, got, c.want)
		}
		if c.want == event.Probe && ev.Detail != "method "+strings.ToUpper(c.method) {
			t.Errorf("%s: detail %q", c.method, ev.Detail)
		}
	}
}

// Answered paths (lower case, no query) are reported like answered requests:
// learned probe patterns must never cover them.
func TestTraefikAnswered(t *testing.T) {
	var got []string
	r := WebRules{Answered: func(host, p, ip string, moved bool, at int64) { got = append(got, host+p) }}
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":200,"RequestPath":"/API/Health?x=1"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":404,"RequestPath":"/missing"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"b.example.com","RouterName":"","DownstreamStatus":200,"RequestPath":"/nosite"}`, r)
	if strings.Join(got, ",") != "a.example.com/api/health" {
		t.Fatalf("%q", got)
	}
}

// Paths on the ignore list (Nextcloud's file paths and the like) aren't
// recorded as answered: there are too many and they would push out the rest.
func TestTraefikAnsweredSkipsIgnored(t *testing.T) {
	var got []string
	r := WebRules{Ignore: []string{"/remote.php"}, Answered: func(host, p, ip string, moved bool, at int64) { got = append(got, host+p) }}
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":207,"RequestPath":"/remote.php/dav/files/x"}`, r)
	ParseTraefik(`{"ClientAddr":"203.0.113.5:1","RequestHost":"a.example.com","RouterName":"a@http","DownstreamStatus":200,"RequestPath":"/index.php"}`, r)
	if strings.Join(got, ",") != "a.example.com/index.php" {
		t.Fatalf("%q", got)
	}
}

// A wrong password at an app's own login is a failed login; the same address
// answered otherwise, or with GET, or elsewhere, is not.
func TestAppLogin(t *testing.T) {
	login := func(method, path string, status int) map[string]any {
		return map[string]any{"RequestMethod": method, "RequestPath": path, "RouterName": "app@docker", "RequestHost": "app.example.com", "DownstreamStatus": status}
	}
	for _, c := range []struct {
		line map[string]any
		app  string
	}{
		{login("POST", "/identity/connect/token", 400), "Vaultwarden"},
		{login("POST", "/api/auth/login", 401), "Immich"},
		{login("POST", "/Users/AuthenticateByName", 401), "Jellyfin"},
		{login("POST", "/users/authenticatebyname?x=1", 401), "Jellyfin"},
		{login("POST", "/api/v1/auth/local", 403), "Overseerr"},
		{login("POST", "/api/token/", 400), "Paperless"},
		{login("POST", "/accounts/login/", 200), "Paperless"},
		{login("POST", "/SOGo/connect", 403), "SOGo"},
	} {
		ev, ok := parse02(t, jline(c.line), rules02)
		if !ok || ev.Kind != event.Login || ev.Detail != c.app+": wrong password" {
			t.Errorf("%v: %+v %v", c.line, ev, ok)
		}
	}
	for _, l := range []map[string]any{
		login("POST", "/identity/connect/token", 200), // logged in
		login("POST", "/accounts/login/", 302),        // logged in
		login("GET", "/accounts/login/", 200),         // the form
		login("GET", "/api/auth/login", 401),
		login("POST", "/api/assets", 401),                                                    // an expired session: no login
		login("POST", "/api/v1/auth/local", 500),                                             // the app is broken
		login("POST", "/api/auth/login/x", 401),                                              // not the login
		{"RequestMethod": "POST", "RequestPath": "/api/auth/login", "DownstreamStatus": 401}, // no site: no app
	} {
		if ev, ok := parse02(t, jline(l), rules02); ok && ev.Kind == event.Login {
			t.Errorf("%v counted: %+v", l, ev)
		}
	}
}

// Every line is handed to Request with what Triage reads from it.
func TestTraefikRequestHook(t *testing.T) {
	var got []Request
	r := WebRules{Request: func(q Request) { got = append(got, q) }}
	lines := []string{
		`{"ClientAddr":"198.51.100.4:5000","RequestHost":"Vault.Example.com","RequestPath":"/identity/connect/token?x=1","RequestMethod":"POST","RouterName":"vault@file","DownstreamStatus":200,"RequestProtocol":"HTTP/2.0","RequestScheme":"https","request_User-Agent":"Bitwarden_Mobile/2024","StartUTC":"2026-12-20T10:00:00Z"}`,
		`{"ClientAddr":"203.0.113.9:5000","RequestHost":"192.0.2.1","RequestPath":"/admin/index.html","RequestMethod":"GET","RouterName":"","DownstreamStatus":404,"RequestProtocol":"HTTP/1.1","RequestScheme":"http","StartUTC":"2026-12-20T10:00:01Z"}`,
	}
	for _, l := range lines {
		ParseTraefik(l, r)
	}
	if len(got) != 2 {
		t.Fatalf("got %d", len(got))
	}
	a, b := got[0], got[1]
	if a.IP != "198.51.100.4" || a.Host != "vault.example.com" || a.Path != "/identity/connect/token" || a.Method != "POST" ||
		a.Status != 200 || !a.Site || !a.Answered || a.Proto != "HTTP/2.0" || a.Scheme != "https" || a.UA != "Bitwarden_Mobile/2024" ||
		a.Login != "Vaultwarden" || a.Time != 1797760800 {
		t.Fatalf("a %+v", a)
	}
	if b.Site || b.Answered || b.Login != "" || b.Proto != "HTTP/1.1" || b.Scheme != "http" || b.UA != "" || b.Path != "/admin/index.html" {
		t.Fatalf("b %+v", b)
	}
}

// Only an accepted password is a login: an app that sends every visitor on to
// a login page answers 302 to anything, and anyone could look logged in.
func TestRedirectIsNoLogin(t *testing.T) {
	var got []Request
	r := WebRules{Request: func(q Request) { got = append(got, q) }}
	for _, status := range []string{"302", "307", "304", "401", "200", "201"} {
		ParseTraefik(`{"ClientAddr":"203.0.113.5:4242","RequestHost":"app.example.com","RequestPath":"/Users/AuthenticateByName","RequestMethod":"POST","RouterName":"app@docker","DownstreamStatus":`+status+`,"StartUTC":"2026-12-20T10:00:00Z"}`, r)
	}
	var logins []string
	for _, q := range got {
		logins = append(logins, q.Login)
	}
	if strings.Join(logins, ",") != ",,,,Jellyfin,Jellyfin" {
		t.Fatalf("logins %q", logins)
	}
}

// Traefik's own router answers for any name: the request says so.
func TestInternalRouter(t *testing.T) {
	var got Request
	r := WebRules{Request: func(q Request) { got = q }}
	for router, internal := range map[string]bool{"web-to-websecure@internal": true, "acme-http@internal": true, "app@docker": false} {
		ParseTraefik(`{"ClientAddr":"203.0.113.5:4242","RequestHost":"192.0.2.1","RequestPath":"/","RequestMethod":"GET","RouterName":"`+router+`","DownstreamStatus":308,"StartUTC":"2026-12-20T10:00:00Z"}`, r)
		if got.Internal != internal {
			t.Errorf("%s: internal %v", router, got.Internal)
		}
	}
}

// A certificate check ("prove you run this name") counts for nothing: a trap
// name needs a certificate too, and its checkers check your other names.
func TestTraefikCertificateCheck(t *testing.T) {
	r := WebRules{ProbePaths: append([]string{"/.well-known/acme-challenge/"}, DefaultProbePaths...), Exploits: DefaultExploits, Agents: DefaultAgents, TrapNames: []string{"test.example.com"}}
	const token = "/.well-known/acme-challenge/Zk3_x-9QmT4vWc7LrB2nHs8Jd5fGp1YaXe6uKo0iNqM"
	for _, c := range []struct {
		name, host, router, path, method, ua string
		status                               int
		want                                 event.Kind // "" for no event
	}{
		{"answered", "test.example.com", "acme-http@internal", token, "GET", "", 200, ""},
		{"no route", "test.example.com", "", token, "GET", "", 404, ""},
		{"another name", "shop.example.com", "", token, "GET", "", 404, ""},
		{"a site of yours", "blog.example.com", "blog@http", token, "GET", "", 404, ""},
		{"the front page", "test.example.com", "", "/", "GET", "", 404, event.TrapName},
		{"no token", "test.example.com", "", "/.well-known/acme-challenge/", "GET", "", 404, event.TrapName},
		{"a script", "test.example.com", "", "/.well-known/acme-challenge/makeasmtp.php", "GET", "", 404, event.TrapName},
		{"a file below", "test.example.com", "", token + "/.env", "GET", "", 404, event.TrapName},
		{"a post", "test.example.com", "", token, "POST", "", 404, event.TrapName},
		{"a scanner tool", "blog.example.com", "", token, "GET", "zgrab/0.x", 404, event.Agent},
		{"an exploit", "blog.example.com", "", token + "?x=../../etc/passwd", "GET", "", 404, event.Exploit},
	} {
		line := fmt.Sprintf(`{"ClientAddr":"203.0.113.5:1","RequestHost":%q,"RouterName":%q,"DownstreamStatus":%d,"RequestMethod":%q,"RequestPath":%q,"request_User-Agent":%q}`,
			c.host, c.router, c.status, c.method, c.path, c.ua)
		ev, ok := ParseTraefik(line, r)
		if ok != (c.want != "") || ev.Kind != c.want {
			t.Errorf("%s: got %v %q, want %q", c.name, ok, ev.Kind, c.want)
		}
	}
}

// Secret files a few folders deep are probes when they don't exist. A code or
// file site shows such names deeper, or answers.
func TestTraefikProbeDeeper(t *testing.T) {
	for _, c := range []struct {
		path   string
		status int
		want   bool
	}{
		{"/office/.git/config", 404, true},
		{"/api/.env.production", 404, true},
		{"/var/www/html/.git/HEAD", 404, true},
		{"/home/app/.aws/credentials", 404, true},
		{"/storage/.ssh/id_rsa_development", 404, true},
		{"/office/.git", 404, true},
		{"/office/.git/config", 200, false},
		{"/office/.git/config", 403, false},
		{"/sam/tool/src/branch/.env.example", 404, false},
		{"/sam/tool/.github/workflows", 404, false},
		{"/sam/tool/.gitignore", 404, false},
		{"/photos/.DS_Store", 404, false},
		{"/s/share/.git/config", 404, false}, // ignored: a Nextcloud share
	} {
		line := fmt.Sprintf(`{"ClientAddr":"203.0.113.5:1","RequestHost":"x.example.com","RouterName":"x@http","DownstreamStatus":%d,"RequestMethod":"GET","RequestPath":%q}`, c.status, c.path)
		ev, _ := ParseTraefik(line, WebRules{ProbePaths: DefaultProbePaths, Ignore: DefaultIgnore})
		if (ev.Kind == event.Probe) != c.want {
			t.Errorf("%s %d: got %q", c.path, c.status, ev.Kind)
		}
	}
	if IsProbe("/office/.git/config", []string{"/.env"}) {
		t.Error("a pattern that isn't on the list counts")
	}
}

// Writing a path another way hides nothing.
func TestTraefikProbeEncoded(t *testing.T) {
	for path, want := range map[string]bool{
		"/%2eenv": true, "/%2Egit/config": true, "/%2F.env.production": true, "//.env": true, "/office/%2egit/config": true, "/wp%2Dlogin.php": true,
		"/rooms/%21abc%3Aexample.org": false, "/100%": false, "/a%20b": false, "/docs//intro": false, "/%zz.env": false,
	} {
		line := fmt.Sprintf(`{"ClientAddr":"203.0.113.5:1","RequestHost":"x.example.com","RouterName":"x@http","DownstreamStatus":200,"RequestMethod":"GET","RequestPath":%q}`, path)
		if strings.Contains(path, "office") {
			line = strings.Replace(line, "200", "404", 1)
		}
		ev, _ := ParseTraefik(line, WebRules{ProbePaths: DefaultProbePaths})
		if (ev.Kind == event.Probe) != want || want && ev.Detail != path {
			t.Errorf("%s: got %q %q", path, ev.Kind, ev.Detail)
		}
	}
}
