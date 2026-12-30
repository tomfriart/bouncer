package readers

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"bouncer/event"
)

// WebRules say which web requests count against an address.
type WebRules struct {
	ProbePaths []string // case-insensitive; "/x" matches a path prefix, "*.php" a suffix, "x" a substring
	Ignore     []string // path prefixes never counted as refused requests (Pangolin's own login pages…)
	Exploits   []string // substrings of the decoded path and query, case-insensitive
	Agents     []string // substrings of the User-Agent, case-insensitive
	CatchAll   []string // router names that mean "no site matched" (besides an empty RouterName and Pangolin's own)
	Codes      []int    // statuses that count as refused requests; nil: DefaultCodes
	TrapNames  []string // host names nobody has a reason to ask for; "*.x" covers every name under x
	Fields     *Fields  // whether the log names routers and sites; nil: it does
	// Routed, when set, hears the name of each request Traefik routed to a site
	// (a router of its own, not a catch-all): the owner's sites
	Routed func(host string, at int64)
	// Served, when set, hears the address of each request a site answered
	// (below 400): someone using the site, whatever else they ask for
	Served func(ip, page string, at int64)
	// Answered: a path (lower case, no query) a site answered with a status
	// below 400, with the site's name; learned probe patterns never cover one
	Answered func(host, path, ip string, moved bool, at int64)
	// Caught, when set, hears the names a catch-all router answered: until 0.30
	// bouncer took Pangolin's for sites of the owner's
	Caught func(host string, at int64)
	// Router, when set, hears every request's router
	Router func(name string)
	// Request, when set, hears every request: what Triage tells people from bots by
	Request func(Request)
}

// Request is one web request as Triage reads it.
type Request struct {
	IP, Host, Path, Method string // Host as SiteName, Path lower case without the query
	Status                 int
	Proto, Scheme, UA      string // "HTTP/2.0", "https", the User-Agent
	Site                   bool   // routed to one of the owner's sites
	Internal               bool   // answered by Traefik's own router (http to https, ACME), for any name
	Answered               bool   // a site answered it (below 400)
	Login                  string // the app a password was accepted by
	Time                   int64
}

// SiteName is a request's host name as sites are compared: lower case, no port.
func SiteName(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	// one final dot is the same name; more make a name no site has, kept as
	// it is so normalising twice changes nothing
	if t := strings.TrimSuffix(host, "."); !strings.HasSuffix(t, ".") {
		host = t
	}
	return host
}

// DefaultProbePaths: requests nobody makes by accident. "/x" matches the start
// of the path, so a file of that name deeper in a site (a Nextcloud folder with
// a .git in it) never counts, but for the few of deepSecrets; "*.ext" counts
// only on a 404.
var DefaultProbePaths = []string{
	// apps this server doesn't run, and router or appliance exploits
	"/wp-login.php", "/wp-admin", "/xmlrpc.php", "phpmyadmin", "/cgi-bin/", "/vendor/phpunit", "/boaform", "/HNAP1",
	"/actuator", "/server-status", "/owa/", "/remote/login", "/_profiler", "/phpinfo", "/elmah.axd", "/trace.axd",
	// version control and editor folders
	"/.git", "/.svn", "/.hg", "/.bzr", "/CVS/", "/_darcs", "/.DS_Store", "/.idea", "/.vscode",
	// secrets, keys and the settings of tools that hold them
	"/.env", "/.aws", "/.azure", "/.kube", "/.docker", "/.dockercfg", "/.config/", "/.ssh", "/.ht", "/.npmrc",
	"/.yarnrc", "/.composer", "/.netrc", "/_netrc", "/.boto", "/.s3cfg", "/.pgpass", "/.my.cnf", "/.bash", "/.zsh",
	"/.vault-token", "/.terraform", "/.m2/", "/.cargo", "/.gem/", "/.pip/", "/.flaskenv", "/.esmtprc",
	"/.claude", "/.cursor", "/.mcp.json", "/.roo/", "/.continue/", "/.codeium", "/.codex", "/.aider", "/.anthropic",
	"/.auth0", "/.chalice", "/.contentful", "/.digitalocean", "/.do/", "/.oci/", "/.okta", "/.mailgun", "/.sendgrid",
	"/.stripe", "/.twilio", "/.shopify", "/.minio", "/.mc/", "/.dbeaver", "/.elasticbeanstalk", "/.platform.app",
	"/.circleci", "/.buildkite", "/.travis.yml", "/.drone.yml", "/.woodpecker.yml", "/.gitlab-ci.yml",
	"/wp-config", "/id_rsa", "/id_dsa", "/id_ecdsa", "/id_ed25519", "/authorized_keys", "/run/secrets",
	"/var/run/secrets", "/var/log/", "/var/task/", "/terraform.tf", "/docker-compose", "/secrets", "/credentials",
	"/client_secret", "/service-account", "/serviceaccount", "/gcp-credentials", "/google-credentials",
	"/application_default_credentials", "/aws-", "/aws_", "/aws.", "/awsconfig", "/storage/logs/",
	"/wp-content/debug.log", "/app/etc/local.xml", "/app/config/parameters.yml", "/sftp-config.json", "/sftp.json",
	"/ftpsync.settings", "/filezilla.xml", "/recentservers.xml", "/web.config", "/appsettings", "/vault-token",
	"/jenkinsfile", "/procfile", "/robomongo.json",
	// files that don't exist here: dumps, backups, keys, logs, settings and other servers' scripts
	"*.php", "*.sql", "*.sql.gz", "*.sqlite", "*.db", "*.rdb", "*.aof", "*.bak", "*.old", "*.orig", "*.save",
	"*.swp", "*~", "*.env", "*.key", "*.pem", "*.tfstate", "*.tfvars", "*.zip", "*.7z", "*.rar", "*.tar.gz",
	"*.tgz", "*.log", "*.ini", "*.properties", "*.yml", "*.yaml", "*.toml", "*.asp", "*.aspx", "*.jsp", "*.cgi",
}

// DefaultIgnore: paths never counted as probes or refused requests. Nextcloud's
// file paths and share links can hold any file name.
var DefaultIgnore = []string{"/api/v1/", "/auth/", "/_next/", "/favicon.ico", "/robots.txt", "/apple-touch-icon",
	"/remote.php/dav/", "/public.php/dav/", "/remote.php/webdav/", "/public.php/webdav/", "/index.php/s/", "/s/"}

// 401 is left out: apps with an expired login retry it non-stop
var DefaultCodes = []int{400, 403, 404}

var DefaultExploits = []string{"${jndi:", "../", "..%2f", "/etc/passwd", "/bin/sh", "/bin/bash", "cmd.exe", "eval-stdin.php",
	"wget http", "curl http", "base64_decode", "<script", "union select", ";cat "}

// DefaultAgents never holds Go-http-client: Pangolin's newt uses it.
var DefaultAgents = []string{"zgrab", "masscan", "nuclei", "sqlmap", "nikto", "Nmap Scripting Engine", "gobuster", "dirbuster",
	"ffuf", "wpscan", "l9explore"}

// deepSecrets are the patterns that also count a few folders deep, as
// "/office/.git/config": whole names (never .github or .gitignore), and only
// when nothing is there. Code and file sites show such names of a project's own
// below more folders than deepFolders, or answer.
var deepSecrets = []string{"/.env", "/.git", "/.svn", "/.hg", "/.aws", "/.ssh"}

const deepFolders = 3

// deepSecret reports whether path (lower case) names pat a few folders deep.
func deepSecret(path, pat string) bool {
	if !slices.Contains(deepSecrets, strings.TrimSuffix(pat, "/")) {
		return false
	}
	pat = strings.TrimSuffix(pat, "/")
	i := strings.Index(path, pat)
	for from := 0; i >= 0; i = strings.Index(path[from:], pat) {
		at := from + i
		if rest := path[at+len(pat):]; rest == "" || rest[0] == '/' || rest[0] == '.' && pat == "/.env" { // .env.production
			return strings.Count(path[:at], "/") <= deepFolders
		}
		from = at + len(pat)
	}
	return false
}

// PlainPath is a path as a server reads it: decoded, and without the empty
// parts in front ("/%2eenv" and "//.env" are "/.env").
func PlainPath(path string) string {
	if strings.Contains(path, "%") {
		if d, err := url.PathUnescape(path); err == nil {
			path = strings.ToValidUTF8(d, "\uFFFD")
		}
	}
	if strings.HasPrefix(path, "//") {
		path = "/" + strings.TrimLeft(path, "/")
	}
	return path
}

// certToken: ACME's HTTP-01 check (RFC 8555), with a token of at least 128 bits
// in base64url.
var certToken = regexp.MustCompile(`^/\.well-known/acme-challenge/[A-Za-z0-9_-]{22,}$`)

// certCheck: a certificate authority asks a name for the token it gave out.
func certCheck(method, path string) bool {
	return (method == "GET" || method == "HEAD" || method == "") && certToken.MatchString(path)
}

// IsProbe reports whether path matches one of the probe patterns.
func IsProbe(path string, patterns []string) bool { return isProbe(path, 404, patterns) }

// isProbe: a suffix pattern ("*.php") counts only when the file doesn't exist
// (status 404), so real PHP apps such as Nextcloud never trip it.
func isProbe(path string, status int, patterns []string) bool {
	p := strings.ToLower(PlainPath(path))
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		switch {
		case pat == "":
		case strings.HasPrefix(pat, "*"):
			if status == 404 && strings.HasSuffix(p, pat[1:]) {
				return true
			}
		case strings.HasPrefix(pat, "/"):
			if strings.HasPrefix(p, pat) || status == 404 && deepSecret(p, pat) {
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

// clientAddr: the address of Traefik's ClientAddr ("ip:port", "[v6]:port"),
// or ClientHost when there is no ClientAddr.
func clientAddr(addr, host string) (netip.Addr, bool) {
	if addr != "" {
		if ap, err := netip.ParseAddrPort(addr); err == nil {
			return ap.Addr().Unmap(), true
		}
		if a, err := netip.ParseAddr(strings.Trim(addr, "[]")); err == nil { // no port
			return a.Unmap(), true
		}
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	return a.Unmap(), err == nil
}

// firstIn returns the first entry of list that s (lower-cased) contains.
func firstIn(s string, list []string) (string, bool) {
	for _, x := range list {
		if strings.TrimSpace(x) != "" && strings.Contains(s, strings.ToLower(x)) { // spaces count: ";cat " is not ";category"
			return x, true
		}
	}
	return "", false
}

// ParseTraefik reads one line of Traefik's JSON access log. The address is
// ClientAddr's, the connection's own: Traefik fills ClientHost from a
// request's X-Forwarded-For header when its entrypoint trusts that, so a
// visitor could name someone else. ClientHost only counts when ClientAddr is
// missing (older logs). A line
// gives at most one event, the first that matches: exploit string, scanner
// tool, probe, no matching site, refused request. A certificate check is none.
func ParseTraefik(line string, r WebRules) (event.Event, bool) {
	var in struct {
		ClientAddr       string
		ClientHost       string
		RequestPath      string
		RequestHost      string
		RequestMethod    string
		RouterName       string
		ServiceName      string
		DownstreamStatus int
		StartUTC         string
		UserAgent        string `json:"request_User-Agent"`
		RequestProtocol  string
		RequestScheme    string
	}
	if err := json.Unmarshal([]byte(line), &in); err != nil {
		return event.Event{}, false
	}
	a, ok := clientAddr(in.ClientAddr, in.ClientHost)
	if !ok {
		return event.Event{}, false
	}
	full := strings.ToValidUTF8(in.RequestPath, "�")
	path, _, _ := strings.Cut(full, "?")
	ev := event.Event{IP: a.Unmap().String(), Source: "traefik", Raw: event.Clean(line), Time: time.Now().Unix()}
	ev.Host, ev.Page = asked(in.RequestHost, in.RequestPath)
	if t, err := time.Parse(time.RFC3339Nano, in.StartUTC); err == nil {
		ev.Time = t.Unix()
	}
	// a routed request names a site of the owner's, whatever else it is
	caught := r.catchAll(in.RouterName)
	noSite := in.RouterName == "" || caught
	if r.Router != nil {
		r.Router(in.RouterName)
	}
	unknown := false // the log doesn't say whether there is such a site
	if r.Fields != nil {
		if known := r.Fields.saw(in.RouterName, in.ServiceName, in.RequestHost); in.RouterName == "" && in.ServiceName != "" {
			noSite = false // a site's service handled it: only the field is missing
		} else {
			unknown = in.RouterName == "" && !known
		}
	}
	// Traefik's own routes (http to https, ACME) match any name, and a 404 or a
	// server error doesn't show that a site answered
	internal := internalName(in.RouterName) || in.RouterName == "" && internalName(in.ServiceName)
	answered := in.DownstreamStatus != 404 && in.DownstreamStatus < 500 && !internal
	if !noSite && answered && r.Routed != nil && in.RequestHost != "" {
		r.Routed(SiteName(strings.ToValidUTF8(in.RequestHost, "")), ev.Time)
	}
	if caught && answered && r.Caught != nil && in.RequestHost != "" {
		r.Caught(SiteName(strings.ToValidUTF8(in.RequestHost, "")), ev.Time)
	}
	if !noSite && answered && (in.DownstreamStatus < 300 || in.DownstreamStatus == 304) && r.Served != nil { // a redirect shows nobody using the site
		r.Served(ev.IP, strings.ToLower(path), ev.Time)
	}
	if !noSite && answered && in.DownstreamStatus < 400 && r.Answered != nil && !toHTTPS(in.RouterName) && !ignoredPath(path, r.Ignore) {
		r.Answered(ev.Host, strings.ToLower(path), ev.IP, in.DownstreamStatus >= 300 && in.DownstreamStatus != 304, ev.Time)
	}
	if r.Request != nil && !unknown {
		q := Request{IP: ev.IP, Host: SiteName(strings.ToValidUTF8(in.RequestHost, "")), Path: strings.ToLower(path), Method: strings.ToUpper(in.RequestMethod),
			Status: in.DownstreamStatus, Proto: in.RequestProtocol, Scheme: in.RequestScheme, UA: strings.ToValidUTF8(in.UserAgent, ""),
			Site: !noSite, Internal: internal, Answered: !noSite && answered && in.DownstreamStatus < 400, Time: ev.Time}
		if q.Answered && in.DownstreamStatus >= 200 && in.DownstreamStatus < 300 { // a redirect to a login page accepts nothing
			q.Login = appLoginOK(in.RequestMethod, path)
		}
		r.Request(q)
	}
	decoded := full
	if d, err := url.PathUnescape(full); err == nil {
		decoded = strings.ToValidUTF8(d, "�")
	}
	codes := r.Codes
	if codes == nil {
		codes = DefaultCodes
	}
	// a trap name needs a certificate too, and who checks it checks your other names
	cert := certCheck(in.RequestMethod, path)
	if name := SiteName(strings.ToValidUTF8(in.RequestHost, "")); !cert && IsTrapName(name, r.TrapNames) {
		ev.Kind, ev.Detail = event.TrapName, cut(name, maxDetail)
		return ev, true
	}
	if m, ok := firstIn(strings.ToLower(decoded), r.Exploits); ok {
		ev.Kind, ev.Detail = event.Exploit, cut(m+" in "+full, maxDetail)
		return ev, true
	}
	if _, ok := firstIn(strings.ToLower(in.UserAgent), r.Agents); ok {
		ev.Kind, ev.Detail = event.Agent, cut(strings.ToValidUTF8(in.UserAgent, "�"), maxDetail)
		return ev, true
	}
	if cert {
		return event.Event{}, false
	}
	// a made-up method that is refused: no browser or app sends one
	if m := strings.ToUpper(in.RequestMethod); m != "" && !knownMethods[m] && (noSite || slices.Contains(methodRefused, in.DownstreamStatus)) {
		ev.Kind, ev.Detail = event.Probe, cut("method "+m, maxDetail)
		return ev, true
	}
	if app, ok := appLogin(in.RequestMethod, path, in.DownstreamStatus); ok && !noSite {
		ev.Kind, ev.Detail = event.Login, app+": wrong password"
		return ev, true
	}
	ignored := false
	for _, ig := range r.Ignore {
		if ig = strings.TrimSpace(ig); ig != "" && strings.HasPrefix(strings.ToLower(path), strings.ToLower(ig)) {
			ignored = true
			break
		}
	}
	if !ignored && isProbe(path, in.DownstreamStatus, r.ProbePaths) {
		ev.Kind, ev.Detail = event.Probe, cut(path, maxDetail)
		return ev, true
	}
	if unknown {
		return event.Event{}, false
	}
	if noSite {
		ev.Kind, ev.Detail = event.NoHost, cut(strings.ToValidUTF8(in.RequestHost, "�"), maxDetail)
		return ev, true
	}
	if !slices.Contains(codes, in.DownstreamStatus) {
		return event.Event{}, false
	}
	if ignored {
		return event.Event{}, false
	}
	ev.Kind, ev.Detail = event.Web, cut(fmt.Sprintf("%d %s", in.DownstreamStatus, path), maxDetail)
	return ev, true
}

// IsTrapName reports whether host (as SiteName gives it) is one of the trap
// names, or under a "*.x" one.
func IsTrapName(host string, names []string) bool {
	if host == "" {
		return false
	}
	for _, n := range names {
		n = SiteName(n)
		if base, ok := strings.CutPrefix(n, "*."); ok {
			if base != "" && strings.HasSuffix(host, "."+base) {
				return true
			}
		} else if n != "" && host == n {
			return true
		}
	}
	return false
}

// knownMethods: HTTP's own methods, and those of WebDAV, CalDAV, CardDAV and
// HTTP/2's connection preface. Anything else that a server refuses is a probe.
var knownMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true, "PATCH": true,
	"OPTIONS": true, "CONNECT": true, "TRACE": true, "PRI": true, "QUERY": true,
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true, "MOVE": true,
	"LOCK": true, "UNLOCK": true, "REPORT": true, "SEARCH": true, "MKCALENDAR": true,
	"MKACTIVITY": true, "CHECKOUT": true, "MERGE": true, "ACL": true, "BIND": true,
	"UNBIND": true, "REBIND": true, "ORDERPATCH": true, "MKREDIRECTREF": true,
	"UPDATEREDIRECTREF": true, "VERSION-CONTROL": true, "UPDATE": true, "LABEL": true,
	"MKWORKSPACE": true, "BASELINE-CONTROL": true, "CHECKIN": true, "UNCHECKOUT": true,
	"PURGE": true, "BAN": true, "LINK": true, "UNLINK": true, "SUBSCRIBE": true, "UNSUBSCRIBE": true,
	"NOTIFY": true, "M-SEARCH": true, "MKADDRESSBOOK": true,
}

// methodRefused: the answers that show a server didn't know a method or path.
// A 401 (a login that ran out) or a server error says nothing about it.
var methodRefused = []int{400, 403, 404, 405, 501}

// ignoredPath reports whether path starts with one of the ignore prefixes.
func ignoredPath(path string, ignore []string) bool {
	p := strings.ToLower(path)
	for _, ig := range ignore {
		if ig = strings.TrimSpace(ig); ig != "" && strings.HasPrefix(p, strings.ToLower(ig)) {
			return true
		}
	}
	return false
}

// appLogins are the apps' own logins and the answer each gives to a wrong
// password. Only a POST to that exact path counts: an app whose session
// expired gets refused elsewhere, and isn't a login.
var appLogins = []struct {
	app, path string
	status    int
}{
	{"Vaultwarden", "/identity/connect/token", 400},
	{"Immich", "/api/auth/login", 401},
	{"Jellyfin", "/users/authenticatebyname", 401},
	{"Overseerr", "/api/v1/auth/local", 403},
	{"Paperless", "/api/token/", 400},
	{"Paperless", "/accounts/login/", 200}, // a refused login shows the form again; a good one redirects
	{"SOGo", "/sogo/connect", 403},
}

// appLogin says which app refused a password, if the request was one.
func appLogin(method, path string, status int) (string, bool) {
	if !strings.EqualFold(method, "POST") {
		return "", false
	}
	p := strings.ToLower(path)
	for _, l := range appLogins {
		if p == l.path && status == l.status {
			return l.app, true
		}
	}
	return "", false
}

// appLoginOK names the app whose login form a request was: answered with a
// 2xx, it accepted the password.
func appLoginOK(method, path string) string {
	if !strings.EqualFold(method, "POST") {
		return ""
	}
	p := strings.ToLower(path)
	for _, l := range appLogins {
		if p == l.path && l.status != 200 { // Paperless' form answers 200 on a wrong password
			return l.app
		}
	}
	return ""
}
