package readers

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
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
	CatchAll   []string // router names that mean "no site matched" (besides an empty RouterName)
	Codes      []int    // statuses that count as refused requests; nil: DefaultCodes
	// Routed, when set, hears the name of each request Traefik routed to a site
	// (a router of its own, not a catch-all): the owner's sites
	Routed func(host string, at int64)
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
// a .git in it) never counts; "*.ext" counts only on a 404.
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

// IsProbe reports whether path matches one of the probe patterns.
func IsProbe(path string, patterns []string) bool { return isProbe(path, 404, patterns) }

// isProbe: a suffix pattern ("*.php") counts only when the file doesn't exist
// (status 404), so real PHP apps such as Nextcloud never trip it.
func isProbe(path string, status int, patterns []string) bool {
	p := strings.ToLower(path)
	for _, pat := range patterns {
		pat = strings.ToLower(strings.TrimSpace(pat))
		switch {
		case pat == "":
		case strings.HasPrefix(pat, "*"):
			if status == 404 && strings.HasSuffix(p, pat[1:]) {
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

// firstIn returns the first entry of list that s (lower-cased) contains.
func firstIn(s string, list []string) (string, bool) {
	for _, x := range list {
		if strings.TrimSpace(x) != "" && strings.Contains(s, strings.ToLower(x)) { // spaces count: ";cat " is not ";category"
			return x, true
		}
	}
	return "", false
}

// ParseTraefik reads one line of Traefik's JSON access log. Only ClientHost (the
// connection's source) is trusted; forwarded-for headers are ignored. A line
// gives at most one event, the first that matches: exploit string, scanner
// tool, probe, no matching site, refused request.
func ParseTraefik(line string, r WebRules) (event.Event, bool) {
	var in struct {
		ClientHost       string
		RequestPath      string
		RequestHost      string
		RouterName       string
		DownstreamStatus int
		StartUTC         string
		UserAgent        string `json:"request_User-Agent"`
	}
	if err := json.Unmarshal([]byte(line), &in); err != nil {
		return event.Event{}, false
	}
	a, err := netip.ParseAddr(in.ClientHost)
	if err != nil {
		return event.Event{}, false
	}
	full := strings.ToValidUTF8(in.RequestPath, "�")
	path, _, _ := strings.Cut(full, "?")
	ev := event.Event{IP: a.Unmap().String(), Source: "traefik", Raw: event.Clean(line), Time: time.Now().Unix()}
	if t, err := time.Parse(time.RFC3339Nano, in.StartUTC); err == nil {
		ev.Time = t.Unix()
	}
	// a routed request names a site of the owner's, whatever else it is
	noSite := in.RouterName == "" || slices.Contains(r.CatchAll, in.RouterName)
	// Traefik's own routes (http to https, ACME) match any name, and a 404 or a
	// server error doesn't show that a site answered
	answered := in.DownstreamStatus != 404 && in.DownstreamStatus < 500 && !strings.HasSuffix(in.RouterName, "@internal")
	if !noSite && answered && r.Routed != nil && in.RequestHost != "" {
		r.Routed(SiteName(strings.ToValidUTF8(in.RequestHost, "")), ev.Time)
	}
	decoded := full
	if d, err := url.PathUnescape(full); err == nil {
		decoded = strings.ToValidUTF8(d, "�")
	}
	codes := r.Codes
	if codes == nil {
		codes = DefaultCodes
	}
	if m, ok := firstIn(strings.ToLower(decoded), r.Exploits); ok {
		ev.Kind, ev.Detail = event.Exploit, cut(m+" in "+full, maxDetail)
		return ev, true
	}
	if _, ok := firstIn(strings.ToLower(in.UserAgent), r.Agents); ok {
		ev.Kind, ev.Detail = event.Agent, cut(strings.ToValidUTF8(in.UserAgent, "�"), maxDetail)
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
