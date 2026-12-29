// Package event is what bouncer's log readers produce: one attempt to get in.
package event

import "strings"

type Kind string

const (
	Scan  Kind = "scan"  // a new connection to a closed port, dropped by the firewall
	SSH   Kind = "ssh"   // a failed SSH login or handshake
	Probe Kind = "probe" // a web request for a known weak spot (/.env, /wp-login.php…)
	Web   Kind = "web"   // a refused web request (400, 401, 403, 404)
	Login Kind = "login" // a failed login: Pangolin's, or an app's (Traefik)

	Exploit Kind = "exploit" // a web request carrying an exploit string (${jndi:, ../, /etc/passwd…)
	Agent   Kind = "agent"   // a web request from a known scanner tool (by its User-Agent)
	NoHost  Kind = "nohost"  // a web request for a site this server doesn't have (bare IP, unknown host)
	// TrapName: a web request for a name the owner set as a trap
	TrapName Kind = "trapname"
	// WouldBlock: a connection to a service with bouncer off that a ban, a
	// blocklist or country blocking would have dropped (Detail "ban tcp/443",
	// "l3 tcp/443", "country tcp/443"); never counted by a rule
	WouldBlock Kind = "wouldblock"
	// CrowdSec: an alert of CrowdSec's, next to bouncer; shown, never counted
	CrowdSec Kind = "crowdsec"
	// WAF: a request CrowdSec's web firewall blocked. A rule counts it; the
	// statistics don't: Traefik logged the same request
	WAF Kind = "waf"
)

// Kinds lists every kind that counts, in the order the page shows them.
var Kinds = []Kind{Scan, SSH, Probe, Exploit, Agent, NoHost, Web, Login, TrapName}

type Event struct {
	Time   int64  `json:"time"`
	Kind   Kind   `json:"kind"`
	IP     string `json:"ip"`     // bare address, as logged
	Detail string `json:"detail"` // port "tcp/3389", user "root", path "/.env", "401 /admin"…
	Source string `json:"source"` // reader name: nflog, sshd, traefik, pangolin
	Raw    string `json:"raw"`    // the line, cleaned

	// What the line asked for, for the rules (they never read the raw line)
	Host  string `json:"-"` // a web request's site name, as readers.SiteName gives it
	Page  string `json:"-"` // and its path, lower case, without the query
	Conn  string `json:"-"` // the SSH connection a line is about: the port at the other end
	Tried bool   `json:"-"` // an SSH line that is a refused password
}

// MaxRaw caps a stored log line.
const MaxRaw = 1000

// Clean makes s valid UTF-8 and cuts it to MaxRaw bytes (on a rune boundary).
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= MaxRaw {
		return s
	}
	cut := MaxRaw
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }
