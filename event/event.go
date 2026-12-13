// Package event is what bouncer's log readers produce: one attempt to get in.
package event

import "strings"

type Kind string

const (
	Scan  Kind = "scan"  // a new connection to a closed port, dropped by the firewall
	SSH   Kind = "ssh"   // a failed SSH login or handshake
	Probe Kind = "probe" // a web request for a known weak spot (/.env, /wp-login.php…)
	Web   Kind = "web"   // a refused web request (400, 401, 403, 404)
	Login Kind = "login" // a failed Pangolin login
)

// Kinds lists every kind, in the order the page shows them.
var Kinds = []Kind{Scan, SSH, Probe, Web, Login}

type Event struct {
	Time   int64  `json:"time"`
	Kind   Kind   `json:"kind"`
	IP     string `json:"ip"`     // bare address, as logged
	Detail string `json:"detail"` // port "tcp/3389", user "root", path "/.env", "401 /admin"…
	Source string `json:"source"` // reader name: nflog, sshd, traefik, pangolin
	Raw    string `json:"raw"`    // the line, cleaned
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
