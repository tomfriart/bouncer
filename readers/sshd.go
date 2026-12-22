package readers

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"bouncer/event"
)

const addrRe = `([0-9A-Fa-f:.]+)`

// tailRe ends a rule at the address sshd appends itself: the user name before it
// is the client's and may hold anything, "from 192.0.2.1 port 1" included.
// The port comes right after the address in every rule.
const tailRe = ` port (\d+)(?: ssh2)?(?: \[preauth\])?\s*$`

var (
	reSSHProg = regexp.MustCompile(`\ssshd(?:-session)?\[\d+\]: `)
	sshRules  = []struct {
		re     *regexp.Regexp
		inv    int // submatch starting with "invalid" when the user doesn't exist (-1: always)
		user   int // submatch holding the user (0: fixed detail)
		addr   int
		detail string
	}{
		{regexp.MustCompile(`^Failed (?:password|publickey|keyboard-interactive/pam) for (invalid user )?(.*) from ` + addrRe + tailRe), 1, 2, 3, ""},
		{regexp.MustCompile(`^Invalid user (.*?) ?from ` + addrRe + tailRe), -1, 1, 2, ""},
		{regexp.MustCompile(`^Connection closed by (authenticating|invalid) user (.*) ` + addrRe + tailRe), 1, 2, 3, ""},
		{regexp.MustCompile(`^Disconnected from (authenticating|invalid) user (.*) ` + addrRe + tailRe), 1, 2, 3, ""},
		{regexp.MustCompile(`^error: maximum authentication attempts exceeded for (invalid user )?(.*) from ` + addrRe + tailRe), 1, 2, 3, ""},
		{regexp.MustCompile(`^Unable to negotiate with ` + addrRe + ` port (\d+)`), 0, 0, 1, "negotiate"},
		{regexp.MustCompile(`^banner exchange: Connection from ` + addrRe + ` port (\d+): invalid format`), 0, 0, 1, "banner"},
		{regexp.MustCompile(`^Bad protocol version identification .* from ` + addrRe + tailRe), 0, 0, 1, "bad protocol"},
	}
	// a refused key is no try: an SSH agent offers all it has
	rePassword = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/pam) for `)
	// a public key login ends with the key type and fingerprint, written by sshd
	reAccepted = regexp.MustCompile(`^Accepted (?:password|publickey|keyboard-interactive/pam) for (.+) from ` + addrRe + ` port \d+(?: ssh2)?(?:: [A-Z0-9-]+(?:-CERT)? SHA256:[A-Za-z0-9+/=]+(?: ID .*)?)?\s*$`)
)

// maxDetail caps a user name or path kept as an event's detail.
const maxDetail = 120

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return event.Clean(s[:n])
}

// ParseSSH reads one sshd line from auth.log (RFC 3339 or classic syslog time).
func ParseSSH(line string, now time.Time) (event.Event, bool) {
	line = strings.ToValidUTF8(line, "�")
	loc := reSSHProg.FindStringIndex(line)
	if loc == nil {
		return event.Event{}, false
	}
	msg := line[loc[1]:]
	for _, r := range sshRules {
		m := r.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		a, err := netip.ParseAddr(m[r.addr])
		if err != nil {
			return event.Event{}, false
		}
		detail := r.detail
		if r.user > 0 {
			detail = cut(m[r.user], maxDetail)
			if r.inv == -1 || (r.inv > 0 && strings.HasPrefix(m[r.inv], "invalid")) {
				detail = strings.TrimSpace("invalid user " + detail)
			}
		}
		return event.Event{Time: logTime(line[:loc[0]], now), Kind: event.SSH, IP: a.Unmap().String(),
			Detail: detail, Source: "sshd", Raw: event.Clean(line), Conn: m[r.addr+1], Tried: rePassword.MatchString(msg)}, true
	}
	return event.Event{}, false
}

// SSHLogin is a successful SSH login.
type SSHLogin struct {
	Time     int64
	User, IP string
}

// ParseSSHLogin reads an "Accepted … for USER from ADDR port" sshd line.
func ParseSSHLogin(line string, now time.Time) (SSHLogin, bool) {
	line = strings.ToValidUTF8(line, "�")
	loc := reSSHProg.FindStringIndex(line)
	if loc == nil {
		return SSHLogin{}, false
	}
	m := reAccepted.FindStringSubmatch(line[loc[1]:])
	if m == nil {
		return SSHLogin{}, false
	}
	a, err := netip.ParseAddr(m[2])
	if err != nil {
		return SSHLogin{}, false
	}
	return SSHLogin{Time: logTime(line[:loc[0]], now), User: cut(m[1], maxDetail), IP: a.Unmap().String()}, true
}

// logTime reads the time at the start of a syslog line ("<time> <host>"): RFC 3339,
// or "Jan _2 15:04:05" in local time, in now's year (the year before when that
// would be more than a day ahead). Unreadable: now.
func logTime(head string, now time.Time) int64 {
	if i := strings.IndexByte(head, ' '); i > 0 {
		if t, err := time.Parse(time.RFC3339Nano, head[:i]); err == nil {
			return t.Unix()
		}
	}
	if len(head) >= 15 {
		if t, err := time.ParseInLocation(time.Stamp, head[:15], time.Local); err == nil {
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t.Unix()
		}
	}
	return now.Unix()
}
