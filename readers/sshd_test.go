package readers

import (
	"strings"
	"testing"
	"time"

	"bouncer/event"
)

var sshNow = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

func TestParseSSH(t *testing.T) {
	cases := []struct {
		name, line, ip, detail string
	}{
		{"failed password", "2026-12-13T10:00:01.123456+01:00 vps sshd[12]: Failed password for root from 203.0.113.5 port 50122 ssh2", "203.0.113.5", "root"},
		{"failed invalid", "2026-12-13T10:00:01+01:00 vps sshd[12]: Failed password for invalid user admin from 203.0.113.6 port 1 ssh2", "203.0.113.6", "invalid user admin"},
		{"failed publickey", "2026-12-13T10:00:01+01:00 vps sshd-session[9]: Failed publickey for git from 2001:db8::7 port 1 ssh2", "2001:db8::7", "git"},
		{"invalid user", "2026-12-13T10:00:01+01:00 vps sshd[12]: Invalid user oracle from 198.51.100.9 port 4242", "198.51.100.9", "invalid user oracle"},
		{"invalid empty user", "2026-12-13T10:00:01+01:00 vps sshd[12]: Invalid user  from 198.51.100.9 port 4242", "198.51.100.9", "invalid user"},
		{"closed preauth", "2026-12-13T10:00:01+01:00 vps sshd[12]: Connection closed by authenticating user root 203.0.113.8 port 6 [preauth]", "203.0.113.8", "root"},
		{"disconnected", "2026-12-13T10:00:01+01:00 vps sshd[12]: Disconnected from invalid user test 203.0.113.9 port 7 [preauth]", "203.0.113.9", "invalid user test"},
		{"negotiate", "2026-12-13T10:00:01+01:00 vps sshd[12]: Unable to negotiate with 192.0.2.10 port 8: no matching key exchange method found.", "192.0.2.10", "negotiate"},
		{"banner", "2026-12-13T10:00:01+01:00 vps sshd[12]: banner exchange: Connection from 192.0.2.11 port 9: invalid format", "192.0.2.11", "banner"},
	}
	want := time.Date(2026, 12, 13, 9, 0, 1, 0, time.UTC).Unix()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ev, ok := ParseSSH(c.line, sshNow)
			if !ok {
				t.Fatal("not matched")
			}
			if ev.Kind != event.SSH || ev.IP != c.ip || ev.Detail != c.detail || ev.Source != "sshd" {
				t.Fatalf("got %+v", ev)
			}
			if ev.Time != want {
				t.Fatalf("time %d, want %d", ev.Time, want)
			}
			if ev.Raw == "" {
				t.Fatal("raw empty")
			}
		})
	}
}

func TestParseSSHSyslogTime(t *testing.T) {
	ev, ok := ParseSSH("Dec 13 10:00:01 vps sshd[12]: Invalid user x from 203.0.113.5 port 1", sshNow)
	if !ok {
		t.Fatal("not matched")
	}
	if want := time.Date(2026, 12, 13, 10, 0, 1, 0, time.Local).Unix(); ev.Time != want {
		t.Fatalf("time %d, want %d", ev.Time, want)
	}
}

func TestSyslogYearRollover(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 5, 0, 0, time.Local)
	ev, ok := ParseSSH("Dec 31 23:59:00 vps sshd[12]: Invalid user x from 203.0.113.5 port 1", now)
	if !ok {
		t.Fatal("not matched")
	}
	if want := time.Date(2026, 12, 31, 23, 59, 0, 0, time.Local).Unix(); ev.Time != want {
		t.Fatalf("time %d, want %d", ev.Time, want)
	}
}

func TestParseSSHAccepted(t *testing.T) {
	if _, ok := ParseSSH("2026-12-13T10:00:01+01:00 vps sshd[12]: Accepted publickey for tom from 203.0.113.5 port 1 ssh2", sshNow); ok {
		t.Fatal("accepted login counted")
	}
}

func TestParseSSHOtherProgram(t *testing.T) {
	if _, ok := ParseSSH("2026-12-13T10:00:01+01:00 vps cron[1]: Invalid user x from 203.0.113.5 port 1", sshNow); ok {
		t.Fatal("line from another program counted")
	}
}

func TestParseSSHGarbage(t *testing.T) {
	for _, l := range []string{
		"",
		"\xff\xfe sshd[1]: Invalid user \xff from 203.0.113.5 port 1",
		"2026-12-13T10:00:01+01:00 vps sshd[12]: Invalid user x from not.an.ip port 1",
		"2026-12-13T10:00:01+01:00 vps sshd[12]: Invalid user x from 999.1.1.1 port 1",
		"2026-12-13T10:00:01+01:00 vps sshd[12]: Invalid user " + strings.Repeat("a", 1<<20) + " from 203.0.113.5 port 1",
	} {
		ev, ok := ParseSSH(l, sshNow)
		if ok && (ev.IP != "203.0.113.5" || len(ev.Raw) > event.MaxRaw || len(ev.Detail) > 200) {
			t.Fatalf("bad event from garbage: ip %q raw %d detail %d", ev.IP, len(ev.Raw), len(ev.Detail))
		}
		if ok && strings.Contains(l, "not.an.ip") {
			t.Fatal("non-address accepted")
		}
	}
}

func sshLine(msg string) string { return "2026-12-13T10:00:01+01:00 vps sshd[12]: " + msg }

func TestParseSSHInvalidUserDetail(t *testing.T) {
	for _, l := range []string{
		"Invalid user admin from 203.0.113.5 port 1",
		"Failed password for invalid user admin from 203.0.113.5 port 1 ssh2",
		"Connection closed by invalid user admin 203.0.113.5 port 1 [preauth]",
		"Disconnected from invalid user admin 203.0.113.5 port 1 [preauth]",
	} {
		ev, ok := ParseSSH(sshLine(l), sshNow)
		if !ok || ev.Detail != "invalid user admin" {
			t.Errorf("%q: got %q %v", l, ev.Detail, ok)
		}
	}
	if ev, _ := ParseSSH(sshLine("Failed password for root from 203.0.113.5 port 1 ssh2"), sshNow); ev.Detail != "root" {
		t.Errorf("root: %q", ev.Detail)
	}
}

func TestParseSSHMaxAuth(t *testing.T) {
	ev, ok := ParseSSH(sshLine("error: maximum authentication attempts exceeded for invalid user pi from 203.0.113.5 port 22 ssh2 [preauth]"), sshNow)
	if !ok || ev.Kind != event.SSH || ev.IP != "203.0.113.5" || ev.Detail != "invalid user pi" {
		t.Fatalf("got %+v %v", ev, ok)
	}
	ev, ok = ParseSSH(sshLine("error: maximum authentication attempts exceeded for root from 203.0.113.6 port 22 ssh2 [preauth]"), sshNow)
	if !ok || ev.Detail != "root" {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

func TestParseSSHBadProtocol(t *testing.T) {
	ev, ok := ParseSSH(sshLine("Bad protocol version identification 'GET / HTTP/1.1' from 198.51.100.3 port 40000"), sshNow)
	if !ok || ev.IP != "198.51.100.3" || ev.Detail != "bad protocol" {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

func TestParseSSHLogin(t *testing.T) {
	l, ok := ParseSSHLogin(sshLine("Accepted publickey for deploy from 203.0.113.7 port 5000 ssh2: ED25519 SHA256:abc"), sshNow)
	if !ok || l.User != "deploy" || l.IP != "203.0.113.7" || l.Time != 1797152401 {
		t.Fatalf("got %+v %v", l, ok)
	}
	if _, ok := ParseSSHLogin(sshLine("Failed password for root from 203.0.113.5 port 1 ssh2"), sshNow); ok {
		t.Fatal("failed line read as login")
	}
	if _, ok := ParseSSH(sshLine("Accepted password for deploy from 203.0.113.7 port 5000 ssh2"), sshNow); ok {
		t.Fatal("accepted line read as a failure")
	}
}

// A client chooses its user name; sshd logs it verbatim, spaces included.
// The address is always the one sshd appends at the end.
func TestSSHUserNameCannotInjectAddress(t *testing.T) {
	const evil = "admin from 192.0.2.66 port 1"
	lines := []string{
		"Invalid user " + evil + " from 203.0.113.9 port 5555",
		"Failed password for invalid user " + evil + " from 203.0.113.9 port 5555 ssh2",
		"Failed password for " + evil + " from 203.0.113.9 port 5555 ssh2",
		"Connection closed by invalid user admin 192.0.2.66 port 1 203.0.113.9 port 5555 [preauth]",
		"Disconnected from invalid user admin 192.0.2.66 port 1 203.0.113.9 port 5555 [preauth]",
		"error: maximum authentication attempts exceeded for invalid user " + evil + " from 203.0.113.9 port 5555 ssh2 [preauth]",
		"Bad protocol version identification 'x from 192.0.2.66 port 1' from 203.0.113.9 port 5555",
	}
	for _, l := range lines {
		ev, ok := ParseSSH("2026-12-15T10:00:00.000000+00:00 vps sshd[1]: "+l, time.Now())
		if !ok || ev.IP != "203.0.113.9" {
			t.Errorf("%q: got %q ok=%v, want the real source", l, ev.IP, ok)
		}
	}
	if l, ok := ParseSSHLogin("2026-12-15T10:00:00.000000+00:00 vps sshd[1]: Accepted password for "+evil+" from 203.0.113.9 port 5555 ssh2", time.Now()); !ok || l.IP != "203.0.113.9" {
		t.Errorf("login: got %+v ok=%v", l, ok)
	}
}
