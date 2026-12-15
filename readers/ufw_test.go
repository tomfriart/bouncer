package readers

import (
	"strings"
	"testing"
	"time"
)

var ufwNow = time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)

func TestParseUFW(t *testing.T) {
	for _, c := range []struct {
		line, ip, detail string
	}{
		// rsyslog's default (RFC 3339) and classic syslog time; IPv4 and IPv6; UDP
		{"2026-12-15T13:01:02.123456+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= MAC=96:00:01:02:03:04:d2:74:7f:6e:37:e3:08:00 SRC=203.0.113.9 DST=198.51.100.1 LEN=44 TOS=0x00 PREC=0x00 TTL=243 ID=54321 PROTO=TCP SPT=40000 DPT=23 WINDOW=1024 RES=0x00 SYN URGP=0", "203.0.113.9", "tcp/23"},
		{"Dec 15 13:01:02 vps kernel: [1234567.890123] [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.10 DST=198.51.100.1 LEN=40 TOS=0x00 PREC=0x00 TTL=50 ID=1 PROTO=TCP SPT=1 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0", "203.0.113.10", "tcp/3389"},
		{"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=2001:0db8:0000:0000:0000:0000:0000:0007 DST=2001:db8::1 LEN=60 TC=0 HOPLIMIT=50 FLOWLBL=0 PROTO=TCP SPT=1 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0", "2001:db8::7", "tcp/22"},
		{"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.11 DST=198.51.100.1 LEN=78 TOS=0x00 PREC=0x00 TTL=50 ID=1 PROTO=UDP SPT=5353 DPT=161 LEN=58", "203.0.113.11", "udp/161"},
		{"2026-12-15T13:01:02+00:00 vps kernel: [UFW LIMIT BLOCK] IN=eth0 OUT= MAC=00 SRC=203.0.113.12 DST=198.51.100.1 LEN=60 PROTO=TCP SPT=1 DPT=2222 WINDOW=1 RES=0x00 SYN URGP=0", "203.0.113.12", "tcp/2222"},
	} {
		ev, ok := ParseUFW(c.line, ufwNow)
		if !ok || ev.IP != c.ip || ev.Detail != c.detail || ev.Kind != "scan" || ev.Source != "ufw" {
			t.Errorf("%q: got %+v ok=%v", c.line[:40], ev, ok)
		}
	}
	ev, _ := ParseUFW("2026-12-15T13:01:02.5+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=1 DPT=23 SYN URGP=0", ufwNow)
	if ev.Time != time.Date(2026, 12, 15, 13, 1, 2, 0, time.UTC).Unix() {
		t.Errorf("time %d", ev.Time)
	}
}

// Only new inbound attempts count: UFW also blocks and logs leftover packets of
// the server's own connections (ACK, RST, FIN), and counting those would ban
// servers it talks to.
func TestParseUFWOnlyNewInbound(t *testing.T) {
	for _, l := range []string{
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=443 DPT=51234 WINDOW=0 RES=0x00 ACK RST URGP=0",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=443 DPT=51234 WINDOW=0 RES=0x00 ACK FIN URGP=0",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=443 DPT=51234 WINDOW=0 RES=0x00 ACK SYN URGP=0",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN= OUT=eth0 SRC=198.51.100.1 DST=203.0.113.9 PROTO=TCP SPT=1 DPT=25 SYN URGP=0",      // outgoing
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT=docker0 SRC=203.0.113.9 DST=172.31.0.2 PROTO=TCP SPT=1 DPT=80 SYN URGP=0", // forwarded
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW ALLOW] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=1 DPT=443 SYN URGP=0",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW AUDIT] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=1 DPT=443 SYN URGP=0",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=ICMP TYPE=8 CODE=0 ID=1 SEQ=1",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=not-an-ip DST=198.51.100.1 PROTO=TCP SPT=1 DPT=23 SYN URGP=0",
		"2026-12-15T13:01:02+00:00 vps sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
		"2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=1 DPT=99999 SYN URGP=0",
	} {
		if ev, ok := ParseUFW(l, ufwNow); ok {
			t.Errorf("counted %q as %+v", l[43:90], ev)
		}
	}
}

// A user name can't reach this log, but a hostile line must still never choose
// the address: SRC= is taken from the kernel's fields, the first one.
func TestParseUFWHostile(t *testing.T) {
	long := "2026-12-15T13:01:02+00:00 vps kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.9 DST=198.51.100.1 PROTO=TCP SPT=1 DPT=23 SYN URGP=0 " + strings.Repeat("x", 1<<20)
	if ev, ok := ParseUFW(long, ufwNow); !ok || len(ev.Raw) > 1000 {
		t.Fatalf("long line: ok=%v raw %d bytes", ok, len(ev.Raw))
	}
}
