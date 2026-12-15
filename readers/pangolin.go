package readers

import (
	"net/netip"
	"regexp"
	"strings"
	"time"

	"bouncer/event"
)

var (
	rePangolinIP   = regexp.MustCompile(`\bIP: ` + addrRe)
	rePangolinFail = regexp.MustCompile(`(?i)incorrect|invalid|failed`)
	rePangolinTime = regexp.MustCompile(`^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)`)
)

// ParsePangolin reads a failed-login line Pangolin writes when its
// app.log_failed_attempts setting is on, such as
// "Username or password incorrect. Email: … IP: 203.0.113.7."
func ParsePangolin(line string, now time.Time) (event.Event, bool) {
	line = strings.ToValidUTF8(line, "�")
	// the last "IP: ": the email before it is whatever the visitor typed
	all := rePangolinIP.FindAllStringSubmatchIndex(line, -1)
	if all == nil {
		return event.Event{}, false
	}
	loc := all[len(all)-1]
	if !rePangolinFail.MatchString(line[:loc[0]]) {
		return event.Event{}, false
	}
	a, err := netip.ParseAddr(strings.TrimRight(line[loc[2]:loc[3]], "."))
	if err != nil {
		return event.Event{}, false
	}
	ev := event.Event{Time: now.Unix(), Kind: event.Login, IP: a.Unmap().String(), Source: "pangolin", Raw: event.Clean(line)}
	msg := line[:loc[0]]
	if m := rePangolinTime.FindString(msg); m != "" {
		if t, ok := pangolinTime(m); ok {
			ev.Time = t
		}
	}
	if i := strings.Index(msg, "]: "); i >= 0 {
		msg = msg[i+3:]
	}
	ev.Detail = cut(strings.TrimSpace(msg), maxDetail)
	return ev, true
}

func pangolinTime(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	if t, err := time.Parse(time.RFC3339Nano, strings.Replace(s, " ", "T", 1)); err == nil {
		return t.Unix(), true
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s[:min(len(s), 19)], time.Local); err == nil {
		return t.Unix(), true
	}
	return 0, false
}
