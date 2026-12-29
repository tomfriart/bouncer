package detect

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"bouncer/event"
	"bouncer/readers"
)

// What the rules that add up take a request for: the same request again adds
// nothing, and some requests never count.

// Asked is what a web request was for: a site name, and a page without the
// ids in it. What browsers ask any name for by themselves is its front page.
type Asked struct {
	Host string `json:"host"`
	Page string `json:"page"`
}

// AskedFor is what an event's request was for. A line from before 0.28 that
// couldn't be read again only has its detail.
func AskedFor(ev event.Event) Asked {
	host, page := ev.Host, ev.Page
	if host == "" && page == "" {
		switch ev.Kind {
		case event.NoHost, event.TrapName:
			host = readers.SiteName(ev.Detail)
		case event.Web:
			_, page, _ = strings.Cut(ev.Detail, " ")
		default:
			page = ev.Detail
		}
		page = strings.ToLower(page)
	}
	if Harmless(page) {
		return Asked{host, "/"}
	}
	return Asked{host, Page(page)}
}

// Harmless: what browsers, phones and polite crawlers ask any name for.
func Harmless(page string) bool {
	switch page {
	case "", "/", "/robots.txt", "/sitemap.xml", "/security.txt", "/ads.txt":
		return true
	}
	if strings.HasPrefix(page, "/.well-known/") {
		return !HiddenFile(page)
	}
	return (strings.HasPrefix(page, "/favicon") || strings.HasPrefix(page, "/apple-touch-icon")) && strings.LastIndexByte(page, '/') == 0
}

// Page is a path (lower case) without its ids: "/rooms/!a:example.org/send/12"
// is "/rooms/*/send/*".
func Page(page string) string {
	parts := strings.Split(page, "/")
	for i, p := range parts {
		if isID(p) {
			parts[i] = "*"
		}
	}
	return strings.Join(parts, "/")
}

// isID: a number, 16 or more hex digits, a Matrix room, user or event
// ("!room:server", "%21room%3aserver"), or anything very long.
func isID(s string) bool {
	if len(s) > 40 {
		return true
	}
	number, hex, mark := s != "", len(s) >= 16, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if mark && (c == '.' || c == ':') {
			return true
		}
		if c < '0' || c > '9' {
			number = false
			hex = hex && (c >= 'a' && c <= 'f' || c == '-')
		}
		mark = mark || c == '!' || c == '$' || c == '%' || c == ':'
	}
	return number || hex
}

var pageFiles = []string{".js", ".mjs", ".css", ".map", ".json", ".webmanifest", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
	".woff", ".woff2", ".ttf", ".otf", ".eot"}

// PageFile: a script, style, image or font, or the data a page loads. A
// hidden file is none.
func PageFile(page string) bool {
	return slices.Contains(pageFiles, path.Ext(page)) && !HiddenFile(page)
}

// MailName: a name phones and mail programs try by themselves under the
// domain of a mail address.
func MailName(host string) bool {
	for _, p := range []string{"autodiscover.", "autoconfig.", "mta-sts.", "openpgpkey."} {
		if strings.HasPrefix(host, p) {
			return true
		}
	}
	return false
}

// MailPage: what phones and mail programs ask for there. Anything else is
// someone trying the name.
func MailPage(page string) bool {
	if Harmless(page) {
		return true
	}
	for _, p := range []string{"/autodiscover", "/mail/config-v", "/microsoft-server-activesync", "/ews/", "/mapi/", "/oab/", "/rpc/"} {
		if strings.HasPrefix(page, p) {
			return true
		}
	}
	return false
}

// sshGrace: how long one SSH connection can last without a login (sshd's
// LoginGraceTime); the same port after that is another connection.
const sshGrace = 120

// sshTries says what each SSH line counts as, by event id; a line that isn't
// in it counts for nothing. A refused password is a try by itself. The other
// lines of its connection only describe it; a connection without one is one
// try. evs oldest first.
func sshTries(evs []Stored) map[int64]string {
	type conn struct {
		start int64
		tried bool
		rest  []int64
	}
	open := map[string]*conn{}
	out := map[int64]string{}
	done := func(c *conn) {
		if !c.tried {
			for _, id := range c.rest {
				out[id] = fmt.Sprint("connection ", c.rest[0])
			}
		}
	}
	for _, ev := range evs {
		if ev.Kind != event.SSH {
			continue
		}
		if ev.Conn == "" || ev.Tried {
			out[ev.ID] = fmt.Sprint("try ", ev.ID)
		}
		if ev.Conn == "" {
			continue
		}
		k := ev.IP + " " + ev.Conn
		c := open[k]
		if c == nil || ev.Time > c.start+sshGrace {
			if c != nil {
				done(c)
			}
			c = &conn{start: ev.Time}
			open[k] = c
		}
		if ev.Tried {
			c.tried = true
		} else {
			c.rest = append(c.rest, ev.ID)
		}
	}
	for _, c := range open {
		done(c)
	}
	return out
}

// number says how many: "1 refused page", "12 refused pages".
func number(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// different is number for things counted once each: "12 different refused pages".
func different(n int, one, many string) string { return number(n, one, "different "+many) }

// namesAsked says requests for unknown names: each name once, or how many
// different requests for how many names. under: "" or " under your domains".
func namesAsked(w []Stored, n int, under string) string {
	hosts := map[string]bool{}
	for _, ev := range w {
		hosts[AskedFor(ev.Event).Host] = true
	}
	if len(hosts) == n {
		return different(n, "unknown name", "unknown names") + under
	}
	return different(n, "request", "requests") + " for " + number(len(hosts), "unknown name", "unknown names") + under
}

// sameRequest: how many seconds two programs may differ about one request.
const sameRequest = 5

// notIn leaves out the events that are also in blocked: the same page at about
// the same time.
func notIn(evs, blocked []Stored) []Stored {
	at := map[string][]int64{}
	for _, b := range blocked {
		pg := AskedFor(b.Event).Page
		at[pg] = append(at[pg], b.Time)
	}
	out := make([]Stored, 0, len(evs))
	for _, ev := range evs {
		if !slices.ContainsFunc(at[AskedFor(ev.Event).Page], func(t int64) bool { return max(t-ev.Time, ev.Time-t) <= sameRequest }) {
			out = append(out, ev)
		}
	}
	return out
}
