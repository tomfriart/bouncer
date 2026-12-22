package readers

import (
	"encoding/json"
	"regexp"
	"strings"

	"bouncer/event"
)

// maxPage caps a site name and a page kept with an event.
const maxPage = 200

// asked is what a web request was for: the name as sites are compared, and the
// page in lower case without its query.
func asked(host, path string) (string, string) {
	page, _, _ := strings.Cut(path, "?")
	return whole(SiteName(strings.ToValidUTF8(host, "")), maxPage), whole(strings.ToLower(strings.ToValidUTF8(page, "")), maxPage)
}

// whole cuts s to n bytes, between two characters.
func whole(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// The two fields in a line that was cut; the last one may miss its end.
var (
	reAskedHost = regexp.MustCompile(`"RequestHost":"((?:[^"\\]|\\.)*)`)
	reAskedPath = regexp.MustCompile(`"RequestPath":"((?:[^"\\]|\\.)*)`)
)

// Asked reads what a kept line of Traefik's log was for, also from a line cut
// at event.MaxRaw. Both empty: not such a line.
func Asked(raw string) (host, page string) {
	var in struct{ RequestHost, RequestPath string }
	if len(raw) < event.MaxRaw && json.Unmarshal([]byte(raw), &in) == nil {
		return asked(in.RequestHost, in.RequestPath)
	}
	field := func(re *regexp.Regexp) string {
		m := re.FindStringSubmatch(raw)
		if m == nil {
			return ""
		}
		var s string
		json.Unmarshal([]byte(`"`+m[1]+`"`), &s) // whole escapes only: the pattern takes no half one
		return s
	}
	return asked(field(reAskedHost), field(reAskedPath))
}
