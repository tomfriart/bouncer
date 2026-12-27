package web

import (
	"fmt"
	"slices"
	"strings"

	"bouncer/detect"
	"bouncer/readers"
	"bouncer/store"
)

// What everyone's browser asks for and calls itself: an entry on the lists of
// certain evidence that matches one of these bans every visitor at once.
var (
	plainPages = []string{"/index.html", "/", "/assets/index-4f2a9c.js", "/static/css/main.css", "/css/style.css", "/js/app.js",
		"/images/logo.png", "/img/photo.jpg", "/fonts/inter.woff2", "/favicon.ico"}
	plainRequests = append([]string{"/search?q=hello world&page=2", "/api/items?limit=50&sort=name", "/login?next=/home", "/js/app.js?v=1.2.3"}, plainPages...)
	plainBrowsers = []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
		"Mozilla/5.0 (Linux; Android 16; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/29.0 Chrome/143.0.0.0 Mobile Safari/537.36",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 26_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
	}
)

const certChecker = "Mozilla/5.0 (compatible; Let's Encrypt validation server; +https://www.letsencrypt.org)"

// The widest networks that can be protected: a wider one leaves too few to ban.
const widest4, widest6 = 8, 16

// added are the entries of a list that weren't saved before: one from an older
// version never keeps other changes from being saved.
func added[T comparable](old, new []T) []T {
	return slices.DeleteFunc(slices.Clone(new), func(x T) bool { return slices.Contains(old, x) })
}

// tooBroad refuses a new entry that would ban everyone, or nobody any more.
func tooBroad(old, st store.Settings) error {
	short := func(s string) bool { return len(strings.TrimSpace(s)) < 3 }
	for _, p := range added(old.ProbePaths, st.ProbePaths) {
		for _, page := range plainPages {
			if readers.IsProbe(page, []string{p}) {
				return fmt.Errorf("probe paths: %q also matches ordinary pages such as %s: it would ban every visitor", p, page)
			}
		}
		if short(p) && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "*") {
			return fmt.Errorf("probe paths: %q is too short: it is in many ordinary addresses", p)
		}
	}
	for _, p := range added(old.WebIgnore, st.WebIgnore) {
		if p == "/" {
			return fmt.Errorf("ignored paths: %q is every page: no probe or error answer would count", p)
		}
	}
	for _, x := range added(old.Exploits, st.Exploits) {
		for _, q := range plainRequests {
			if strings.Contains(q, strings.ToLower(x)) {
				return fmt.Errorf("exploit strings: %q is also in ordinary requests such as %s: it would ban every visitor", x, q)
			}
		}
		if short(x) {
			return fmt.Errorf("exploit strings: %q is too short: it is in many ordinary requests", x)
		}
	}
	for _, a := range added(old.Agents, st.Agents) {
		in := func(ua string) bool { return strings.Contains(strings.ToLower(ua), strings.ToLower(a)) }
		switch {
		case slices.ContainsFunc(plainBrowsers, in):
			return fmt.Errorf("scanner tools: %q is in the name of ordinary browsers: it would ban every visitor", a)
		case in(certChecker):
			return fmt.Errorf("scanner tools: %q is in the name of Let's Encrypt, which checks your certificates", a)
		case short(a):
			return fmt.Errorf("scanner tools: %q is too short: it is in many names", a)
		}
	}
	for _, c := range added(old.WebCodes, st.WebCodes) {
		if c < 400 {
			return fmt.Errorf("web errors: %d is no error answer: give codes from 400 to 599", c)
		}
	}
	for _, e := range added(old.Protect, st.Protect) {
		p, err := detect.ParsePrefix(e)
		if err != nil {
			continue // a host name
		}
		if p.Addr().Is4() && p.Bits() < widest4 || p.Addr().Is6() && p.Bits() < widest6 {
			return fmt.Errorf("protected: %s is too wide, nobody in it could be banned: IPv4 networks must be /%d or smaller, IPv6 networks /%d or smaller", e, widest4, widest6)
		}
	}
	return nil
}
