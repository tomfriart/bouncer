package triage

import (
	"fmt"
	"testing"

	"bouncer/readers"
)

// PerplexityBot's User-Agent holds "plex": a crawler with nothing answered is
// a "known client: Plex app", so a person.
func TestBugClientByUAAlone(t *testing.T) {
	p := New()
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"
	for i := 0; i < 5; i++ {
		p.Saw(readers.Request{IP: "203.0.113.20", Host: "example.com", Path: fmt.Sprintf("/x%d", i), Status: 403, Proto: "HTTP/1.1", Scheme: "https", UA: ua, Site: true, Time: 1000 + int64(i)})
	}
	if g := p.Get(key("203.0.113.20"), 1010); len(g.Clients) != 0 || g.Answered != 0 || g.BotUA != 5 {
		t.Fatalf("crawler taken for an app by its User-Agent: %+v", g)
	}
}

// A scanner probing Exchange autodiscover on a site that redirects every
// unknown path to its login page (302) becomes a "known client: mail
// client", and 10 redirects make "got 10 answers": a person.
func TestBugRedirectsMakeAPerson(t *testing.T) {
	p := New()
	rules := readers.WebRules{Request: p.Saw}
	paths := []string{"/autodiscover/autodiscover.json", "/admin", "/wp-login.php", "/phpmyadmin/", "/manager/html", "/console", "/actuator", "/api/v1/pods", "/owa/", "/ecp/"}
	for i, path := range paths {
		line := fmt.Sprintf(`{"ClientAddr":"198.51.100.30:5555","RequestHost":"app.example.com","RequestPath":%q,"RequestMethod":"GET","RouterName":"app@docker","DownstreamStatus":302,"StartUTC":"2026-12-20T10:00:%02dZ","request_User-Agent":"Mozilla/5.0","RequestProtocol":"HTTP/1.1","RequestScheme":"https"}`, path, i)
		readers.ParseTraefik(line, rules)
	}
	var now int64 = 1797760000 // after the lines
	if g := p.Get(key("198.51.100.30"), now); g.Requests != 10 || g.Answered != 0 || len(g.Clients) != 0 || len(g.Logins) != 0 {
		t.Fatalf("redirects counted as answers: %+v", g)
	}
}

// The profile is a tumbling 24 h window: one request 24 h after the first
// throws away a login seen an hour ago.
func TestBugProfileResetDropsRecentLogin(t *testing.T) {
	p := New()
	var t0 int64 = 100000
	p.Saw(readers.Request{IP: "203.0.113.21", Site: true, Answered: true, Path: "/", Proto: "HTTP/2.0", Time: t0})
	p.Saw(readers.Request{IP: "203.0.113.21", Site: true, Answered: true, Path: "/users/authenticatebyname", Login: "Jellyfin", Proto: "HTTP/2.0", Time: t0 + 23*3600})
	p.Saw(readers.Request{IP: "203.0.113.21", Site: true, Path: "/x", Status: 401, Proto: "HTTP/2.0", Time: t0 + Window + 10})
	if g := p.Get(key("203.0.113.21"), t0+Window+10); len(g.Logins) == 0 {
		t.Fatalf("login from 1 h ago lost: %+v", g)
	}
}

// "bot" in a phone's brand is no bot, and an uptime monitor is a known one.
func TestBotWordInsideAName(t *testing.T) {
	for ua, bot := range map[string]bool{
		"Mozilla/5.0 (Linux; Android 13; CUBOT KINGKONG 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36": false,
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)":                                                       true,
		"Mozilla/5.0 (Linux; Android 13; CUBOT) AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0)":                         true,
	} {
		if got := botUA(ua); got != bot {
			t.Errorf("%s: %v", ua, got)
		}
	}
	r := readers.Request{Site: true, Answered: true, Status: 200, Path: "/", UA: "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"}
	if c := Client(r); c != "UptimeRobot" {
		t.Errorf("UptimeRobot is %q", c)
	}
}
