package triage

import (
	"fmt"
	"testing"

	"bouncer/readers"
)

// A person on a network whose owner name holds "palo alto" (Prisma Access /
// GlobalProtect egress) who logged in and is a regular is judged a bot.
func TestBugResearchBeatsPersonSigns(t *testing.T) {
	f := Facts{Owner: "Palo Alto Networks, Inc.", Regular: "regular visitor: 40 answered requests on 9 days", Count: 10, Need: 10}
	f.Logins = []string{"Jellyfin"}
	f.Answered, f.Requests, f.Sites, f.H2 = 50, 60, 60, 60
	if r := Judge(f); r.Verdict == Bot {
		t.Fatalf("person judged bot: %+v", r)
	}
}

// PerplexityBot's User-Agent holds "plex": a crawler with nothing answered is
// a "known client: Plex app", so a person.
func TestBugClientByUAAlone(t *testing.T) {
	p := New()
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)"
	for i := 0; i < 5; i++ {
		p.Saw(readers.Request{IP: "203.0.113.20", Host: "example.com", Path: fmt.Sprintf("/x%d", i), Status: 403, Proto: "HTTP/1.1", Scheme: "https", UA: ua, Site: true, Time: 1000 + int64(i)})
	}
	f := Facts{Profile: p.Get(key("203.0.113.20"), 1010), Hosting: true, Owner: "Example Cloud", Count: 40, Need: 40}
	if r := Judge(f); r.Verdict == Person {
		t.Fatalf("crawler judged a person by its User-Agent: %+v", r)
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
	f := Facts{Profile: p.Get(key("198.51.100.30"), now), Hosting: true, Owner: "Example Cloud", Count: 10, Need: 10}
	if r := Judge(f); r.Verdict == Person {
		t.Fatalf("redirected scanner judged a person: %+v", r)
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
