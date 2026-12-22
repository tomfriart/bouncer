package readers

import (
	"encoding/json"
	"strings"
	"testing"

	"bouncer/event"
)

// A web event keeps the name and the page it asked for, as sites are compared.
func TestTraefikKeepsNameAndPage(t *testing.T) {
	for _, c := range []struct {
		fields     map[string]any
		kind       event.Kind
		host, page string
	}{
		{map[string]any{"RequestHost": "Old.Example.com:443", "RequestPath": "/Blog/?x=1"}, event.NoHost, "old.example.com", "/blog/"},
		{map[string]any{"RequestHost": "app.example.com", "RouterName": "app@http", "RequestPath": "/Missing", "DownstreamStatus": 404}, event.Web, "app.example.com", "/missing"},
		{map[string]any{"RequestHost": "app.example.com", "RouterName": "app@http", "RequestPath": "/.env", "DownstreamStatus": 404}, event.Probe, "app.example.com", "/.env"},
		{map[string]any{"RequestHost": "192.0.2.1", "RequestPath": "/", "request_User-Agent": "zgrab/0.x"}, event.Agent, "192.0.2.1", "/"},
		{map[string]any{"RequestHost": "", "RequestPath": ""}, event.NoHost, "", ""},
	} {
		ev, ok := parse02(t, jline(c.fields), rules02)
		if !ok || ev.Kind != c.kind || ev.Host != c.host || ev.Page != c.page {
			t.Errorf("%v: %s host %q page %q, want %s %q %q", c.fields, ev.Kind, ev.Host, ev.Page, c.kind, c.host, c.page)
		}
	}
	// what they are never holds more than the database needs
	ev, _ := parse02(t, jline(map[string]any{"RequestHost": strings.Repeat("h", 500), "RequestPath": "/" + strings.Repeat("é", 500)}), rules02)
	if len(ev.Host) > 200 || len(ev.Page) > 200 || !strings.HasPrefix(ev.Page, "/éé") || strings.Contains(ev.Page, "�") {
		t.Errorf("host %d bytes, page %d bytes: %q", len(ev.Host), len(ev.Page), ev.Page)
	}
}

// Kept lines are cut at 1,000 bytes: the name and page are read all the same.
func TestAskedReadsCutLines(t *testing.T) {
	line := func(path, ua string) string { // the fields in Traefik's own order
		p, _ := json.Marshal(path)
		return `{"ClientAddr":"203.0.113.5:1","DownstreamStatus":404,"RequestHost":"Old.Example.com","RequestMethod":"GET","RequestPath":` + string(p) +
			`,"RouterName":"","request_User-Agent":"` + ua + `","time":"2026-12-20T10:00:00Z"}`
	}
	for name, c := range map[string]struct{ line, page string }{
		"whole":                  {line(`/a "quoted"/é?x=1`, "x"), `/a "quoted"/é`},
		"cut in its User-Agent":  {line(`/a "quoted"/é?x=1`, strings.Repeat("x", 1200)), `/a "quoted"/é`},
		"cut in its path":        {line("/"+strings.Repeat("Ab", 700), "x"), "/" + strings.Repeat("ab", 99) + "a"},
		"cut inside an escape":   {line("/"+strings.Repeat("\\", 700), "x"), "/" + strings.Repeat("\\", 199)},
		"cut in the query":       {line("/page?"+strings.Repeat("q", 1200), "x"), "/page"},
		"no path in what's left": {`{"RequestHost":"old.example.com","Request`, ""},
	} {
		raw := event.Clean(c.line)
		if host, page := Asked(raw); host != "old.example.com" || page != c.page {
			t.Errorf("%s: %q %q, want page %q", name, host, page, c.page)
		}
		if name == "whole" || len(c.line) <= event.MaxRaw || !json.Valid([]byte(c.line)) {
			continue
		}
		ev, _ := ParseTraefik(c.line, rules02) // the reader sees the whole line, the upgrade what's left
		if host, page := Asked(raw); ev.Host != host || ev.Page != page {
			t.Errorf("%s: the reader says %q %q, the upgrade %q %q", name, ev.Host, ev.Page, host, page)
		}
	}
	for _, raw := range []string{"", "not json", `{"RequestHost":5}`, "\xff"} {
		if host, page := Asked(raw); host != "" || page != "" {
			t.Errorf("%q: %q %q", raw, host, page)
		}
	}
}

// Every line of one SSH connection carries its port; only a refused password is a try.
func TestSSHKeepsItsConnection(t *testing.T) {
	for _, c := range []struct {
		msg   string
		tried bool
	}{
		{"Invalid user admin from 203.0.113.5 port 50122", false},
		{"Failed password for invalid user admin from 203.0.113.5 port 50122 ssh2", true},
		{"Failed password for root from 203.0.113.5 port 50122 ssh2", true},
		{"Failed keyboard-interactive/pam for root from 203.0.113.5 port 50122 ssh2", true},
		{"Failed publickey for root from 203.0.113.5 port 50122 ssh2", false}, // an ssh agent offers several keys
		{"Connection closed by invalid user admin 203.0.113.5 port 50122 [preauth]", false},
		{"Disconnected from authenticating user root 203.0.113.5 port 50122 [preauth]", false},
		{"error: maximum authentication attempts exceeded for root from 203.0.113.5 port 50122 ssh2 [preauth]", false},
		{"Unable to negotiate with 203.0.113.5 port 50122: no matching key exchange method found. Their offer: x port 9", false},
		{"banner exchange: Connection from 203.0.113.5 port 50122: invalid format", false},
		{"Bad protocol version identification 'GET / port 9' from 203.0.113.5 port 50122", false},
		{"Invalid user from 192.0.2.1 port 9 from 203.0.113.5 port 50122", false}, // the name is the client's
	} {
		ev, ok := ParseSSH(sshLine(c.msg), sshNow)
		if !ok || ev.IP != "203.0.113.5" || ev.Conn != "50122" || ev.Tried != c.tried {
			t.Errorf("%q: %v conn %q tried %v", c.msg, ok, ev.Conn, ev.Tried)
		}
	}
}
