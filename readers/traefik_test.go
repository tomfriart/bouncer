package readers

import (
	"fmt"
	"testing"

	"bouncer/event"
)

var webRules = WebRules{ProbePaths: DefaultProbePaths, Ignore: DefaultIgnore}

func tline(ip, path string, status int) string {
	return fmt.Sprintf(`{"ClientHost":%q,"RequestHost":"app.example.com","RequestMethod":"GET","RequestPath":%q,"DownstreamStatus":%d,"StartUTC":"2026-12-13T09:00:01.5Z"}`, ip, path, status)
}

func mustWeb(t *testing.T, line string) event.Event {
	t.Helper()
	ev, ok := ParseTraefik(line, webRules)
	if !ok {
		t.Fatalf("not matched: %s", line)
	}
	if ev.Source != "traefik" || ev.Raw == "" || ev.Time != 1797152401 {
		t.Fatalf("got %+v", ev)
	}
	return ev
}

func TestProbeEnv(t *testing.T) {
	ev := mustWeb(t, tline("203.0.113.5", "/.env", 404))
	if ev.Kind != event.Probe || ev.Detail != "/.env" || ev.IP != "203.0.113.5" {
		t.Fatalf("got %+v", ev)
	}
}

func TestProbeAnyStatus(t *testing.T) {
	if ev := mustWeb(t, tline("203.0.113.5", "/wp-login.php", 200)); ev.Kind != event.Probe {
		t.Fatalf("got %+v", ev)
	}
}

func TestProbeCaseInsensitive(t *testing.T) {
	if ev := mustWeb(t, tline("203.0.113.5", "/PHPMyAdmin/index.html", 404)); ev.Kind != event.Probe {
		t.Fatalf("got %+v", ev)
	}
}

func TestWeb404(t *testing.T) {
	ev := mustWeb(t, tline("2001:db8::5", "/nothing-here", 404))
	if ev.Kind != event.Web || ev.Detail != "404 /nothing-here" || ev.IP != "2001:db8::5" {
		t.Fatalf("got %+v", ev)
	}
}

func TestIgnoredAuthPath(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/auth/login", 401), webRules); ok {
		t.Fatal("Pangolin auth path counted")
	}
}

func TestOK200(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/index.html", 200), webRules); ok {
		t.Fatal("200 counted")
	}
}

func TestServerErrorNotCounted(t *testing.T) {
	if _, ok := ParseTraefik(tline("203.0.113.5", "/x", 502), webRules); ok {
		t.Fatal("502 counted")
	}
}

func TestQueryStripped(t *testing.T) {
	ev := mustWeb(t, tline("203.0.113.5", "/index.php?x=1", 404))
	if ev.Kind != event.Probe || ev.Detail != "/index.php" {
		t.Fatalf("got %+v", ev)
	}
}

func TestXFFIgnored(t *testing.T) {
	l := `{"ClientHost":"203.0.113.5","request_X-Forwarded-For":"192.0.2.99","RequestPath":"/.env","DownstreamStatus":404,"StartUTC":"2026-12-13T09:00:01.5Z"}`
	if ev := mustWeb(t, l); ev.IP != "203.0.113.5" {
		t.Fatalf("ip %q", ev.IP)
	}
}

func TestTraefikGarbage(t *testing.T) {
	for _, l := range []string{
		"",
		"not json",
		`{"ClientHost":"","RequestPath":"/.env","DownstreamStatus":404}`,
		`{"ClientHost":"evil.example.com","RequestPath":"/.env","DownstreamStatus":404}`,
		`{"ClientHost":"203.0.113.5:4433","RequestPath":"/.env","DownstreamStatus":404}`,
		"{\"ClientHost\":\"203.0.113.5\",\"RequestPath\":\"/\xff.env\",\"DownstreamStatus\":\"x\"}",
	} {
		if ev, ok := ParseTraefik(l, webRules); ok {
			t.Fatalf("matched garbage %q: %+v", l, ev)
		}
	}
}

func TestTraefikMissingTimeUsesNow(t *testing.T) {
	ev, ok := ParseTraefik(`{"ClientHost":"203.0.113.5","RequestPath":"/.env","DownstreamStatus":404}`, webRules)
	if !ok || ev.Time == 0 {
		t.Fatalf("got %+v %v", ev, ok)
	}
}
