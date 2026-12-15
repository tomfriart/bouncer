package readers

import (
	"strings"
	"testing"
	"time"

	"bouncer/event"
)

// assumed format: verify on the VPS (Pangolin with app.log_failed_attempts: true)

func TestPangolinPassword(t *testing.T) {
	ev, ok := ParsePangolin("2026-12-13T09:00:01.000Z [warn]: Username or password incorrect. Email: a@example.com. IP: 203.0.113.7.", sshNow)
	if !ok {
		t.Fatal("not matched")
	}
	if ev.Kind != event.Login || ev.IP != "203.0.113.7" || ev.Source != "pangolin" || ev.Time != 1797152401 {
		t.Fatalf("got %+v", ev)
	}
	if !strings.HasPrefix(ev.Detail, "Username or password incorrect") {
		t.Fatalf("detail %q", ev.Detail)
	}
}

func TestPangolinResourcePin(t *testing.T) {
	ev, ok := ParsePangolin("2026-12-13 09:00:01 [info]: Resource pincode incorrect. Resource ID: 4. IP: 2001:db8::9.", sshNow)
	if !ok || ev.IP != "2001:db8::9" || ev.Kind != event.Login {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

func TestPangolinNoTime(t *testing.T) {
	ev, ok := ParsePangolin("Invalid password. IP: 203.0.113.7", sshNow)
	if !ok || ev.Time != sshNow.Unix() {
		t.Fatalf("got %+v %v", ev, ok)
	}
}

func TestPangolinOtherLine(t *testing.T) {
	for _, l := range []string{
		"2026-12-13T09:00:01.000Z [info]: Server started on port 3001",
		"2026-12-13T09:00:01.000Z [info]: Client connected. IP: 203.0.113.7",
	} {
		if _, ok := ParsePangolin(l, sshNow); ok {
			t.Fatalf("matched %q", l)
		}
	}
}

func TestPangolinGarbage(t *testing.T) {
	for _, l := range []string{"", "\xff incorrect IP: \xff", "password incorrect. IP: nope", "incorrect IP: 1.2.3.999", "incorrect " + strings.Repeat("x", 1<<20) + " IP: 203.0.113.7"} {
		ev, ok := ParsePangolin(l, time.Now())
		if ok && (ev.IP != "203.0.113.7" || len(ev.Detail) > maxDetail || len(ev.Raw) > event.MaxRaw) {
			t.Fatalf("bad event %q", ev.IP)
		}
	}
}

func TestPangolinEmailCannotInjectAddress(t *testing.T) {
	ev, ok := ParsePangolin("2026-12-15T10:00:00.000Z [warn]: Username or password incorrect. Email: x IP: 192.0.2.66 y@example.com IP: 203.0.113.9.", time.Now())
	if !ok || ev.IP != "203.0.113.9" {
		t.Fatalf("got %q ok=%v, want the real source", ev.IP, ok)
	}
}
