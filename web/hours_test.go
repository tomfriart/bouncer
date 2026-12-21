package web

import (
	"strings"
	"testing"
)

// Statistics links to Bans for its 90-day and 1-year periods.
func TestBansHoursLong(t *testing.T) {
	v := setup(t)
	for _, h := range []string{"720", "2160", "8760"} {
		if w := v.do("GET", "/api/v1/bans?offset=0&limit=5&hours="+h, "", lan, nil); w.Code != 200 {
			t.Errorf("hours=%s: %d %s", h, w.Code, w.Body.String())
		}
	}
	if w := v.do("GET", "/api/v1/bans?offset=0&limit=5&hours=0", "", lan, nil); w.Code != 400 {
		t.Errorf("hours=0: %d", w.Code)
	}
}

// "203.0.113.5/16" is a typo more often than a wish to ban 65,536 addresses: refused, with both readings.
func TestHostBitsRefused(t *testing.T) {
	v := setup(t)
	for _, c := range []struct{ path, body string }{
		{"/api/v1/bans", `{"network":"203.0.113.5/16"}`},
		{"/api/v1/allow", `{"network":"198.51.100.7/24"}`},
	} {
		w := v.do("POST", c.path, c.body, lan, nil)
		if w.Code != 400 || !strings.Contains(w.Body.String(), "did you mean") {
			t.Errorf("%s %s: %d %s", c.path, c.body, w.Code, w.Body.String())
		}
	}
	if w := v.do("POST", "/api/v1/bans", `{"network":"203.0.113.0/24"}`, lan, nil); w.Code != 201 {
		t.Errorf("a clean /24: %d %s", w.Code, w.Body.String())
	}
}
