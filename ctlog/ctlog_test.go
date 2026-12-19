package ctlog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNames(t *testing.T) {
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RawQuery
		json.NewEncoder(w).Encode([]map[string]any{
			{"name_value": "old.example.com\nwww.example.com", "not_after": "2025-03-01T12:00:00"},
			{"name_value": "www.example.com", "not_after": "2027-03-01T12:00:00"}, // renewed: valid
			{"name_value": "*.example.com\nexample.com", "not_after": "2027-01-01T00:00:00"},
			{"name_value": "OLD.example.com", "not_after": "2025-06-01T00:00:00"},
			{"name_value": "other.example.net\nevil.example.com.example.net", "not_after": "2025-01-01T00:00:00"},
			{"name_value": "bad name.example.com", "not_after": "2025-01-01T00:00:00"},
		})
	}))
	defer srv.Close()
	c := Client{URL: srv.URL + "/", Now: func() time.Time { return time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC) }}
	names, err := c.Names(context.Background(), "Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(asked, "q=%25.example.com") || !strings.Contains(asked, "output=json") {
		t.Fatalf("asked %q", asked)
	}
	got := map[string]Name{}
	for _, n := range names {
		got[n.Name] = n
	}
	if len(got) != 3 {
		t.Fatalf("names %+v", names)
	}
	if n := got["old.example.com"]; !n.Expired || n.Until != time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC).Unix() {
		t.Fatalf("old %+v", n)
	}
	if n := got["www.example.com"]; n.Expired {
		t.Fatalf("www %+v", n)
	}
	if n := got["example.com"]; n.Expired {
		t.Fatalf("apex %+v", n)
	}
}

func TestNamesBadDomain(t *testing.T) {
	c := Client{URL: "http://127.0.0.1:1/"}
	for _, d := range []string{"", "example", "a b.com", "%.example.com", "*.example.com"} {
		if _, err := c.Names(context.Background(), d); err == nil {
			t.Errorf("%q accepted", d)
		}
	}
}
