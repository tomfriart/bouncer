package engine

import "testing"

// The page's log light: green running, also where nothing can be checked; red not running or unreadable.
func TestSourceLight(t *testing.T) {
	for _, c := range []struct {
		h    SourceHealth
		want string
	}{
		{SourceHealth{Polled: true, Check: "ok"}, "green"},
		{SourceHealth{Polled: true, Check: "down"}, "red"},
		{SourceHealth{Polled: true, Check: "ok", Error: "permission denied"}, "red"},
		{SourceHealth{Polled: true, Check: "none"}, "green"},
		{SourceHealth{Polled: true, Check: "none", Error: "gone"}, "red"},
		{SourceHealth{}, "green"},
	} {
		if got := c.h.Lit().Light; got != c.want {
			t.Errorf("%+v: %s, want %s", c.h, got, c.want)
		}
	}
}
