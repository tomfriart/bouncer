package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type memKV map[string]string

func (m memKV) Get(k string) (string, error) { return m[k], nil }
func (m memKV) Put(k, v string) error        { m[k] = v; return nil }

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		latest, current string
		want            bool
	}{
		{"v0.18.0", "0.17.0", true}, {"0.17.1", "0.17.0", true}, {"v1.0.0", "0.17.0", true},
		{"0.17.0", "0.17.0", false}, {"v0.9.0", "0.17.0", false}, {"0.17.0", "0.17.1", false},
		{"v0.18.0", "dev", false}, {"garbage", "0.17.0", false}, {"0.18.0-rc1", "0.17.0", false},
	} {
		if got := Newer(c.latest, c.current); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.latest, c.current, got)
		}
	}
}

// A newer release is noted and alerted once; the same release isn't again.
func TestCheck(t *testing.T) {
	tag := "v0.18.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("no User-Agent")
		}
		json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "html_url": "https://example.com/r/" + tag})
	}))
	defer srv.Close()
	kv := memKV{}
	var alerts []string
	c := &Checker{URL: srv.URL, Current: "0.17.0", UA: "bouncer/test", KV: kv, Now: func() int64 { return 1000 },
		Alert: func(title, text string) { alerts = append(alerts, title+"\n"+text) }}
	if err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	st := c.State()
	if !st.Available || st.Latest != "0.18.0" || st.URL != "https://example.com/r/v0.18.0" || st.Checked != 1000 {
		t.Fatalf("state %+v", st)
	}
	if len(alerts) != 1 || alerts[0] != "bouncer 0.18.0 is available\nYou run 0.17.0. What changed: https://example.com/r/v0.18.0" {
		t.Fatalf("alerts %q", alerts)
	}
	c.Check(context.Background())
	if len(alerts) != 1 {
		t.Fatalf("alerted twice: %q", alerts)
	}
	// after updating: nothing available
	c.Current = "0.18.0"
	c.Check(context.Background())
	if c.State().Available {
		t.Fatalf("state %+v", c.State())
	}
	// the state survives a restart (a new checker on the same store)
	c2 := &Checker{URL: srv.URL, Current: "0.17.0", KV: kv, Now: c.Now}
	if st := c2.State(); !st.Available || st.Latest != "0.18.0" {
		t.Fatalf("after a restart %+v", st)
	}
	// a check that fails keeps what was known
	srv.Close()
	if err := c2.Check(context.Background()); err == nil || !c2.State().Available {
		t.Fatalf("%v %+v", err, c2.State())
	}
}

// Due every 6 hours.
func TestDue(t *testing.T) {
	kv := memKV{}
	now := int64(100000)
	c := &Checker{Current: "0.17.0", KV: kv, Now: func() int64 { return now }}
	if !c.Due() {
		t.Fatal("never checked: due")
	}
	kv[key] = `{"checked": 99000}`
	if c.Due() {
		t.Fatal("checked 1000 s ago: not due")
	}
	now += 6 * 3600
	if !c.Due() {
		t.Fatal("6 hours later: due")
	}
}
