package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type got struct {
	path, auth, title, prio, body string
}

func server(t *testing.T, code int) (*httptest.Server, *[]got) {
	var calls []got
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		calls = append(calls, got{r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Title"), r.Header.Get("Priority"), string(b)})
		w.WriteHeader(code)
	}))
	t.Cleanup(s.Close)
	return s, &calls
}

func TestNtfy(t *testing.T) {
	s, calls := server(t, 200)
	cfg := Config{NtfyURL: s.URL + "/bouncer-x", NtfyToken: "tk_secret"}
	err := Send(context.Background(), s.Client(), cfg, Message{Title: "bouncer alert", Text: "Update to 2026-12.", Urgent: true})
	if err != nil || len(*calls) != 1 {
		t.Fatalf("%v %+v", err, *calls)
	}
	c := (*calls)[0]
	if c.path != "/bouncer-x" || c.auth != "Bearer tk_secret" || c.title != "bouncer alert" || c.prio != "urgent" || c.body != "Update to 2026-12." {
		t.Fatalf("call %+v", c)
	}
}

func TestDiscord(t *testing.T) {
	s, calls := server(t, 204)
	cfg := Config{DiscordURL: s.URL + "/api/webhooks/1/abc"}
	if err := Send(context.Background(), s.Client(), cfg, Message{Title: "T", Text: "body"}); err != nil {
		t.Fatal(err)
	}
	var m struct {
		Content string `json:"content"`
	}
	json.Unmarshal([]byte((*calls)[0].body), &m)
	if !strings.Contains(m.Content, "**T**") || !strings.Contains(m.Content, "body") {
		t.Fatalf("content %q", m.Content)
	}
}

func TestSendReportsFailure(t *testing.T) {
	s, _ := server(t, 403)
	err := Send(context.Background(), s.Client(), Config{NtfyURL: s.URL + "/t"}, Message{Title: "T", Text: "x"})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("got %v", err)
	}
}

func TestValidate(t *testing.T) {
	good := []Config{{}, {NtfyURL: "https://ntfy.sh/my-topic"}, {DiscordURL: "https://discord.com/api/webhooks/123/abc"}}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []Config{{NtfyURL: "ftp://x/y"}, {NtfyURL: "https://ntfy.sh/"}, {DiscordURL: "https://evil.example/api/webhooks/1/a"}, {NtfyToken: "tk"}}
	for _, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestDiscordShortensLongAlerts(t *testing.T) {
	s, calls := server(t, 204)
	Send(context.Background(), s.Client(), Config{DiscordURL: s.URL + "/api/webhooks/1/a"}, Message{Title: "T", Text: strings.Repeat("x", 5000)})
	var m struct {
		Content string `json:"content"`
	}
	json.Unmarshal([]byte((*calls)[0].body), &m)
	if n := len([]rune(m.Content)); n > 2000 || n < 1500 {
		t.Fatalf("content is %d characters", n)
	}
}

type memKV map[string]string

func (m memKV) Get(k string) (string, error) { return m[k], nil }
func (m memKV) Put(k, v string) error        { m[k] = v; return nil }

func TestLoadSave(t *testing.T) {
	kv := memKV{}
	if c := Load(kv); c.Configured() {
		t.Fatal("empty store configured")
	}
	want := Config{NtfyURL: "https://ntfy.example.com/t", NtfyToken: "tk"}
	if err := Save(kv, want); err != nil {
		t.Fatal(err)
	}
	if got := Load(kv); got != want {
		t.Fatalf("got %+v", got)
	}
}

// A failed send names the server, never the webhook's or topic's secret path.
func TestSendErrorHidesSecret(t *testing.T) {
	s, _ := server(t, 200)
	url := s.URL
	s.Close() // nothing answers there now
	err := Send(context.Background(), &http.Client{}, Config{NtfyURL: url + "/secret-topic", DiscordURL: url + "/api/webhooks/1/secret-token"}, Message{Title: "T", Text: "x"})
	if err == nil {
		t.Fatal("no error")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("secret in the error: %v", err)
	}
	if !strings.Contains(err.Error(), strings.TrimPrefix(url, "http://")) {
		t.Fatalf("server not named: %v", err)
	}
}
