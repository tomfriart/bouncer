// Package notify sends alerts to ntfy and Discord webhooks.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Config holds the optional alert channels. Empty fields are not used.
type Config struct {
	NtfyURL    string `json:"ntfyURL"`   // topic URL, e.g. https://ntfy.sh/my-topic
	NtfyToken  string `json:"ntfyToken"` // optional access token
	DiscordURL string `json:"discordURL"`
}

// Message is one alert.
type Message struct {
	Title  string
	Text   string
	Link   string
	Urgent bool
}

// Validate checks the URLs before they are saved.
func (c Config) Validate() error {
	if c.NtfyURL != "" {
		u, err := url.Parse(c.NtfyURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.Trim(u.Path, "/") == "" {
			return errors.New("the ntfy address must be a topic URL like https://ntfy.sh/your-topic")
		}
	} else if c.NtfyToken != "" {
		return errors.New("an ntfy token needs an ntfy topic URL")
	}
	if c.DiscordURL != "" {
		u, err := url.Parse(c.DiscordURL)
		host := ""
		if err == nil {
			host = u.Hostname()
		}
		okHost := host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com")
		if err != nil || u.Scheme != "https" || !okHost || !strings.HasPrefix(u.Path, "/api/webhooks/") {
			return errors.New("the Discord address must be a webhook URL like https://discord.com/api/webhooks/…")
		}
	}
	return nil
}

// Configured reports whether any channel is set.
func (c Config) Configured() bool { return c.NtfyURL != "" || c.DiscordURL != "" }

// Send delivers m to every configured channel.
func Send(ctx context.Context, cl *http.Client, c Config, m Message) error {
	var errs []error
	if c.NtfyURL != "" {
		if err := Ntfy(ctx, cl, c, m); err != nil {
			errs = append(errs, fmt.Errorf("ntfy: %w", err))
		}
	}
	if c.DiscordURL != "" {
		if err := Discord(ctx, cl, c, m); err != nil {
			errs = append(errs, fmt.Errorf("Discord: %w", err))
		}
	}
	return errors.Join(errs...)
}

func post(cl *http.Client, req *http.Request) error {
	res, err := cl.Do(req)
	if err != nil {
		// the URL holds the webhook's token or the topic: name only the server
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("%s %s: %w", ue.Op, req.URL.Host, ue.Err)
		}
		return fmt.Errorf("sending to %s failed", req.URL.Host)
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<16))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the server answered %s", res.Status)
	}
	return nil
}

// Ntfy publishes m to the ntfy topic.
func Ntfy(ctx context.Context, cl *http.Client, c Config, m Message) error {
	req, err := http.NewRequestWithContext(ctx, "POST", c.NtfyURL, strings.NewReader(shorten(m.Text, 3500)))
	if err != nil {
		return errors.New("the ntfy URL can't be used") // the error would show the URL
	}
	req.Header.Set("Title", m.Title)
	req.Header.Set("Tags", "shield")
	if m.Urgent {
		req.Header.Set("Priority", "urgent")
	}
	if m.Link != "" {
		req.Header.Set("Click", m.Link)
	}
	if c.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.NtfyToken)
	}
	return post(cl, req)
}

// Discord posts m to the webhook.
func Discord(ctx context.Context, cl *http.Client, c Config, m Message) error {
	tail := ""
	if m.Link != "" {
		tail = "\n" + m.Link
	}
	// Discord refuses content over 2000 characters
	content := shorten("**"+m.Title+"**\n"+m.Text, 1900-len([]rune(tail))) + tail
	body, _ := json.Marshal(map[string]any{"content": content, "allowed_mentions": map[string]any{"parse": []string{}}})
	req, err := http.NewRequestWithContext(ctx, "POST", c.DiscordURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the Discord webhook URL can't be used")
	}
	req.Header.Set("Content-Type", "application/json")
	return post(cl, req)
}

// shorten cuts s to at most n characters, marking the cut.
func shorten(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// KV stores small values; *store.Store satisfies it.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Load returns the saved alert channels.
func Load(kv KV) Config {
	var c Config
	if raw, _ := kv.Get("notify"); raw != "" {
		json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// Save stores the alert channels.
func Save(kv KV, c Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return kv.Put("notify", string(b))
}

// Split returns one Config per configured channel, by name ("ntfy", "discord").
func Split(c Config) map[string]Config {
	out := map[string]Config{}
	if c.NtfyURL != "" {
		out["ntfy"] = Config{NtfyURL: c.NtfyURL, NtfyToken: c.NtfyToken}
	}
	if c.DiscordURL != "" {
		out["discord"] = Config{DiscordURL: c.DiscordURL}
	}
	return out
}
