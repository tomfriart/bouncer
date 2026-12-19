// Package ctlog reads the public certificate logs (through crt.sh) for the
// names that certificates were issued for under a domain: the names scanners
// find there.
package ctlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DefaultURL is crt.sh's search.
const DefaultURL = "https://crt.sh/"

// Client reads crt.sh.
type Client struct {
	URL  string           // "": DefaultURL
	HTTP *http.Client     // nil: a client with a 90 s limit (crt.sh is slow)
	UA   string           // the User-Agent
	Now  func() time.Time // nil: the clock
}

// Name is a name certificates were issued for.
type Name struct {
	Name    string `json:"name"`
	Until   int64  `json:"until"`   // when its newest certificate expires(d)
	Expired bool   `json:"expired"` // no valid certificate any more
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// Names lists the names under domain (and domain itself) from the logs.
// Wildcards are left out: they name no host.
func (c *Client) Names(ctx context.Context, domain string) ([]Name, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !hostRe.MatchString(domain) {
		return nil, fmt.Errorf("%q is not a domain", domain)
	}
	u := c.URL
	if u == "" {
		u = DefaultURL
	}
	q := url.Values{"q": {"%." + domain}, "output": {"json"}, "deduplicate": {"Y"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.UA != "" {
		req.Header.Set("User-Agent", c.UA)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("crt.sh can't be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh answered %s; try again later", resp.Status)
	}
	var certs []struct {
		Names    string `json:"name_value"`
		NotAfter string `json:"not_after"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&certs); err != nil {
		return nil, errors.New("crt.sh's answer can't be read; try again later")
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	until := map[string]int64{}
	for _, x := range certs {
		t, err := time.Parse("2006-01-02T15:04:05", x.NotAfter)
		if err != nil {
			continue
		}
		for _, n := range strings.Split(x.Names, "\n") {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != domain && !strings.HasSuffix(n, "."+domain) || !hostRe.MatchString(n) {
				continue
			}
			until[n] = max(until[n], t.Unix())
		}
	}
	out := make([]Name, 0, len(until))
	for n, t := range until {
		out = append(out, Name{Name: n, Until: t, Expired: t < now.Unix()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
