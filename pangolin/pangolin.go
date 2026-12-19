// Package pangolin reads a Pangolin server's resources and sites through its
// Integration API, with GET requests only.
package pangolin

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

// DefaultURL is the Integration API as Pangolin publishes it on the VPS's
// loopback (bouncer runs on the host network).
const DefaultURL = "http://127.0.0.1:3003/v1"

// Config is the connection; an empty Key means not connected.
type Config struct {
	URL string `json:"url"`
	Key string `json:"key"`
	Org string `json:"org"` // empty: the key's only organization
}

var orgID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Validate checks a configuration before it is saved.
func (c Config) Validate() error {
	if c == (Config{}) {
		return nil
	}
	u, err := url.Parse(c.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("the Pangolin API address must look like " + DefaultURL)
	}
	if strings.TrimSpace(c.Key) == "" {
		return errors.New("give the API key")
	}
	if c.Org != "" && !orgID.MatchString(c.Org) {
		return errors.New("the organization id has letters, digits, - and _ only")
	}
	return nil
}

// Site is one Pangolin site (a newt or WireGuard tunnel).
type Site struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Online bool   `json:"online"`
}

// Resource is one public resource.
type Resource struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Domain  string `json:"domain"` // "" for TCP and UDP resources
	Enabled bool   `json:"enabled"`
	Health  string `json:"health"` // healthy, degraded, offline, unknown or ""
	Sites   []Site `json:"sites"`
}

// Snapshot is what one read found.
type Snapshot struct {
	At        int64      `json:"at"`
	Org       string     `json:"org"`
	Resources []Resource `json:"resources"`
	Sites     []Site     `json:"sites"`
}

// Domains lists the resources' names, sorted.
func (s Snapshot) Domains() []string {
	var out []string
	for _, r := range s.Resources {
		if r.Domain != "" {
			out = append(out, strings.ToLower(r.Domain))
		}
	}
	sort.Strings(out)
	return out
}

// Problems are the offline sites and the switched-on resources Pangolin
// finds unhealthy, a sentence each.
func (s Snapshot) Problems() []string {
	var out []string
	for _, x := range s.Sites {
		if !x.Online {
			out = append(out, fmt.Sprintf("Pangolin site %s is offline.", x.Name))
		}
	}
	for _, r := range s.Resources {
		if r.Enabled && (r.Health == "offline" || r.Health == "degraded") {
			name := r.Name
			if r.Domain != "" {
				name += " (" + r.Domain + ")"
			}
			out = append(out, fmt.Sprintf("Pangolin resource %s is %s.", name, r.Health))
		}
	}
	return out
}

// Client reads one Pangolin server.
type Client struct {
	Config Config
	HTTP   *http.Client // nil: a client with a 15 s limit
}

// errNotFound: the path doesn't exist on this Pangolin version.
var errNotFound = errors.New("not found")

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := strings.TrimRight(c.Config.URL, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Config.Key)
	req.Header.Set("Accept", "application/json")
	cl := c.HTTP
	if cl == nil {
		cl = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("Pangolin's API can't be reached at %s: %w", c.Config.URL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	switch {
	case resp.StatusCode == 401:
		return errors.New("Pangolin refused the API key")
	case resp.StatusCode == 403:
		return fmt.Errorf("the API key may not read %s: give it that permission in Pangolin", path)
	case resp.StatusCode == 404:
		return errNotFound
	case resp.StatusCode >= 300:
		return fmt.Errorf("Pangolin answered %d to %s", resp.StatusCode, path)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Data) == 0 {
		return fmt.Errorf("Pangolin's answer to %s isn't JSON with data", path)
	}
	return json.Unmarshal(env.Data, out)
}

// pageSize: the items asked for per page (a variable for the tests)
var pageSize = 100

// pages reads every page of a list; key names the list in data.
func (c *Client) pages(ctx context.Context, path, key string, each func(json.RawMessage) error) error {
	for page := 1; page <= 100; page++ {
		var data map[string]json.RawMessage
		q := url.Values{"page": {fmt.Sprint(page)}, "pageSize": {fmt.Sprint(pageSize)}}
		if err := c.get(ctx, path, q, &data); err != nil {
			return err
		}
		var items []json.RawMessage
		if err := json.Unmarshal(data[key], &items); err != nil {
			return fmt.Errorf("Pangolin's answer to %s has no %s", path, key)
		}
		for _, it := range items {
			if err := each(it); err != nil {
				return err
			}
		}
		var pg struct{ Total int }
		json.Unmarshal(data["pagination"], &pg)
		if len(items) < pageSize || page*pageSize >= pg.Total {
			return nil
		}
	}
	return nil
}

// org is the configured organization, or the key's only one.
func (c *Client) org(ctx context.Context) (string, error) {
	if c.Config.Org != "" {
		return c.Config.Org, nil
	}
	var data struct {
		Orgs []struct {
			OrgID string `json:"orgId"`
		} `json:"orgs"`
	}
	if err := c.get(ctx, "/orgs", nil, &data); err != nil {
		if errors.Is(err, errNotFound) || strings.Contains(err.Error(), "may not read") {
			return "", errors.New("give the organization id (it is in Pangolin's address: /<id>/settings)")
		}
		return "", err
	}
	switch len(data.Orgs) {
	case 0:
		return "", errors.New("the API key sees no organization")
	case 1:
		return data.Orgs[0].OrgID, nil
	}
	var ids []string
	for _, o := range data.Orgs {
		ids = append(ids, o.OrgID)
	}
	return "", fmt.Errorf("the key sees several organizations (%s): give the one to read", strings.Join(ids, ", "))
}

// Fetch reads the resources and sites.
func (c *Client) Fetch(ctx context.Context) (Snapshot, error) {
	org, err := c.org(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	s := Snapshot{At: time.Now().Unix(), Org: org}
	base := "/org/" + url.PathEscape(org)
	readRes := func(raw json.RawMessage) error {
		var r struct {
			ResourceID int     `json:"resourceId"`
			Name       string  `json:"name"`
			FullDomain *string `json:"fullDomain"`
			Enabled    *bool   `json:"enabled"`
			Health     any     `json:"health"`
			Sites      []struct {
				SiteID   int    `json:"siteId"`
				SiteName string `json:"siteName"`
				Online   bool   `json:"online"`
			} `json:"sites"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return err
		}
		x := Resource{ID: r.ResourceID, Name: r.Name, Enabled: r.Enabled == nil || *r.Enabled}
		if r.FullDomain != nil {
			x.Domain = *r.FullDomain
		}
		if h, ok := r.Health.(string); ok {
			x.Health = h
		}
		for _, st := range r.Sites {
			x.Sites = append(x.Sites, Site{ID: st.SiteID, Name: st.SiteName, Online: st.Online})
		}
		s.Resources = append(s.Resources, x)
		return nil
	}
	err = c.pages(ctx, base+"/public-resources", "resources", readRes)
	if errors.Is(err, errNotFound) { // before public and private resources were split
		err = c.pages(ctx, base+"/resources", "resources", readRes)
	}
	if errors.Is(err, errNotFound) {
		return Snapshot{}, fmt.Errorf("Pangolin has no organization %q, or this version has no resource list", org)
	}
	if err != nil {
		return Snapshot{}, err
	}
	err = c.pages(ctx, base+"/sites", "sites", func(raw json.RawMessage) error {
		var x struct {
			SiteID int    `json:"siteId"`
			Name   string `json:"name"`
			Online bool   `json:"online"`
		}
		if err := json.Unmarshal(raw, &x); err != nil {
			return err
		}
		s.Sites = append(s.Sites, Site{ID: x.SiteID, Name: x.Name, Online: x.Online})
		return nil
	})
	if err != nil && !errors.Is(err, errNotFound) {
		return Snapshot{}, err
	}
	return s, nil
}

// KV stores small values; *store.Store satisfies it.
type KV interface {
	Get(key string) (string, error)
	Put(key, value string) error
}

// Load returns the saved connection.
func Load(kv KV) Config {
	var c Config
	if raw, _ := kv.Get("pangolin"); raw != "" {
		json.Unmarshal([]byte(raw), &c)
	}
	return c
}

// Save stores the connection.
func Save(kv KV, c Config) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return kv.Put("pangolin", string(b))
}
