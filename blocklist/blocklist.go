// Package blocklist fetches public lists of bad networks for bouncer's firewall table.
package blocklist

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"bouncer/detect"
	"bouncer/firewall"
	"bouncer/store"
)

// MaxEntries caps one list, so a wrong URL can't load a huge file into the firewall.
const MaxEntries = 500000

var tokenRe = regexp.MustCompile(`[0-9A-Fa-f:./]+`)

// Parse reads one network per line from plain text or JSON lines (Spamhaus
// DROP). The first address or CIDR on a line counts; text after # or ; is a comment.
func Parse(r io.Reader, max int) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		for _, tok := range tokenRe.FindAllString(line, -1) {
			if p, ok := parse(tok); ok {
				if len(out) >= max {
					return nil, fmt.Errorf("the list has more than %d entries", max)
				}
				out = append(out, p)
				break
			}
		}
	}
	return out, sc.Err()
}

func parse(tok string) (netip.Prefix, bool) {
	if strings.Contains(tok, "/") {
		p, err := netip.ParsePrefix(tok)
		if err != nil {
			return p, false
		}
		q := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
		return q, q.IsValid() // not an IPv4-mapped IPv6 network
	}
	if !strings.ContainsAny(tok, ".:") {
		return netip.Prefix{}, false
	}
	a, err := netip.ParseAddr(tok)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// Compact sorts networks and drops those inside another one (and duplicates).
func Compact(ps []netip.Prefix) []netip.Prefix {
	s := append([]netip.Prefix(nil), ps...)
	sort.Slice(s, func(i, j int) bool {
		if c := s[i].Addr().Compare(s[j].Addr()); c != 0 {
			return c < 0
		}
		return s[i].Bits() < s[j].Bits()
	})
	var out []netip.Prefix
	for _, p := range s {
		if n := len(out); n > 0 && out[n-1].Addr().BitLen() == p.Addr().BitLen() && out[n-1].Contains(p.Addr()) && out[n-1].Bits() <= p.Bits() {
			continue
		}
		out = append(out, p)
	}
	return out
}

// Manager fetches the lists and keeps good copies in the store; the engine puts
// them in the firewall table (Lists).
type Manager struct {
	St       *store.Store
	Client   *http.Client
	UA       string
	Now      func() int64
	Log      *slog.Logger
	OnChange func() // after a refresh: rewrite the firewall table

	MaxBytes int64 // largest list accepted; 0: 64 MiB

	fetchMu  sync.Mutex   // one round of fetching at a time
	fetching atomic.Int32 // fetches under way (tests)

	cacheMu sync.Mutex
	cache   map[int64]cachedList // parsed lists, by id
}

func (m *Manager) fetch(ctx context.Context, addr string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	if m.UA != "" {
		req.Header.Set("User-Agent", m.UA)
	}
	res, err := m.Client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // the address may carry a key: name only its host
			return nil, fmt.Errorf("%s: %w", req.URL.Host, ue.Err)
		}
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("the server answered %s", res.Status)
	}
	max := m.MaxBytes
	if max == 0 {
		max = 64 << 20
	}
	ps, err := Parse(&capped{r: res.Body, left: max}, MaxEntries)
	if err != nil {
		return nil, err
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("no addresses found in it")
	}
	return ps, nil
}

// Refresh fetches lists that are switched on and older than a day (all of them
// with force), then rewrites the firewall table. A failed fetch keeps the last
// good copy and is retried after an hour.
// Refresh fetches lists that are switched on and older than a day (all of them
// with force). A failed fetch keeps the last good copy and is retried after an hour.
func (m *Manager) Refresh(ctx context.Context, force bool) error {
	m.fetchMu.Lock()
	defer m.fetchMu.Unlock()
	ls, err := m.St.Blocklists()
	if err != nil {
		return err
	}
	now := m.Now()
	for _, l := range ls {
		if !l.On {
			continue
		}
		stale := l.Updated == 0 || now-l.Updated >= 86400
		retry := l.Error == "" || now-l.Tried >= 3600
		if !force && !(stale && retry) {
			continue
		}
		m.fetching.Add(1)
		ps, err := m.fetch(ctx, l.URL)
		m.fetching.Add(-1)
		if err != nil {
			m.Log.Warn("blocklist", "list", l.Name, "err", err)
			m.St.SaveBlocklistError(l.ID, now, err.Error())
			continue
		}
		var b strings.Builder
		for _, p := range ps {
			b.WriteString(p.String())
			b.WriteByte('\n')
		}
		if err := m.St.SaveBlocklistData(l.ID, b.String(), len(ps), now); err != nil {
			return err
		}
	}
	if m.OnChange != nil {
		m.OnChange()
	}
	return nil
}

// cachedList is one parsed list: parsed again only for a new copy or another allowlist.
type cachedList struct {
	updated int64
	entries int
	allow   string
	list    firewall.List
}

// Lists returns the switched-on lists from their stored copies, without any
// network that overlaps a protected one (private ranges, PROTECT, the home
// connection, allow, mail providers: protected), and the number of networks in
// them.
func (m *Manager) Lists(protected []netip.Prefix) ([]firewall.List, int, error) {
	m.cacheMu.Lock()
	defer m.cacheMu.Unlock()
	if m.cache == nil {
		m.cache = map[int64]cachedList{}
	}
	// entries may never touch the never-blocked ranges, PROTECT, the page's
	// entries, or what the caller adds (home, allowlist, mail providers)
	prot := detect.NewPrefixSet(append(append(detect.NeverRanges(), detect.Protect()...), protected...))
	allowKey := prot.Key()
	ls, err := m.St.Blocklists()
	if err != nil {
		return nil, 0, err
	}
	var out []firewall.List
	total := 0
	for _, l := range ls {
		if !l.On {
			continue
		}
		key := cachedList{updated: l.Updated, entries: l.Entries, allow: allowKey}
		if c, ok := m.cache[l.ID]; ok && c.updated == key.updated && c.entries == key.entries && c.allow == key.allow {
			total += len(c.list.V4) + len(c.list.V6)
			out = append(out, c.list)
			continue
		}
		data, err := m.St.BlocklistData(l.ID)
		if err != nil {
			return nil, 0, err
		}
		if data == "" { // not fetched yet
			continue
		}
		ps, _ := Parse(strings.NewReader(data), MaxEntries)
		var keep []netip.Prefix
		for _, p := range ps {
			if !prot.Overlaps(p) {
				keep = append(keep, p)
			}
		}
		fl := firewall.List{ID: l.ID}
		for _, p := range Compact(keep) {
			if p.Addr().Is4() {
				fl.V4 = append(fl.V4, p)
			} else {
				fl.V6 = append(fl.V6, p)
			}
		}
		key.list = fl
		m.cache[l.ID] = key
		total += len(fl.V4) + len(fl.V6)
		out = append(out, fl)
	}
	return out, total, nil
}

// capped reads at most left bytes and fails past that, so a cut-off list is
// never taken for a whole one (its last line could become a much wider network).
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		var one [1]byte
		if n, _ := c.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("the list is larger than the limit")
		}
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
