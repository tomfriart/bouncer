package readers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// CrowdSecBlock is one address or range CrowdSec blocks now.
type CrowdSecBlock struct {
	Network  string `json:"network"` // as CrowdSec writes it: an address or a range
	Type     string `json:"type"`    // ban, captcha…
	Scenario string `json:"scenario"`
	List     bool   `json:"list"` // from its community blocklist or another list, not its own finding
	Until    int64  `json:"until"`

	ids []int64
}

// Prefix is the block's network.
func (b CrowdSecBlock) Prefix() (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(b.Network); err == nil {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), true
	}
	a, err := netip.ParseAddr(b.Network)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// Blocks is what CrowdSec blocks at a time, each network once with its longest
// and strongest decision, the newest first. lists: with what its community
// blocklist and other lists hold, which can be tens of thousands.
func (c *CrowdSec) Blocks(ctx context.Context, at time.Time, lists bool) ([]CrowdSecBlock, error) {
	db, err := c.open()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	where := ``
	if !lists {
		where = ` AND origin NOT IN ('CAPI','lists')`
	}
	rows, err := db.QueryContext(ctx, `SELECT id, value, type, scenario, origin, until FROM decisions WHERE until>? AND simulated=0
		AND lower(scope) IN ('ip','range')`+where+` ORDER BY id DESC`, stillBlocked(at))
	if err != nil {
		return nil, explain(err)
	}
	defer rows.Close()
	out := []CrowdSecBlock{}
	have := map[string]int{}
	for rows.Next() {
		var id int64
		var b CrowdSecBlock
		var origin string
		var until time.Time
		if err := rows.Scan(&id, &b.Network, &b.Type, &b.Scenario, &origin, &until); err != nil {
			return nil, explain(err)
		}
		b.List, b.Until, b.ids = origin == "CAPI" || origin == "lists", until.Unix(), []int64{id}
		i, ok := have[b.Network]
		if !ok {
			have[b.Network] = len(out)
			out = append(out, b)
			continue
		}
		o := &out[i]
		o.ids = append(o.ids, id)
		o.Until = max(o.Until, b.Until)
		if o.Type != "ban" && b.Type == "ban" || o.List && !b.List {
			o.Type, o.Scenario, o.List = b.Type, b.Scenario, b.List
		}
	}
	return out, rows.Err()
}

// ErrNoLogin: bouncer has no login for CrowdSec, so it can only read.
var ErrNoLogin = errors.New("bouncer has no login for CrowdSec: set CROWDSEC_PASSWORD (see the README)")

// CanLift: bouncer may lift CrowdSec's blocks.
func (c *CrowdSec) CanLift() bool { return c.Password != "" }

// Lift ends all of CrowdSec's decisions on exactly this address or range, through
// its API (its database is only ever read). false: it wasn't blocked.
func (c *CrowdSec) Lift(ctx context.Context, network string, at time.Time) (bool, error) {
	if !c.CanLift() {
		return false, ErrNoLogin
	}
	want, ok := CrowdSecBlock{Network: network}.Prefix()
	if !ok {
		return false, fmt.Errorf("%q is no address or range", network)
	}
	blocks, err := c.Blocks(ctx, at, true)
	if err != nil {
		return false, err
	}
	var ids []int64
	for _, b := range blocks {
		if p, ok := b.Prefix(); ok && p == want {
			ids = append(ids, b.ids...)
		}
	}
	if len(ids) == 0 {
		return false, nil
	}
	var in struct {
		Token string `json:"token"`
	}
	login, _ := json.Marshal(map[string]any{"machine_id": c.Login, "password": c.Password, "scenarios": []string{}})
	switch code, err := c.call(ctx, http.MethodPost, "/v1/watchers/login", "", login, &in); {
	case err != nil:
		return false, err
	case code == 401 || code == 403:
		return false, fmt.Errorf("CrowdSec refused bouncer's login (%s): add it with cscli machines add, with the same password as in CROWDSEC_PASSWORD", c.Login)
	case code < 500 && in.Token == "":
		return false, fmt.Errorf("what answers at %s isn't CrowdSec's API: is that port another program's? Then publish CrowdSec's on a free one and set CROWDSEC_API to it", c.API)
	case code != 200:
		return false, fmt.Errorf("CrowdSec's API answered %d to bouncer's login", code)
	}
	for _, id := range ids {
		var out struct {
			Message string `json:"message"`
		}
		code, err := c.call(ctx, http.MethodDelete, fmt.Sprintf("/v1/decisions/%d", id), in.Token, nil, &out)
		if err != nil {
			return false, err
		}
		if code != 200 && !strings.Contains(out.Message, "doesn't exist") { // over in the meantime
			return false, fmt.Errorf("CrowdSec's API answered %d: %s", code, cut(out.Message, maxDetail))
		}
	}
	return true, nil
}

func (c *CrowdSec) call(ctx context.Context, method, path, token string, body []byte, out any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.API, "/")+path, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("CROWDSEC_API is no address: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	// never along to another address: the request holds the password
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := hc.Do(req)
	if err != nil {
		return 0, fmt.Errorf("can't reach CrowdSec's API at %s: is its port published in Pangolin's docker-compose.yml, and CrowdSec running?", c.API)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	json.Unmarshal(b, out) // an answer that isn't JSON leaves out empty; the code tells
	return res.StatusCode, nil
}

// stillBlocked: what a decision's end has to be past at a time. One lifted just
// now ends within this second.
func stillBlocked(at time.Time) string {
	return at.UTC().Add(time.Second).Format(crowdsecStamp)
}
