package readers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"bouncer/event"
)

// CrowdSec reads the alerts in CrowdSec's own database (crowdsec.db), read-only.
// Each alert about an address or a range is one line, in JSON, and one event;
// the rules count only what its web firewall blocked (event.WAF): the rest comes
// from the same Traefik log bouncer reads. Its community blocklist is left out.
// The cursor is the last alert's id.
type CrowdSec struct {
	Path string
	// for lifting its blocks (Lift): its API and a machine's login; Password
	// "": bouncer only reads
	API, Login, Password string
}

// CrowdSecAlert is one alert, as the Logs tab shows it.
type CrowdSecAlert struct {
	ID        int64    `json:"id"`
	Time      string   `json:"time"`
	IP        string   `json:"ip"` // or a range
	Scenario  string   `json:"scenario"`
	Kind      string   `json:"kind"` // crowdsec, waf (its web firewall), cscli (by hand)
	Events    int      `json:"events"`
	Decision  string   `json:"decision,omitempty"` // ban, captcha…
	For       string   `json:"for,omitempty"`      // how long
	Simulated bool     `json:"simulated,omitempty"`
	Site      string   `json:"site,omitempty"`
	Paths     []string `json:"paths,omitempty"` // the first few it asked for
	Agent     string   `json:"agent,omitempty"`

	at      int64
	blocked bool // its web firewall stopped the request
}

const (
	crowdsecPoll  = 1000 // most alerts read at once
	crowdsecPaths = 5    // paths kept of each
)

// crowdsecStamp: times as CrowdSec stores them, in UTC
const crowdsecStamp = "2006-01-02 15:04:05"

func (c *CrowdSec) Name() string { return "crowdsec" }

// ours: alerts about an address or a range; the community blocklist and other
// lists have a scope of their own
const crowdsecOurs = `lower(source_scope) IN ('ip','range')`

func (c *CrowdSec) open() (*sql.DB, error) {
	if _, err := os.Stat(c.Path); errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("no crowdsec.db: is Pangolin's config/crowdsec/db folder mounted (see bouncer.yml)?")
	}
	q := "?mode=ro&_pragma=busy_timeout(2000)&_pragma=query_only(1)"
	if c.settled() {
		q += "&immutable=1"
	}
	return sql.Open("sqlite", "file:"+(&url.URL{Path: c.Path}).EscapedPath()+q)
}

// settled: a database in WAL mode that nobody has open. SQLite wants to make a
// file next to it then, which a read-only folder refuses.
func (c *CrowdSec) settled() bool {
	if _, err := os.Stat(c.Path + "-wal"); err == nil {
		return false
	}
	f, err := os.Open(c.Path)
	if err != nil {
		return false
	}
	defer f.Close()
	b := make([]byte, 20)
	n, _ := f.ReadAt(b, 0)
	return n == 20 && b[18] == 2
}

// explain says what a query's error means for the owner.
func explain(err error) error {
	if s := err.Error(); strings.Contains(s, "no such column") || strings.Contains(s, "no such table") {
		return fmt.Errorf("can't read this crowdsec.db, perhaps a newer CrowdSec's: %w", err)
	}
	return fmt.Errorf("crowdsec.db: %w", err)
}

// read returns the alerts after an id, or the last n ones, oldest first, and the
// id of the newest alert there ever was (a deleted one doesn't lower it).
func (c *CrowdSec) read(ctx context.Context, after int64, last int) ([]CrowdSecAlert, int64, error) {
	db, err := c.open()
	if err != nil {
		return nil, 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var seq int64
	if err := db.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM sqlite_sequence WHERE name='alerts'`).Scan(&seq); err != nil {
		return nil, 0, explain(err)
	}
	if last == 0 && after == seq {
		return nil, seq, nil
	}
	if after > seq { // a new database
		after = 0
	}
	where, order, limit := `id>? AND id<=?`, `id`, crowdsecPoll
	if last > 0 {
		order, limit = `id DESC`, last
	}
	rows, err := db.QueryContext(ctx, `SELECT id, created_at, stopped_at, coalesce(source_value,''), scenario,
		coalesce(kind,''), coalesce(events_count,0), simulated, coalesce(message,'') LIKE 'WAF block%' FROM alerts WHERE `+where+` AND `+crowdsecOurs+` ORDER BY `+order+` LIMIT ?`, after, seq, limit)
	if err != nil {
		return nil, 0, explain(err)
	}
	var out []CrowdSecAlert
	var made []time.Time
	for rows.Next() {
		var a CrowdSecAlert
		var created time.Time
		var stopped sql.NullTime
		if err := rows.Scan(&a.ID, &created, &stopped, &a.IP, &a.Scenario, &a.Kind, &a.Events, &a.Simulated, &a.blocked); err != nil {
			rows.Close()
			return nil, 0, explain(err)
		}
		if !stopped.Valid {
			stopped.Time = created
		}
		a.at, a.Time = stopped.Time.Unix(), stopped.Time.UTC().Format(time.RFC3339)
		out, made = append(out, a), append(made, created)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, explain(err)
	}
	if last == 0 && len(out) == limit {
		seq = out[len(out)-1].ID // the rest next time
	}
	for i := range out {
		if err := c.details(ctx, db, &out[i], made[i]); err != nil {
			return nil, 0, explain(err)
		}
	}
	if last > 0 {
		slices.Reverse(out)
	}
	return out, seq, nil
}

// details adds what CrowdSec decided and what the address asked for.
func (c *CrowdSec) details(ctx context.Context, db *sql.DB, a *CrowdSecAlert, made time.Time) error {
	var until sql.NullTime
	switch err := db.QueryRowContext(ctx, `SELECT type, until FROM decisions WHERE alert_decisions=? ORDER BY id LIMIT 1`, a.ID).Scan(&a.Decision, &until); {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return err
	case until.Valid:
		a.For = short(until.Time.Sub(made).Round(time.Minute))
	}
	rows, err := db.QueryContext(ctx, `SELECT serialized FROM events WHERE alert_events=? ORDER BY id LIMIT 50`, a.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return err
		}
		var kv []struct{ Key, Value string }
		if json.Unmarshal([]byte(s), &kv) != nil {
			continue
		}
		for _, x := range kv {
			v := cut(strings.ToValidUTF8(x.Value, "�"), 100)
			switch x.Key {
			case "http_path", "target_uri", "uri":
				if v != "" && len(a.Paths) < crowdsecPaths && !slices.Contains(a.Paths, v) {
					a.Paths = append(a.Paths, v)
				}
			case "target_fqdn", "target_host":
				a.Site = v
			case "http_user_agent":
				if strings.Contains(a.Scenario, "user-agent") {
					a.Agent = v
				}
			}
		}
	}
	return rows.Err()
}

// short writes a length as CrowdSec does: 90m, 4h, 7d.
func short(d time.Duration) string {
	switch m := int64(d / time.Minute); {
	case m >= 1440 && m%1440 == 0:
		return strconv.FormatInt(m/1440, 10) + "d"
	case m >= 60 && m%60 == 0:
		return strconv.FormatInt(m/60, 10) + "h"
	default:
		return strconv.FormatInt(max(m, 1), 10) + "m"
	}
}

func (a CrowdSecAlert) line() string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(a)
	return strings.TrimSpace(b.String())
}

// detail is an alert in a few words: "http-probing, 11 events, captcha 4h: /a, /b".
// The paths go without their query, which may hold a secret.
func (a CrowdSecAlert) detail() string {
	s := strings.TrimPrefix(a.Scenario, "crowdsecurity/") + ", " + strconv.Itoa(a.Events) + " event"
	if a.Events != 1 {
		s += "s"
	}
	switch {
	case a.Simulated:
		s += ", simulated"
	case a.Decision != "":
		s += ", " + strings.TrimSpace(a.Decision+" "+a.For)
	case a.blocked:
		s += ", blocked"
	}
	var paths []string
	for _, p := range a.Paths {
		p, _, _ = strings.Cut(p, "?")
		if len(paths) < 3 && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if len(paths) > 0 {
		s += ": " + strings.Join(paths, ", ")
	}
	return cut(s, maxDetail)
}

// Poll returns the alerts since cursor as events. Without one it starts at the
// newest: old alerts are not replayed, as with a log file.
func (c *CrowdSec) Poll(ctx context.Context, cursor string) ([]event.Event, string, error) {
	after, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || after < 0 {
		_, seq, err := c.read(ctx, 0, 1)
		if err != nil {
			return nil, cursor, err
		}
		return nil, strconv.FormatInt(seq, 10), nil
	}
	as, seq, err := c.read(ctx, after, 0)
	if err != nil {
		return nil, cursor, err
	}
	var out []event.Event
	for _, a := range as {
		if _, err := netip.ParseAddr(a.IP); err != nil {
			if _, err := netip.ParsePrefix(a.IP); err != nil {
				continue
			}
		}
		kind := event.CrowdSec
		if a.blocked && a.Kind == "waf" && !a.Simulated {
			kind = event.WAF
		}
		ev := event.Event{Time: a.at, Kind: kind, IP: a.IP, Detail: a.detail(), Source: c.Name(), Raw: event.Clean(a.line())}
		if len(a.Paths) > 0 {
			ev.Host, ev.Page = asked(a.Site, a.Paths[0])
		}
		out = append(out, ev)
	}
	return out, strconv.FormatInt(seq, 10), nil
}

func (c *CrowdSec) lines(after int64, last int) ([]string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	as, seq, err := c.read(ctx, after, last)
	if err != nil {
		return nil, "", err
	}
	var out []string
	for _, a := range as {
		out = append(out, a.line())
	}
	return out, strconv.FormatInt(seq, 10), nil
}

// LastLines are the last n alerts, oldest first, and the cursor after them.
func (c *CrowdSec) LastLines(n int) ([]string, string, error) { return c.lines(0, n) }

// LinesAfter are the alerts since a cursor, and the next one.
func (c *CrowdSec) LinesAfter(cursor string) ([]string, string, error) {
	after, err := strconv.ParseInt(cursor, 10, 64)
	if err != nil || after < 0 {
		return nil, "", errors.New("after: give an alert's id")
	}
	return c.lines(after, 0)
}

// CrowdSecNow is what CrowdSec did lately and blocks now, for the Overview.
type CrowdSecNow struct {
	Alerts    int      `json:"alerts24h"`
	Addresses int      `json:"addresses24h"`
	Bans      int      `json:"bans"`
	Captchas  int      `json:"captchas"`
	Blocked   []string `json:"-"` // the addresses and ranges, each once
}

// Now counts its alerts of the last 24 hours and what it blocks at a time,
// without the community blocklist and simulated decisions.
func (c *CrowdSec) Now(at time.Time) (CrowdSecNow, error) {
	var n CrowdSecNow
	db, err := c.open()
	if err != nil {
		return n, err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.QueryRowContext(ctx, `SELECT count(*), count(DISTINCT source_value) FROM alerts WHERE created_at>=? AND `+crowdsecOurs,
		at.UTC().Add(-24*time.Hour).Format(crowdsecStamp)).Scan(&n.Alerts, &n.Addresses); err != nil {
		return n, explain(err)
	}
	rows, err := db.QueryContext(ctx, `SELECT value, max(type='ban') FROM decisions WHERE until>? AND simulated=0
		AND lower(scope) IN ('ip','range') AND origin NOT IN ('CAPI','lists') GROUP BY value`, stillBlocked(at))
	if err != nil {
		return n, explain(err)
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		var ban bool
		if err := rows.Scan(&v, &ban); err != nil {
			return n, explain(err)
		}
		if n.Blocked = append(n.Blocked, v); ban {
			n.Bans++
		} else {
			n.Captchas++
		}
	}
	return n, rows.Err()
}
