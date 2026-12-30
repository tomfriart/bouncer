// Package store keeps bouncer's state in SQLite: events from the log readers,
// bans, rule decisions, the allowlist, settings and blocklists.
package store

import (
	"cmp"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"

	"bouncer/detect"
	"bouncer/event"

	_ "modernc.org/sqlite"
)

type Store struct {
	db    *sql.DB
	saves atomic.Int64 // of the settings
}

type Ban struct {
	ID          int64   `json:"id"`
	Network     string  `json:"network"`
	Source      string  `json:"source"` // rule | manual
	Rule        string  `json:"rule,omitempty"`
	Reason      string  `json:"reason"`
	Note        string  `json:"note"`
	Created     int64   `json:"created"`
	Expires     *int64  `json:"expires"`
	Active      bool    `json:"active"`
	Unbanned    *int64  `json:"unbanned,omitempty"`
	EvidenceIDs []int64 `json:"evidence,omitempty"`
	// Strikes: how many bans on hard proof the network had, this one included: its
	// length follows from it (0: none)
	Strikes int `json:"strikes,omitempty"`
	// Step: which of the lengths for uncertain evidence this ban got (0: hard
	// proof, by hand, or from before 0.28)
	Step int `json:"step,omitempty"`
	// Started: when the current step began (its end date counts from here; 0: Created)
	Started int64 `json:"-"`
	// HandSet: the owner set the end date; changing the ban lengths leaves it alone
	HandSet bool `json:"-"`
	// Weighed: the evidence and signs that led to it (engine.Weighing as JSON)
	Weighed string `json:"-"`
	// By: who made it, for the history; "": the engine, or you when Source is manual
	By string `json:"-"`
}

type Settings = detect.Settings

// DefaultSettings returns a fresh copy of the defaults.
func DefaultSettings() Settings {
	s := detect.DefaultSettings
	s.ProbePaths = append([]string(nil), s.ProbePaths...)
	s.WebIgnore = append([]string(nil), s.WebIgnore...)
	for _, l := range []*[]string{&s.TrapPorts, &s.CatchAll, &s.Exploits, &s.Agents, &s.SSHUsers, &s.Protect, &s.Countries} {
		*l = append([]string{}, (*l)...)
	}
	s.WebCodes = append([]int(nil), s.WebCodes...)
	s.UnsureMinutes = append([]int(nil), s.UnsureMinutes...)
	return s
}

type EventQuery struct {
	Network string // IP or CIDR; events whose address lies inside it
	Since   int64
	Kind    event.Kind
	Not     event.Kind             // leave this kind out
	Limit   int                    // 0 = no limit
	AfterID int64                  // > 0: events with a larger id, oldest first
	NoRaw   bool                   // leave the raw log line out (the rules never read it)
	Offset  int                    // skip this many matches (a page)
	Search  string                 // in the address or the detail, case ignored
	Keep    func(addr string) bool // when set, only events whose address it keeps (read in Go)
}

type Decision struct {
	detect.Decision
	Applied bool `json:"applied"`
}

type AllowEntry struct {
	Network string `json:"network"`
	Note    string `json:"note"`
	On      bool   `json:"on"`
	Until   int64  `json:"until,omitempty"` // 0: no end
}

const schema = `
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, time INTEGER, kind TEXT, ip TEXT, addr TEXT, ipnum INTEGER,
  detail TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT '', raw TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS events_time ON events(time);
CREATE INDEX IF NOT EXISTS events_ipnum ON events(ipnum);
CREATE INDEX IF NOT EXISTS events_addr ON events(addr);
CREATE INDEX IF NOT EXISTS events_kind_time ON events(kind, time);
CREATE TABLE IF NOT EXISTS bans(id INTEGER PRIMARY KEY, network TEXT UNIQUE, source TEXT, rule TEXT, reason TEXT, note TEXT,
  created INTEGER, expires INTEGER, active INTEGER, unbanned INTEGER, evidence TEXT,
  strikes INTEGER NOT NULL DEFAULT 0, started INTEGER NOT NULL DEFAULT 0, handset INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS decisions(id INTEGER PRIMARY KEY, time INTEGER, network TEXT, rule TEXT, reason TEXT, evidence TEXT,
  applied INTEGER, protected TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS bans_unbanned ON bans(unbanned);
CREATE INDEX IF NOT EXISTS decisions_network ON decisions(network, reason);
CREATE INDEX IF NOT EXISTS decisions_time ON decisions(time);
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1), json TEXT);
CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS sites(host TEXT PRIMARY KEY, last INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, name TEXT NOT NULL, ports TEXT NOT NULL, country INTEGER NOT NULL, lists INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS blocklists(id INTEGER PRIMARY KEY, name TEXT, url TEXT UNIQUE, on_ INTEGER, builtin INTEGER,
  entries INTEGER NOT NULL DEFAULT 0, updated INTEGER NOT NULL DEFAULT 0, tried INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '',
  dropped INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, network TEXT NOT NULL, created INTEGER NOT NULL, rule TEXT NOT NULL,
  reason TEXT NOT NULL, why TEXT NOT NULL, signs TEXT NOT NULL, evidence TEXT NOT NULL, decided INTEGER NOT NULL DEFAULT 0, outcome TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS reviews_open ON reviews(decided, network);
CREATE TABLE IF NOT EXISTS triage_log(id INTEGER PRIMARY KEY, time INTEGER NOT NULL, network TEXT NOT NULL, rule TEXT NOT NULL,
  verdict TEXT NOT NULL, why TEXT NOT NULL, mode TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS triage_log_time ON triage_log(time);
CREATE INDEX IF NOT EXISTS triage_log_net ON triage_log(network, rule, verdict, time);
CREATE TABLE IF NOT EXISTS wrong_bans(time INTEGER NOT NULL, network TEXT NOT NULL, rule TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS person_signs(network TEXT NOT NULL, sign TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(network, sign));
`

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if err := backup(db, path); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	if err := migrate(db, upgrades); err != nil {
		db.Close()
		return nil, err
	}
	// 0.16 could keep a Pangolin API key here; that connection is gone
	db.Exec(`DELETE FROM kv WHERE key IN ('pangolin')`)
	for _, b := range DefaultBlocklists {
		db.Exec(`INSERT OR IGNORE INTO blocklists(name,url,on_,builtin) VALUES(?,?,?,1)`, b.Name, b.URL, b2i(b.On))
	}
	s := &Store{db: db}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB exposes the handle for read-only statistics queries.
func (s *Store) DB() *sql.DB { return s.db }

// addrOf returns the bare address and, for IPv4, its number.
func addrOf(ip string) (string, *int64) {
	a, err := netip.ParseAddr(strings.SplitN(ip, "/", 2)[0])
	if err != nil {
		return ip, nil
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		n := int64(binary.BigEndian.Uint32(b[:]))
		return a.String(), &n
	}
	return a.String(), nil
}

// AddEvents stores a reader's events and its new cursor in one transaction, so
// they can't get out of step.
func (s *Store) AddEvents(source, cursor string, evs []event.Event) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if len(evs) > 0 {
		st, err := tx.Prepare(`INSERT INTO events(time,kind,ip,addr,ipnum,detail,source,raw,host,page,conn,tried) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
		if err != nil {
			return 0, err
		}
		defer st.Close()
		for _, e := range evs {
			addr, num := addrOf(e.IP)
			src := e.Source
			if src == "" {
				src = source
			}
			if _, err := st.Exec(e.Time, string(e.Kind), e.IP, addr, num, e.Detail, src, e.Raw, e.Host, e.Page, e.Conn, b2i(e.Tried)); err != nil {
				return 0, err
			}
		}
	}
	if cursor != "" {
		if _, err := tx.Exec(`INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, "cursor:"+source, cursor); err != nil {
			return 0, err
		}
	}
	return len(evs), tx.Commit()
}

// Cursor returns a reader's stored position ("" when none).
func (s *Store) Cursor(source string) (string, error) { return s.Get("cursor:" + source) }

const eventCols = `id,time,kind,ip,detail,source,raw,addr,host,page,conn,tried`

func scanEvents(rows *sql.Rows, keep func(addr string) bool, limit int) ([]detect.Stored, error) {
	return scanEventsFrom(rows, keep, 0, limit)
}

// scanEventsFrom skips the first skip events keep takes (keep's filter runs here,
// so SQL can't skip them).
func scanEventsFrom(rows *sql.Rows, keep func(addr string) bool, skip, limit int) ([]detect.Stored, error) {
	defer rows.Close()
	var out []detect.Stored
	for rows.Next() {
		var e detect.Stored
		var kind, addr string
		if err := rows.Scan(&e.ID, &e.Time, &kind, &e.IP, &e.Detail, &e.Source, &e.Raw, &addr, &e.Host, &e.Page, &e.Conn, &e.Tried); err != nil {
			return nil, err
		}
		e.Kind = event.Kind(kind)
		if keep != nil && !keep(addr) {
			continue
		}
		if skip > 0 {
			skip--
			continue
		}
		out = append(out, e)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

// Events returns matching events, newest first.
func (s *Store) Events(q EventQuery) ([]detect.Stored, error) {
	where, args, keep, err := eventWhere(q)
	if err != nil {
		return nil, err
	}
	order := ` ORDER BY time DESC, id DESC`
	if q.AfterID > 0 {
		order = ` ORDER BY id`
	}
	cols := eventCols
	if q.NoRaw {
		cols = strings.Replace(cols, ",raw,", ",'' AS raw,", 1)
	}
	sqlq := `SELECT ` + cols + ` FROM events WHERE ` + where + order
	skip := q.Offset
	if q.Limit > 0 && keep == nil {
		sqlq += " LIMIT ? OFFSET ?"
		args = append(args, q.Limit, q.Offset)
		skip = 0
	}
	rows, err := s.db.Query(sqlq, args...)
	if err != nil {
		return nil, err
	}
	return scanEventsFrom(rows, keep, skip, q.Limit)
}

// CountEvents is how many events match q, Limit and Offset left aside.
func (s *Store) CountEvents(q EventQuery) (int, error) {
	where, args, keep, err := eventWhere(q)
	if err != nil {
		return 0, err
	}
	if keep == nil {
		var n int
		err := s.db.QueryRow(`SELECT count(*) FROM events WHERE `+where, args...).Scan(&n)
		return n, err
	}
	rows, err := s.db.Query(`SELECT addr FROM events WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return 0, err
		}
		if keep(addr) {
			n++
		}
	}
	return n, rows.Err()
}

// eventWhere is q as SQL, and a filter SQL can't do (addresses in an IPv6 range).
func eventWhere(q EventQuery) (string, []any, func(string) bool, error) {
	where := []string{"1=1"}
	args := []any{}
	var keep func(string) bool
	if q.Network != "" {
		p, err := detect.ParsePrefix(q.Network)
		if err != nil {
			return "", nil, nil, err
		}
		switch {
		case p.Addr().Is4():
			lo, hi := v4Range(p)
			where = append(where, "ipnum BETWEEN ? AND ?")
			args = append(args, lo, hi)
		case p.IsSingleIP():
			where = append(where, "addr = ?")
			args = append(args, p.Addr().String())
		default:
			where = append(where, "ipnum IS NULL AND addr LIKE '%:%'")
			keep = func(addr string) bool {
				a, err := netip.ParseAddr(addr)
				return err == nil && p.Contains(a)
			}
		}
	}
	if q.Since > 0 {
		where = append(where, "time >= ?")
		args = append(args, q.Since)
	}
	switch q.Kind {
	case "":
	case event.CrowdSec: // all its alerts, also those of its web firewall
		where = append(where, "kind IN ('crowdsec','waf')")
	default:
		where = append(where, "kind = ?")
		args = append(args, string(q.Kind))
	}
	if q.Not != "" {
		where = append(where, "kind <> ?")
		args = append(args, string(q.Not))
	}
	if q.AfterID > 0 {
		where = append(where, "id > ?")
		args = append(args, q.AfterID)
	}
	if q.Search != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(strings.ToLower(q.Search)) + "%"
		where = append(where, `(lower(addr) LIKE ? ESCAPE '\' OR lower(detail) LIKE ? ESCAPE '\')`)
		args = append(args, like, like)
	}
	if q.Keep != nil {
		if net := keep; net != nil {
			keep = func(a string) bool { return net(a) && q.Keep(a) }
		} else {
			keep = q.Keep
		}
	}
	return strings.Join(where, " AND "), args, keep, nil
}

// EventsByID returns the events with these ids, newest first.
func (s *Store) EventsByID(ids []int64) ([]detect.Stored, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	var out []detect.Stored
	for part := range slices.Chunk(ids, 1000) { // SQLite takes only so many in one question
		args := make([]any, len(part))
		for i, id := range part {
			args[i] = id
		}
		rows, err := s.db.Query(`SELECT `+eventCols+` FROM events WHERE id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(part)), ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		evs, err := scanEvents(rows, nil, 0)
		if err != nil {
			return nil, err
		}
		out = append(out, evs...)
	}
	slices.SortFunc(out, func(a, b detect.Stored) int { return cmp.Or(cmp.Compare(b.Time, a.Time), cmp.Compare(b.ID, a.ID)) })
	return out, nil
}

// PruneEvents deletes events older than before, except those a ban, decision
// or open review points at (its evidence stays readable).
func (s *Store) PruneEvents(before int64) (int, error) {
	// old decisions go, but not those of active bans (the ban's history)
	if _, err := s.db.Exec(`DELETE FROM decisions WHERE time < ? AND network NOT IN (SELECT network FROM bans WHERE active=1)`, before); err != nil {
		return 0, err
	}
	keep := map[int64]bool{}
	for _, q := range []string{`SELECT evidence FROM bans`, `SELECT evidence FROM decisions`, `SELECT evidence FROM reviews WHERE coalesce(decided,0)=0`} {
		rows, err := s.db.Query(q)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var ev string
			rows.Scan(&ev)
			var ids []int64
			json.Unmarshal([]byte(ev), &ids)
			for _, id := range ids {
				keep[id] = true
			}
		}
		rows.Close()
	}
	rows, err := s.db.Query(`SELECT id FROM events WHERE time < ?`, before)
	if err != nil {
		return 0, err
	}
	var del []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		if !keep[id] {
			del = append(del, id)
		}
	}
	rows.Close()
	// in chunks, each its own statement: the one connection is never held long
	done := 0
	for len(del) > 0 {
		n := min(len(del), 500)
		args := make([]any, n)
		for i, id := range del[:n] {
			args[i] = id
		}
		ph := strings.TrimSuffix(strings.Repeat("?,", n), ",")
		if _, err := s.db.Exec(`DELETE FROM events WHERE id IN (`+ph+`)`, args...); err != nil {
			return done, err
		}
		done += n
		del = del[n:]
	}
	return done, nil
}

func v4Range(p netip.Prefix) (int64, int64) {
	b := p.Masked().Addr().As4()
	lo := int64(binary.BigEndian.Uint32(b[:]))
	size := int64(1) << (32 - p.Bits())
	return lo, lo + size - 1
}

const banCols = `id,network,source,rule,reason,note,created,expires,active,unbanned,evidence,strikes,started,handset,step,weighed`

func scanBan(sc interface{ Scan(...any) error }) (Ban, error) {
	var b Ban
	var exp, unb sql.NullInt64
	var active, handset int
	var ev string
	if err := sc.Scan(&b.ID, &b.Network, &b.Source, &b.Rule, &b.Reason, &b.Note, &b.Created, &exp, &active, &unb, &ev, &b.Strikes, &b.Started, &handset, &b.Step, &b.Weighed); err != nil {
		return b, err
	}
	b.Active = active == 1
	b.HandSet = handset == 1
	if exp.Valid {
		b.Expires = &exp.Int64
	}
	if unb.Valid {
		b.Unbanned = &unb.Int64
	}
	json.Unmarshal([]byte(ev), &b.EvidenceIDs)
	return b, nil
}

func (s *Store) bans(where string, args ...any) ([]Ban, error) {
	rows, err := s.db.Query(`SELECT `+banCols+` FROM bans `+where+` ORDER BY created DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Ban
	for rows.Next() {
		b, err := scanBan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) ActiveBans() ([]Ban, error) { return s.bans(`WHERE active=1`) }
func (s *Store) AllBans() ([]Ban, error)    { return s.bans(``) }

// BansForRules returns the active bans and those lifted at or after since: the
// rules look no further back.
func (s *Store) BansForRules(since int64) ([]Ban, error) {
	return s.bans(`WHERE active=1 OR unbanned >= ?`, since)
}

func (s *Store) BanByNetwork(n string) (*Ban, error) {
	b, err := scanBan(s.db.QueryRow(`SELECT `+banCols+` FROM bans WHERE network=?`, n))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// PutBan inserts the ban or replaces the one with the same network, and sets b.ID.
func (s *Store) PutBan(b *Ban) error {
	return s.inTx(func(tx *sql.Tx) error { return putBan(tx, b) })
}

// PutBans stores several bans in one transaction: all of them or none.
func (s *Store) PutBans(bans []*Ban) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, b := range bans {
		if err := putBan(tx, b); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func putBan(q querier, b *Ban) error { return putBanWords(q, b, b.words(false)) }

// putBanWords is putBan, with what a new ban's line in the history says.
func putBanWords(q querier, b *Ban, why string) error {
	was := int64(-1) // when the ban that runs now began
	if err := q.QueryRow(`SELECT created FROM bans WHERE network=? AND active=1`, b.Network).Scan(&was); err != nil && err != sql.ErrNoRows {
		return err
	}
	ev, _ := json.Marshal(b.EvidenceIDs)
	if b.EvidenceIDs == nil {
		ev = []byte("[]")
	}
	if err := q.QueryRow(`INSERT INTO bans(network,source,rule,reason,note,created,expires,active,unbanned,evidence,strikes,started,handset,step,weighed) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	  ON CONFLICT(network) DO UPDATE SET source=excluded.source, rule=excluded.rule, reason=excluded.reason, note=excluded.note,
	  created=excluded.created, expires=excluded.expires, active=excluded.active, unbanned=excluded.unbanned, evidence=excluded.evidence,
	  strikes=excluded.strikes, started=excluded.started, handset=excluded.handset, step=excluded.step, weighed=excluded.weighed
	  RETURNING id`, b.Network, b.Source, b.Rule, b.Reason, b.Note, b.Created, b.Expires, b2i(b.Active), b.Unbanned, string(ev),
		b.Strikes, b.Started, b2i(b.HandSet), b.Step, b.Weighed).Scan(&b.ID); err != nil {
		return err
	}
	at := b.Created
	if !b.Active {
		if at = nowUnix(); b.Unbanned != nil {
			at = *b.Unbanned
		}
		why = "ban stored as ended"
	}
	return noteCase(q, b.Network, at, why, b.by(), b.Active && was >= 0 && was != b.Created)
}

// Unban deactivates a ban, because its time is over or another replaces it; at
// is remembered. For the owner's word on it: Pardon.
func (s *Store) Unban(network string, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		var from int64
		var end sql.NullInt64
		if err := tx.QueryRow(`SELECT created, expires FROM bans WHERE network=?`, network).Scan(&from, &end); err != nil && err != sql.ErrNoRows {
			return err
		}
		why, by := "unbanned", byYou
		if end.Valid && at >= end.Int64 {
			why, by = overWords(end.Int64-from), byBouncer
		}
		if err := stepEnded(tx, network, at); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE bans SET active=0, unbanned=? WHERE network=?`, at, network); err != nil {
			return err
		}
		return syncCase(tx, network, at, why, by)
	})
}

// Pardon is the owner's word on a ban, running or over: it was a mistake, not a
// served one. It ends, and its strikes start over; its step stays (SayPerson
// forgets that too). why goes in the history.
func (s *Store) Pardon(network string, at int64, why string) error {
	return s.inTx(func(tx *sql.Tx) error { return pardon(tx, network, at, why) })
}

func pardon(tx *sql.Tx, network string, at int64, why string) error {
	if err := stepEnded(tx, network, at); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE bans SET unbanned=CASE WHEN active=1 THEN ? ELSE unbanned END, active=0, strikes=0, step=0 WHERE network=?`, at, network); err != nil {
		return err
	}
	return syncCase(tx, network, at, why, byYou)
}

// Settings returns the stored settings over the defaults (a setting added in a
// newer version gets its default).
func (s *Store) Settings() (Settings, error) {
	st := DefaultSettings()
	var raw string
	err := s.db.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw)
	if err == sql.ErrNoRows {
		return st, s.overlayModes(&st)
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		return st, err
	}
	return st, s.overlayModes(&st)
}

// SettingsSaves goes up with every save: a copy kept elsewhere is old when it
// changed.
func (s *Store) SettingsSaves() int64 { return s.saves.Load() }

func (s *Store) SaveSettings(st Settings) error {
	defer s.saves.Add(1)
	b, _ := json.Marshal(st)
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO settings(id,json) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET json=excluded.json`, string(b)); err != nil {
			return err
		}
		if err := saveModes(tx, st, nowUnix()); err != nil {
			return err
		}
		return nil
	})
}

func (s *Store) AddDecision(d Decision) error {
	ev, _ := json.Marshal(d.EvidenceIDs)
	_, err := s.db.Exec(`INSERT INTO decisions(time,network,rule,reason,evidence,applied,protected,step,secs) VALUES(?,?,?,?,?,?,?,?,?)`,
		d.Time, d.Network, d.Rule, d.Reason, string(ev), b2i(d.Applied), d.Protected, d.Step, d.Secs)
	return err
}

func (s *Store) decisions(where string, args ...any) ([]Decision, error) {
	rows, err := s.db.Query(`SELECT time,network,rule,reason,evidence,applied,protected,step,secs FROM decisions `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Decision
	for rows.Next() {
		var d Decision
		var ev string
		var ap int
		if err := rows.Scan(&d.Time, &d.Network, &d.Rule, &d.Reason, &ev, &ap, &d.Protected, &d.Step, &d.Secs); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(ev), &d.EvidenceIDs)
		d.Applied = ap == 1
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Decisions(limit int) ([]Decision, error) {
	return s.decisions(`ORDER BY time DESC, id DESC LIMIT ?`, limit)
}

// DecisionsSince returns the decisions made at or after since, oldest first.
func (s *Store) DecisionsSince(since int64) ([]Decision, error) {
	return s.decisions(`WHERE time >= ? ORDER BY time, id`, since)
}

// HasDecision reports whether a decision with this network, reason and applied state exists.
func (s *Store) HasDecision(network, reason string, applied bool) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM decisions WHERE network=? AND reason=? AND applied=?`, network, reason, b2i(applied)).Scan(&n)
	return n > 0, err
}

// Get returns a stored value ("" when unset).
func (s *Store) Get(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM kv WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

// Put stores a value.
func (s *Store) Put(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// Blocklist is a public list of addresses dropped by bouncer's firewall table.
type Blocklist struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	URL     string `json:"url"`
	On      bool   `json:"on"`
	Builtin bool   `json:"builtin"`
	Entries int    `json:"entries"` // in the last good copy
	Updated int64  `json:"updated"` // when the last good copy was fetched
	Tried   int64  `json:"tried"`   // last fetch attempt
	Error   string `json:"error"`   // of the last attempt; empty when it worked
	Dropped uint64 `json:"dropped"` // packets dropped, saved before each rewrite of the firewall table
}

// DefaultBlocklists are added on first start; the extra ones switched off.
var DefaultBlocklists = []Blocklist{
	{Name: "Spamhaus DROP (IPv4)", URL: "https://www.spamhaus.org/drop/drop_v4.json", On: true},
	{Name: "Spamhaus DROP (IPv6)", URL: "https://www.spamhaus.org/drop/drop_v6.json", On: true},
	{Name: "blocklist.de SSH attackers", URL: "https://lists.blocklist.de/lists/ssh.txt", On: true},
	{Name: "FireHOL level 1", URL: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"},
	{Name: "CINS Army", URL: "https://cinsscore.com/list/ci-badguys.txt"},
	{Name: "Emerging Threats compromised", URL: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"},
}

const blCols = `id,name,url,on_,builtin,entries,updated,tried,error,dropped`

func scanBlocklist(sc interface{ Scan(...any) error }) (Blocklist, error) {
	var b Blocklist
	var on, bi int
	err := sc.Scan(&b.ID, &b.Name, &b.URL, &on, &bi, &b.Entries, &b.Updated, &b.Tried, &b.Error, &b.Dropped)
	b.On, b.Builtin = on == 1, bi == 1
	return b, err
}

func (s *Store) Blocklists() ([]Blocklist, error) {
	rows, err := s.db.Query(`SELECT ` + blCols + ` FROM blocklists ORDER BY builtin DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Blocklist{}
	for rows.Next() {
		b, err := scanBlocklist(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (s *Store) Blocklist(id int64) (*Blocklist, error) {
	b, err := scanBlocklist(s.db.QueryRow(`SELECT `+blCols+` FROM blocklists WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &b, err
}

func (s *Store) AddBlocklist(name, url string) (int64, error) {
	r, err := s.db.Exec(`INSERT INTO blocklists(name,url,on_,builtin) VALUES(?,?,1,0)`, name, url)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func (s *Store) SetBlocklistOn(id int64, on bool) error {
	_, err := s.db.Exec(`UPDATE blocklists SET on_=? WHERE id=?`, b2i(on), id)
	return err
}

// DeleteBlocklist removes a list the owner added; built-in lists can only be switched off.
func (s *Store) DeleteBlocklist(id int64) error {
	r, err := s.db.Exec(`DELETE FROM blocklists WHERE id=? AND builtin=0`, id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SaveBlocklistData keeps a good copy of a list (one network per line).
func (s *Store) SaveBlocklistData(id int64, data string, entries int, at int64) error {
	_, err := s.db.Exec(`UPDATE blocklists SET data=?, entries=?, updated=?, tried=?, error='' WHERE id=?`, data, entries, at, at, id)
	return err
}

// SaveBlocklistError records a failed fetch; the last good copy stays.
func (s *Store) SaveBlocklistError(id int64, at int64, msg string) error {
	_, err := s.db.Exec(`UPDATE blocklists SET tried=?, error=? WHERE id=?`, at, msg, id)
	return err
}

func (s *Store) BlocklistData(id int64) (string, error) {
	var d string
	err := s.db.QueryRow(`SELECT data FROM blocklists WHERE id=?`, id).Scan(&d)
	return d, err
}

// AddDropped adds packet counts to the lists' totals.
func (s *Store) AddDropped(n map[int64]uint64) error {
	for id, c := range n {
		if _, err := s.db.Exec(`UPDATE blocklists SET dropped=dropped+? WHERE id=?`, c, id); err != nil {
			return err
		}
	}
	return nil
}

// KindStat is one kind of event from a banned network: how many, first, last.
type KindStat struct {
	Kind        string
	First, Last int64
	N           int
}

// BanStats returns the events of each ban by kind, reading only the events
// inside the bans (by index), never the whole table. What CrowdSec's web
// firewall blocked counts only when there is nothing else: Traefik logged the
// same requests.
func (s *Store) BanStats(bans []Ban) (map[string][]KindStat, error) {
	out, err := s.banStats(bans)
	for n, ks := range out {
		if len(ks) > 1 {
			out[n] = slices.DeleteFunc(ks, func(k KindStat) bool { return k.Kind == string(event.WAF) })
		}
	}
	return out, err
}

func (s *Store) banStats(bans []Ban) (map[string][]KindStat, error) {
	out := map[string][]KindStat{}
	scan := func(rows *sql.Rows, key func(addr string) []string) error {
		defer rows.Close()
		for rows.Next() {
			var addr string
			var k KindStat
			if err := rows.Scan(&addr, &k.Kind, &k.First, &k.Last, &k.N); err != nil {
				return err
			}
			for _, n := range key(addr) {
				out[n] = append(out[n], k)
			}
		}
		return rows.Err()
	}
	var singles []any
	var v6 []netip.Prefix
	v6net := map[netip.Prefix]string{}
	for _, b := range bans {
		p, err := detect.ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		switch {
		case p.IsSingleIP():
			singles = append(singles, p.Addr().String())
		case p.Addr().Is4():
			lo, hi := v4Range(p)
			rows, err := s.db.Query(`SELECT '', kind, min(time), max(time), count(*) FROM events WHERE ipnum BETWEEN ? AND ? AND kind<>'crowdsec' GROUP BY kind`, lo, hi)
			if err != nil {
				return nil, err
			}
			if err := scan(rows, func(string) []string { return []string{b.Network} }); err != nil {
				return nil, err
			}
		default:
			v6 = append(v6, p)
			v6net[p] = b.Network
		}
	}
	for len(singles) > 0 {
		n := min(len(singles), 500)
		ph := strings.TrimSuffix(strings.Repeat("?,", n), ",")
		rows, err := s.db.Query(`SELECT addr, kind, min(time), max(time), count(*) FROM events WHERE addr IN (`+ph+`) AND kind<>'crowdsec' GROUP BY addr, kind`, singles[:n]...)
		if err != nil {
			return nil, err
		}
		err = scan(rows, func(addr string) []string {
			a, err := netip.ParseAddr(addr)
			if err != nil {
				return nil
			}
			return []string{netip.PrefixFrom(a, a.BitLen()).String()}
		})
		if err != nil {
			return nil, err
		}
		singles = singles[n:]
	}
	if len(v6) > 0 { // IPv6 ranges: no number to search by, so their addresses
		rows, err := s.db.Query(`SELECT addr, kind, min(time), max(time), count(*) FROM events WHERE ipnum IS NULL AND addr LIKE '%:%' AND kind<>'crowdsec' GROUP BY addr, kind`)
		if err != nil {
			return nil, err
		}
		err = scan(rows, func(addr string) []string {
			a, err := netip.ParseAddr(addr)
			if err != nil {
				return nil
			}
			var nets []string
			for _, p := range v6 {
				if p.Contains(a) {
					nets = append(nets, v6net[p])
				}
			}
			return nets
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecisionsFor returns a network's decisions, newest first.
func (s *Store) DecisionsFor(network string) ([]Decision, error) {
	return s.decisions(`WHERE network=? ORDER BY time DESC, id DESC`, network)
}

// SaveSites records site names Traefik served, with when it last did.
func (s *Store) SaveSites(seen map[string]int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for h, t := range seen {
		if _, err := tx.Exec(`INSERT INTO sites(host, last) VALUES(?, ?) ON CONFLICT(host) DO UPDATE SET last=max(last, excluded.last)`, h, t); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Sites are the site names served since a time, with when they last were.
func (s *Store) Sites(since int64) (map[string]int64, error) {
	rows, err := s.db.Query(`SELECT host, last FROM sites WHERE last>=?`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var h string
		var t int64
		if err := rows.Scan(&h, &t); err != nil {
			return nil, err
		}
		out[h] = t
	}
	return out, rows.Err()
}

// DropSites forgets site names.
func (s *Store) DropSites(hosts []string) error {
	for _, h := range hosts {
		if _, err := s.db.Exec(`DELETE FROM sites WHERE host=?`, h); err != nil {
			return err
		}
	}
	return nil
}

// PruneSites forgets names not served since a time.
func (s *Store) PruneSites(before int64) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE last<?`, before)
	return err
}

// LiftMany pardons the owner's chosen bans that still run, in one transaction;
// it answers how many those were.
func (s *Store) LiftMany(networks []string, at int64, why string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	for _, net := range networks {
		var active bool
		if err := tx.QueryRow(`SELECT active FROM bans WHERE network=?`, net).Scan(&active); err != nil && err != sql.ErrNoRows {
			return 0, err
		}
		if !active {
			continue
		}
		if err := pardon(tx, net, at, why); err != nil {
			return 0, err
		}
		n++
	}
	return n, tx.Commit()
}
