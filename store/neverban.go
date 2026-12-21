package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"bouncer/detect"
	"bouncer/modes"
	"bouncer/services"
)

// The never-ban list keeps the entries the owner made (allowed) and the
// people (marked as a person, or a wrong ban). Home, mail providers, the
// PROTECT setting and regular visitors are worked out (engine.NeverBan).
const neverBanSchema = `
CREATE TABLE never_ban(entry TEXT NOT NULL, kind TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', until INTEGER NOT NULL DEFAULT 0,
  on_ INTEGER NOT NULL DEFAULT 1, added INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(entry, kind));
CREATE TABLE modes(scope TEXT PRIMARY KEY, mode TEXT NOT NULL, since INTEGER NOT NULL DEFAULT 0,
  on_since INTEGER NOT NULL DEFAULT 0, before_off TEXT NOT NULL DEFAULT '');
`

const (
	KindAllowed = "allowed"
	KindPerson  = "person"
)

// NeverBanEntry is a stored entry of the never-ban list.
type NeverBanEntry struct {
	Entry string `json:"entry"` // address, range or host name
	Kind  string `json:"kind"`
	Note  string `json:"note"`
	Until int64  `json:"until,omitempty"` // 0: no end
	On    bool   `json:"on"`
	Added int64  `json:"added,omitempty"`
}

// importNeverBan moves the allowlist, the people and the switches of 0.20
// into the never-ban list and the modes.
func importNeverBan(tx *sql.Tx) error {
	at := nowUnix()
	// 0.19's tables; a database made by 0.26 or later never had them
	if _, err := tx.Exec(`CREATE TABLE IF NOT EXISTS allow(network TEXT PRIMARY KEY, note TEXT, on_ INTEGER);
CREATE TABLE IF NOT EXISTS people(network TEXT PRIMARY KEY, why TEXT NOT NULL, until INTEGER NOT NULL);`); err != nil {
		return err
	}
	if _, err := tx.Exec(neverBanSchema); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO never_ban(entry,kind,note,on_,added) SELECT network,?,coalesce(note,''),coalesce(on_,1),? FROM allow`, KindAllowed, at); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO never_ban(entry,kind,note,until,added) SELECT network,?,why,until,? FROM people`, KindPerson, at); err != nil {
		return err
	}
	st := DefaultSettings()
	var raw string
	switch err := tx.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw); err {
	case nil:
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			return fmt.Errorf("reading the settings: %w", err)
		}
	case sql.ErrNoRows:
	default:
		return err
	}
	var off string
	if err := tx.QueryRow(`SELECT value FROM kv WHERE key='off'`).Scan(&off); err != nil && err != sql.ErrNoRows {
		return err
	}
	base := modes.Enforce
	if st.DryRun {
		base = modes.Watch
	}
	all, before := base, ""
	if off == "1" {
		all, before = modes.Off, base
	}
	if _, err := tx.Exec(`INSERT INTO modes(scope,mode,since,before_off) VALUES(?,?,?,?)`, modes.All, all, at, before); err != nil {
		return err
	}
	for _, k := range st.RulesOff {
		if slices.Contains(detect.RuleKeys, k) {
			if _, err := tx.Exec(`INSERT OR IGNORE INTO modes(scope,mode,since) VALUES(?,?,?)`, "rule:"+k, modes.Off, at); err != nil {
				return err
			}
		}
	}
	var ports string
	if err := tx.QueryRow(`SELECT value FROM kv WHERE key='portoff'`).Scan(&ports); err != nil && err != sql.ErrNoRows {
		return err
	}
	if ports != "" {
		m := map[string]services.Off{}
		if err := json.Unmarshal([]byte(ports), &m); err != nil {
			return fmt.Errorf("reading the service switches: %w", err)
		}
		if err := savePorts(tx, m); err != nil {
			return err
		}
	}
	return nil
}

// Allowlist returns the allowed entries that are switched on and not ended.
func (s *Store) Allowlist() ([]string, error) {
	rows, err := s.db.Query(`SELECT entry FROM never_ban WHERE kind=? AND on_=1 AND (until=0 OR until>=?) ORDER BY entry`, KindAllowed, nowUnix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		out = append(out, n)
	}
	return out, rows.Err()
}

// AllowEntries lists the allowed entries; ended ones are removed.
func (s *Store) AllowEntries() ([]AllowEntry, error) {
	s.dropEndedAllow(nowUnix())
	rows, err := s.db.Query(`SELECT entry,note,on_,until FROM never_ban WHERE kind=? ORDER BY entry`, KindAllowed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AllowEntry{}
	for rows.Next() {
		var a AllowEntry
		var on int
		rows.Scan(&a.Network, &a.Note, &on, &a.Until)
		a.On = on == 1
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAllow(network, note string, on bool) error {
	if err := s.setAllow0(network, note, on); err != nil {
		return err
	}
	return nil
}

func (s *Store) setAllow0(network, note string, on bool) error {
	_, err := s.db.Exec(`INSERT INTO never_ban(entry,kind,note,on_,added) VALUES(?,?,?,?,?) ON CONFLICT(entry,kind) DO UPDATE SET on_=excluded.on_,
	  note=CASE WHEN excluded.note<>'' THEN excluded.note ELSE never_ban.note END`, network, KindAllowed, note, b2i(on), nowUnix())
	return err
}

// SetAllowUntil allows an entry until a time (0: always). An empty note keeps
// the one it had.
func (s *Store) SetAllowUntil(network, note string, until int64) error {
	_, err := s.db.Exec(`INSERT INTO never_ban(entry,kind,note,until,on_,added) VALUES(?,?,?,?,1,?) ON CONFLICT(entry,kind) DO UPDATE SET on_=1, until=excluded.until,
	  note=CASE WHEN excluded.note<>'' THEN excluded.note ELSE never_ban.note END`, network, KindAllowed, note, until, nowUnix())
	return err
}

// dropEndedAllow removes the allowed entries that ended before now.
func (s *Store) dropEndedAllow(now int64) {
	s.db.Exec(`DELETE FROM never_ban WHERE kind=? AND until>0 AND until<?`, KindAllowed, now)
}

func (s *Store) DeleteAllow(network string) error {
	if err := s.deleteAllow0(network); err != nil {
		return err
	}
	return nil
}

func (s *Store) deleteAllow0(network string) error {
	_, err := s.db.Exec(`DELETE FROM never_ban WHERE entry=? AND kind=?`, network, KindAllowed)
	return err
}

func (s *Store) MarkPerson(network, why string, until int64) error {
	if err := s.markPerson0(network, why, until); err != nil {
		return err
	}
	return nil
}

func (s *Store) markPerson0(network, why string, until int64) error {
	_, err := s.db.Exec(`INSERT INTO never_ban(entry,kind,note,until,added) VALUES(?,?,?,?,?)
	  ON CONFLICT(entry,kind) DO UPDATE SET note=excluded.note, until=excluded.until`, network, KindPerson, why, until, nowUnix())
	return err
}

func (s *Store) UnmarkPerson(network string) error {
	if err := s.unmarkPerson0(network); err != nil {
		return err
	}
	return nil
}

func (s *Store) unmarkPerson0(network string) error {
	_, err := s.db.Exec(`DELETE FROM never_ban WHERE entry=? AND kind=?`, network, KindPerson)
	return err
}

// Marked says whether a network is marked as a person at a time, and why: a
// mark on it, on a range holding it, or on an address inside it.
func (s *Store) Marked(network string, now int64) (string, bool) {
	p, err := detect.ParsePrefix(network)
	if err != nil {
		return "", false
	}
	rows, err := s.db.Query(`SELECT entry, note FROM never_ban WHERE kind=? AND until>=?`, KindPerson, now)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	for rows.Next() {
		var n, why string
		rows.Scan(&n, &why)
		if q, err := detect.ParsePrefix(n); err == nil && q.Overlaps(p) {
			return why, true
		}
	}
	return "", false
}

// People lists the marks in force at a time; older ones are removed.
func (s *Store) People(now int64) ([]Person, error) {
	s.db.Exec(`DELETE FROM never_ban WHERE kind=? AND until<?`, KindPerson, now)
	rows, err := s.db.Query(`SELECT entry, note, until FROM never_ban WHERE kind=? ORDER BY entry`, KindPerson)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Person{}
	for rows.Next() {
		var p Person
		rows.Scan(&p.Network, &p.Why, &p.Until)
		out = append(out, p)
	}
	return out, rows.Err()
}

// NeverBanEntries lists the stored entries in force at a time; ended people
// and allowed entries are removed.
func (s *Store) NeverBanEntries(now int64) ([]NeverBanEntry, error) {
	s.db.Exec(`DELETE FROM never_ban WHERE kind=? AND until<?`, KindPerson, now)
	s.dropEndedAllow(now)
	rows, err := s.db.Query(`SELECT entry,kind,note,until,on_,added FROM never_ban ORDER BY kind, entry`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NeverBanEntry{}
	for rows.Next() {
		var e NeverBanEntry
		var on int
		if err := rows.Scan(&e.Entry, &e.Kind, &e.Note, &e.Until, &on, &e.Added); err != nil {
			return nil, err
		}
		e.On = on == 1
		out = append(out, e)
	}
	return out, rows.Err()
}

// ModeRow is one stored switch.
type ModeRow struct {
	Mode      string `json:"mode"`
	Since     int64  `json:"since,omitempty"`
	OnSince   int64  `json:"onSince,omitempty"`   // a port: enforcing again since
	BeforeOff string `json:"beforeOff,omitempty"` // everything: the mode to go back to after Off
}

func modeOf(q querier, scope string) (ModeRow, error) {
	var r ModeRow
	err := q.QueryRow(`SELECT mode,since,on_since,before_off FROM modes WHERE scope=?`, scope).Scan(&r.Mode, &r.Since, &r.OnSince, &r.BeforeOff)
	if err == sql.ErrNoRows {
		return ModeRow{Mode: modes.Enforce}, nil
	}
	return r, err
}

// Mode returns a scope's mode: "all", "rule:<key>" or "port:<port>/<proto>".
func (s *Store) Mode(scope string) string {
	r, err := modeOf(s.db, scope)
	if err != nil {
		return modes.Watch // unsure: ban nothing
	}
	return r.Mode
}

// Modes returns every stored switch by scope.
func (s *Store) Modes() (map[string]ModeRow, error) {
	rows, err := s.db.Query(`SELECT scope,mode,since,on_since,before_off FROM modes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]ModeRow{}
	for rows.Next() {
		var k string
		var r ModeRow
		if err := rows.Scan(&k, &r.Mode, &r.Since, &r.OnSince, &r.BeforeOff); err != nil {
			return nil, err
		}
		out[k] = r
	}
	return out, rows.Err()
}

// BadModeError: a scope or mode SetMode refuses (the request is wrong).
type BadModeError struct{ Msg string }

func (e BadModeError) Error() string { return e.Msg }

// SetMode sets one scope's mode.
func (s *Store) SetMode(scope, mode string, at int64) error {
	if err := s.setMode0(scope, mode, at); err != nil {
		return err
	}
	return nil
}

func (s *Store) setMode0(scope, mode string, at int64) error {
	if !modes.Valid(mode) {
		return BadModeError{fmt.Sprintf("%q is not off, watch or enforce", mode)}
	}
	switch {
	case scope == modes.All:
		if mode == modes.Off {
			return s.SetAllOff(true, at)
		}
		_, err := s.db.Exec(`INSERT INTO modes(scope,mode,since) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET mode=excluded.mode,
		  since=CASE WHEN modes.mode<>excluded.mode THEN excluded.since ELSE modes.since END, before_off=''`, scope, mode, at)
		return err
	case strings.HasPrefix(scope, "rule:"):
		if !slices.Contains(detect.RuleKeys, strings.TrimPrefix(scope, "rule:")) {
			return BadModeError{fmt.Sprintf("%q is not a rule", strings.TrimPrefix(scope, "rule:"))}
		}
		return s.inTx(func(tx *sql.Tx) error { return setRule(tx, scope, mode, at) })
	case strings.HasPrefix(scope, "port:"):
		key := strings.TrimPrefix(scope, "port:")
		if ps, err := services.ParsePorts(key); err != nil || len(ps) != 1 || ps[0].String() != key {
			return BadModeError{fmt.Sprintf("%q is not a port like 443/tcp", key)}
		}
		return s.inTx(func(tx *sql.Tx) error {
			cur, err := modeOf(tx, scope)
			if err != nil {
				return err
			}
			o := services.Off{Off: cur.Mode == modes.Watch || cur.Mode == modes.Off, Silent: cur.Mode == modes.Off, Since: cur.Since, OnSince: cur.OnSince}
			switch {
			case mode != modes.Enforce && !o.Off:
				o.Off, o.Since = true, at
			case mode == modes.Enforce && o.Off:
				o.Off, o.OnSince = false, at
			}
			o.Silent = mode == modes.Off
			return savePort(tx, key, o)
		})
	}
	return BadModeError{fmt.Sprintf("%q is not a scope: all, rule:<rule> or port:<port>/<proto>", scope)}
}

func setRule(tx *sql.Tx, scope, mode string, at int64) error {
	if mode == modes.Enforce {
		_, err := tx.Exec(`DELETE FROM modes WHERE scope=?`, scope)
		return err
	}
	_, err := tx.Exec(`INSERT INTO modes(scope,mode,since) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET mode=excluded.mode,
	  since=CASE WHEN modes.mode<>excluded.mode THEN excluded.since ELSE modes.since END`, scope, mode, at)
	return err
}

// SetAllOff turns everything off, remembering the mode it had, or back on
// in that mode.
func (s *Store) SetAllOff(off bool, at int64) error {
	if err := s.setAllOff0(off, at); err != nil {
		return err
	}
	return nil
}

func (s *Store) setAllOff0(off bool, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		cur, err := modeOf(tx, modes.All)
		if err != nil {
			return err
		}
		switch {
		case off && cur.Mode != modes.Off:
			_, err = tx.Exec(`INSERT INTO modes(scope,mode,since,before_off) VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET
			  mode=excluded.mode, since=excluded.since, before_off=excluded.before_off`, modes.All, modes.Off, at, cur.Mode)
		case !off && cur.Mode == modes.Off:
			back := cur.BeforeOff
			if !modes.Valid(back) || back == modes.Off {
				back = modes.Enforce
			}
			_, err = tx.Exec(`UPDATE modes SET mode=?, since=?, before_off='' WHERE scope=?`, back, at, modes.All)
		}
		return err
	})
}

// overlayModes puts the modes into the settings' old fields: dry run, the
// rules switched off, and the rules in Watch.
func (s *Store) overlayModes(st *Settings) error {
	ms, err := s.Modes()
	if err != nil {
		return err
	}
	all := ms[modes.All]
	st.DryRun = all.Mode == modes.Watch || (all.Mode == modes.Off && all.BeforeOff == modes.Watch)
	st.RulesOff, st.RulesWatch = []string{}, []string{}
	for _, k := range detect.RuleKeys {
		switch ms["rule:"+k].Mode {
		case modes.Off:
			st.RulesOff = append(st.RulesOff, k)
		case modes.Watch:
			st.RulesWatch = append(st.RulesWatch, k)
		}
	}
	return nil
}

// saveModes writes the settings' old fields as modes. RulesWatch nil keeps
// the rules in Watch (a page that doesn't know them).
func saveModes(tx *sql.Tx, st Settings, at int64) error {
	base := modes.Enforce
	if st.DryRun {
		base = modes.Watch
	}
	cur, err := modeOf(tx, modes.All)
	if err != nil {
		return err
	}
	if cur.Mode == modes.Off {
		if _, err := tx.Exec(`UPDATE modes SET before_off=? WHERE scope=?`, base, modes.All); err != nil {
			return err
		}
	} else if _, err := tx.Exec(`INSERT INTO modes(scope,mode,since) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET mode=excluded.mode,
	  since=CASE WHEN modes.mode<>excluded.mode THEN excluded.since ELSE modes.since END`, modes.All, base, at); err != nil {
		return err
	}
	for _, k := range detect.RuleKeys {
		scope := "rule:" + k
		r, err := modeOf(tx, scope)
		if err != nil {
			return err
		}
		want := modes.Enforce
		switch {
		case slices.Contains(st.RulesOff, k):
			want = modes.Off
		case st.RulesWatch == nil && r.Mode == modes.Watch, slices.Contains(st.RulesWatch, k):
			want = modes.Watch
		}
		if err := setRule(tx, scope, want, at); err != nil {
			return err
		}
	}
	return nil
}

// PortOff returns the switches per port ("443/tcp"): Off is Watch.
func (s *Store) PortOff() (map[string]services.Off, error) {
	rows, err := s.db.Query(`SELECT scope,mode,since,on_since FROM modes WHERE scope LIKE 'port:%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]services.Off{}
	for rows.Next() {
		var k, m string
		var o services.Off
		if err := rows.Scan(&k, &m, &o.Since, &o.OnSince); err != nil {
			return nil, err
		}
		o.Off, o.Silent = m != modes.Enforce, m == modes.Off
		out[strings.TrimPrefix(k, "port:")] = o
	}
	return out, rows.Err()
}

// SavePortOff replaces the switches per port.
func (s *Store) SavePortOff(p map[string]services.Off) error {
	if err := s.savePortOff0(p); err != nil {
		return err
	}
	return nil
}

func (s *Store) savePortOff0(p map[string]services.Off) error {
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM modes WHERE scope LIKE 'port:%'`); err != nil {
			return err
		}
		return savePorts(tx, p)
	})
}

func savePorts(tx *sql.Tx, p map[string]services.Off) error {
	for k, o := range p {
		if err := savePort(tx, k, o); err != nil {
			return err
		}
	}
	return nil
}

func savePort(tx *sql.Tx, key string, o services.Off) error {
	m := modes.Enforce
	switch {
	case o.Off && o.Silent:
		m = modes.Off
	case o.Off:
		m = modes.Watch
	}
	_, err := tx.Exec(`INSERT INTO modes(scope,mode,since,on_since) VALUES(?,?,?,?) ON CONFLICT(scope) DO UPDATE SET
	  mode=excluded.mode, since=excluded.since, on_since=excluded.on_since`, "port:"+key, m, o.Since, o.OnSince)
	return err
}
