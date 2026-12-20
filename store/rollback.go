package store

import (
	"database/sql"
	"encoding/json"
	"strings"

	"bouncer/detect"
	"bouncer/modes"
	"bouncer/services"
)

// A rollback to 0.19.1 keeps working: 0.19.1 reads the allowlist from
// allow, the people from people, the Off button and the service switches
// from kv, and dry run and the rules switched off from the settings. Every
// change to the never-ban list and the modes is copied there too. A rule or
// service in Watch is off to 0.19.1: it bans nothing for it.

// mirror019 copies the never-ban list and the modes to where 0.19.1 reads them.
func mirror019(tx *sql.Tx) error {
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM allow`, nil},
		{`INSERT INTO allow(network,note,on_) SELECT entry,note,on_ FROM never_ban WHERE kind=?`, []any{KindAllowed}},
		{`DELETE FROM people`, nil},
		{`INSERT INTO people(network,why,until) SELECT entry,note,coalesce(until,0) FROM never_ban WHERE kind=?`, []any{KindPerson}},
	} {
		if _, err := tx.Exec(q.sql, q.args...); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT scope,mode,since,on_since,before_off FROM modes`)
	if err != nil {
		return err
	}
	ms := map[string]ModeRow{}
	for rows.Next() {
		var k string
		var r ModeRow
		if err := rows.Scan(&k, &r.Mode, &r.Since, &r.OnSince, &r.BeforeOff); err != nil {
			rows.Close()
			return err
		}
		ms[k] = r
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	all := ms[modes.All]
	off := ""
	if all.Mode == modes.Off {
		off = "1"
	}
	ports := map[string]services.Off{}
	for k, r := range ms {
		if key, ok := strings.CutPrefix(k, "port:"); ok {
			ports[key] = services.Off{Off: r.Mode != modes.Enforce, Since: r.Since, OnSince: r.OnSince}
		}
	}
	pj, _ := json.Marshal(ports)
	for k, v := range map[string]string{"off": off, "portoff": string(pj)} {
		if _, err := tx.Exec(`INSERT INTO kv(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, k, v); err != nil {
			return err
		}
	}
	rulesOff := []string{}
	for _, k := range detect.RuleKeys {
		if m := ms["rule:"+k].Mode; m == modes.Off || m == modes.Watch {
			rulesOff = append(rulesOff, k)
		}
	}
	dry := all.Mode == modes.Watch || all.Mode == modes.Off && all.BeforeOff == modes.Watch
	raw := "{}"
	switch err := tx.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw); err {
	case nil:
	case sql.ErrNoRows:
		if dry == DefaultSettings().DryRun && len(rulesOff) == 0 {
			return nil // 0.19.1's defaults are right
		}
	default:
		return err
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return err
	}
	m["dryRun"], _ = json.Marshal(dry)
	m["rulesOff"], _ = json.Marshal(rulesOff)
	b, _ := json.Marshal(m)
	_, err = tx.Exec(`INSERT INTO settings(id,json) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET json=excluded.json`, string(b))
	return err
}

func (s *Store) mirror() error { return s.inTx(mirror019) }
