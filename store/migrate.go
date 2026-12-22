package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
)

// upgrade is one numbered step of the database: upgrades[i] takes version i to i+1.
type upgrade func(tx *sql.Tx) error

// upgrades never change once released; a new one is added at the end.
var upgrades = []upgrade{
	// 1: 0.19's tables, as they are; marks the database as known.
	func(tx *sql.Tx) error { return nil },
	// 2: one case per network, filled from 0.19's bans and reviews.
	func(tx *sql.Tx) error {
		if _, err := tx.Exec(caseSchema); err != nil {
			return err
		}
		return importCases(tx)
	},
	// 3: the never-ban list and the modes, from the allowlist, people and switches of 0.20.
	importNeverBan,
	// 4: where the new engine, in Watch, decides differently from the old one.
	func(tx *sql.Tx) error {
		_, err := tx.Exec(shadowSchema)
		return err
	},
	// 5: the rules engine and the way back to 0.19.1 are gone: their tables,
	// 0.19.1's switches, and the engine setting "rules".
	cleanup026,
	// 6: what each line asked for.
	upgrade028,
}

// The disagreements of the rules and the new engine, 0.22 to 0.25.
const shadowSchema = `
CREATE TABLE shadow_diffs(day TEXT NOT NULL, network TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL,
  old_why TEXT NOT NULL, new_why TEXT NOT NULL, score INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
  PRIMARY KEY(day, network));
CREATE INDEX shadow_diffs_last ON shadow_diffs(last);
`

func cleanup026(tx *sql.Tx) error {
	if _, err := tx.Exec(`DROP TABLE IF EXISTS allow; DROP TABLE IF EXISTS people; DROP TABLE IF EXISTS shadow_diffs;
DELETE FROM kv WHERE key IN ('off','portoff');`); err != nil {
		return err
	}
	raw := ""
	switch err := tx.QueryRow(`SELECT json FROM settings WHERE id=1`).Scan(&raw); err {
	case nil:
	case sql.ErrNoRows:
		return nil
	default:
		return err
	}
	m := map[string]json.RawMessage{}
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return err
	}
	if string(m["engine"]) == `"rules"` {
		m["engine"] = json.RawMessage(`"new"`)
		b, _ := json.Marshal(m)
		_, err := tx.Exec(`UPDATE settings SET json=? WHERE id=1`, string(b))
		return err
	}
	return nil
}

// upgradeRelease names the release whose upgrade a database of each version
// gets first: its copy is kept as bouncer.db.pre-<release>.
var upgradeRelease = []string{"0.20", "0.20", "0.21", "0.22", "0.26", "0.28"}

// version reads the database's version (0: before 0.20, or new).
func version(q querier) (int, error) {
	var v string
	err := q.QueryRow(`SELECT value FROM kv WHERE key='schema_version'`).Scan(&v)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(v)
}

// migrate runs the steps the database hasn't had, each in its own
// transaction with its version number: a failed step changes nothing.
func migrate(db *sql.DB, steps []upgrade) error {
	v, err := version(db)
	if err != nil {
		return fmt.Errorf("reading the database version: %w", err)
	}
	if v > len(steps) {
		return fmt.Errorf("the database is version %d, from a newer bouncer; this one knows up to %d", v, len(steps))
	}
	for ; v < len(steps); v++ {
		tx, err := db.Begin()
		if err != nil {
			return err
		}
		if err := steps[v](tx); err != nil {
			tx.Rollback()
			return fmt.Errorf("upgrading the database to version %d: %w", v+1, err)
		}
		if _, err := tx.Exec(`INSERT INTO kv(key,value) VALUES('schema_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, strconv.Itoa(v+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("upgrading the database to version %d: %w", v+1, err)
		}
	}
	return nil
}

// backup copies a database next to it, once per release, before it is upgraded.
func backup(db *sql.DB, path string) error {
	v, err := version(db)
	if err != nil || v >= len(upgrades) {
		return nil // no kv table yet, or nothing to upgrade
	}
	dst := path + ".pre-" + upgradeRelease[min(v, len(upgradeRelease)-1)]
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	tmp := dst + ".tmp" // a copy that stopped halfway must not pass for a whole one
	os.Remove(tmp)
	_, err = db.Exec(`VACUUM INTO ?`, tmp)
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("copying the database before its upgrade: %w", err)
	}
	return nil
}

// SchemaVersion reports the database's version.
func (s *Store) SchemaVersion() int {
	v, _ := version(s.db)
	return v
}
