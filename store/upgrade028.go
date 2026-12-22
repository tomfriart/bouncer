package store

import (
	"database/sql"

	"bouncer/readers"
)

// keptDays: how far back any rule or lesson looks at events.
const keptDays = 31

// upgrade028 brings the database to 0.28.
func upgrade028(tx *sql.Tx) error {
	if _, err := tx.Exec(`
ALTER TABLE events ADD COLUMN host TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN page TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN conn TEXT NOT NULL DEFAULT '';
ALTER TABLE events ADD COLUMN tried INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE bans ADD COLUMN weighed TEXT NOT NULL DEFAULT '';
ALTER TABLE decisions ADD COLUMN step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE decisions ADD COLUMN secs INTEGER NOT NULL DEFAULT 0;
CREATE TABLE steps(network TEXT PRIMARY KEY, step INTEGER NOT NULL, until INTEGER NOT NULL);
CREATE TABLE profiles(network TEXT PRIMARY KEY, last INTEGER NOT NULL, data BLOB NOT NULL);
CREATE INDEX profiles_last ON profiles(last);
CREATE TABLE person_days(network TEXT NOT NULL, day INTEGER NOT NULL, why TEXT NOT NULL, PRIMARY KEY(network, day));
CREATE TABLE normal(host TEXT NOT NULL, page TEXT NOT NULL, who TEXT NOT NULL, added INTEGER NOT NULL, used INTEGER NOT NULL,
  forgotten INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(host, page));
CREATE TABLE patterns(pattern TEXT PRIMARY KEY, page TEXT NOT NULL, host TEXT NOT NULL, who TEXT NOT NULL, at INTEGER NOT NULL,
  back INTEGER NOT NULL DEFAULT 0);
CREATE TABLE limits(rule TEXT PRIMARY KEY, base INTEGER NOT NULL, win INTEGER NOT NULL, value INTEGER NOT NULL, most INTEGER NOT NULL,
  days INTEGER NOT NULL, held INTEGER NOT NULL DEFAULT 0);
CREATE TABLE limit_changes(at INTEGER NOT NULL, rule TEXT NOT NULL, was INTEGER NOT NULL, now INTEGER NOT NULL, most INTEGER NOT NULL,
  undone INTEGER NOT NULL DEFAULT 0);
CREATE TABLE blocked(hour INTEGER NOT NULL, country TEXT NOT NULL, tries INTEGER NOT NULL, PRIMARY KEY(hour, country));
DROP TABLE IF EXISTS short_bans;
UPDATE case_history SET by_='you', reason='unbanned' WHERE reason='unbanned by the owner';
UPDATE case_history SET by_='bouncer' WHERE by_ IN ('0.19 engine', 'new engine');`); err != nil {
		return err
	}
	if err := fillAsked(tx, nowUnix()-keptDays*86400); err != nil {
		return err
	}
	// the "several kinds of attack" rule is gone
	_, err := tx.Exec(`DELETE FROM modes WHERE scope='rule:multi'`)
	return err
}

// fillAsked reads the name and page of Traefik's kept lines since a time. SSH
// lines from before stay without a connection: each counts, as it did.
func fillAsked(tx *sql.Tx, since int64) error {
	type line struct {
		id  int64
		raw string
	}
	set, err := tx.Prepare(`UPDATE events SET host=?, page=? WHERE id=?`)
	if err != nil {
		return err
	}
	defer set.Close()
	for last := int64(0); ; {
		rows, err := tx.Query(`SELECT id, raw FROM events WHERE source='traefik' AND time>=? AND id>? ORDER BY id LIMIT 1000`, since, last)
		if err != nil {
			return err
		}
		var lines []line
		for rows.Next() {
			var l line
			if err := rows.Scan(&l.id, &l.raw); err != nil {
				rows.Close()
				return err
			}
			lines = append(lines, l)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(lines) == 0 {
			return nil
		}
		for _, l := range lines {
			last = l.id
			if host, page := readers.Asked(l.raw); host != "" || page != "" {
				if _, err := set.Exec(host, page, l.id); err != nil {
					return err
				}
			}
		}
	}
}
