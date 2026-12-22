package store

import "database/sql"

// AddBlocked adds what country blocking stopped, per country ("??": unknown),
// to the hour of at.
func (s *Store) AddBlocked(n map[string]uint64, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		for c, k := range n {
			if _, err := tx.Exec(`INSERT INTO blocked(hour, country, tries) VALUES(?,?,?)
ON CONFLICT(hour, country) DO UPDATE SET tries=tries+excluded.tries`, at/3600, c, k); err != nil {
				return err
			}
		}
		return nil
	})
}

// Blocked is what country blocking stopped since a time, per country, and since
// when it is counted (0: nothing yet).
func (s *Store) Blocked(since int64) (map[string]uint64, int64, error) {
	var first sql.NullInt64
	if err := s.db.QueryRow(`SELECT min(hour) FROM blocked`).Scan(&first); err != nil {
		return nil, 0, err
	}
	rows, err := s.db.Query(`SELECT country, sum(tries) FROM blocked WHERE hour>=? GROUP BY country`, since/3600)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[string]uint64{}
	for rows.Next() {
		var c string
		var n uint64
		if err := rows.Scan(&c, &n); err != nil {
			return nil, 0, err
		}
		out[c] = n
	}
	return out, first.Int64 * 3600, rows.Err()
}

// FoldBlocked makes one row per country and day of the hours before a time.
func (s *Store) FoldBlocked(before int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		to := before / 86400 * 24
		if _, err := tx.Exec(`INSERT INTO blocked(hour, country, tries)
SELECT hour/24*24, country, sum(tries) FROM blocked WHERE hour<? AND hour%24<>0 GROUP BY hour/24, country
ON CONFLICT(hour, country) DO UPDATE SET tries=tries+excluded.tries`, to); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM blocked WHERE hour<? AND hour%24<>0`, to)
		return err
	})
}
