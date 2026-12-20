package store

import "database/sql"

// The new engine runs in Watch beside the old one (0.22): every address where
// they decide differently is kept per day, 30 days.
const shadowSchema = `
CREATE TABLE shadow_diffs(day TEXT NOT NULL, network TEXT NOT NULL, old TEXT NOT NULL, new TEXT NOT NULL,
  old_why TEXT NOT NULL, new_why TEXT NOT NULL, score INTEGER NOT NULL, first INTEGER NOT NULL, last INTEGER NOT NULL,
  PRIMARY KEY(day, network));
CREATE INDEX shadow_diffs_last ON shadow_diffs(last);
`

// ShadowDiff is one address where the old and the new engine disagree.
type ShadowDiff struct {
	Day     string `json:"day"`
	Network string `json:"network"`
	Old     string `json:"old"` // ban, review, leave
	New     string `json:"new"` // ban, review, spared, watching, never
	OldWhy  string `json:"oldWhy"`
	NewWhy  string `json:"newWhy"`
	Score   int    `json:"score"`
	First   int64  `json:"first"`
	Last    int64  `json:"last"`
}

// SaveShadow notes disagreements; a network's row of the day keeps its first time.
func (s *Store) SaveShadow(ds []ShadowDiff) error {
	if len(ds) == 0 {
		return nil
	}
	return s.inTx(func(tx *sql.Tx) error {
		for _, d := range ds {
			if _, err := tx.Exec(`INSERT INTO shadow_diffs(day,network,old,new,old_why,new_why,score,first,last) VALUES(?,?,?,?,?,?,?,?,?)
			  ON CONFLICT(day,network) DO UPDATE SET old=excluded.old, new=excluded.new, old_why=excluded.old_why,
			  new_why=excluded.new_why, score=excluded.score, last=excluded.last`,
				d.Day, d.Network, d.Old, d.New, d.OldWhy, d.NewWhy, d.Score, d.First, d.Last); err != nil {
				return err
			}
		}
		return nil
	})
}

// ShadowDiffs lists the disagreements last seen at or after since, newest first.
func (s *Store) ShadowDiffs(since int64) ([]ShadowDiff, error) {
	rows, err := s.db.Query(`SELECT day,network,old,new,old_why,new_why,score,first,last FROM shadow_diffs WHERE last>=? ORDER BY last DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShadowDiff{}
	for rows.Next() {
		var d ShadowDiff
		if err := rows.Scan(&d.Day, &d.Network, &d.Old, &d.New, &d.OldWhy, &d.NewWhy, &d.Score, &d.First, &d.Last); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneShadow forgets disagreements last seen before a time.
func (s *Store) PruneShadow(before int64) error {
	_, err := s.db.Exec(`DELETE FROM shadow_diffs WHERE last<?`, before)
	return err
}

// PersonDecidedAt: when you last decided a review of the network "person"; 0: never.
func (s *Store) PersonDecidedAt(network string) int64 {
	var at int64
	s.db.QueryRow(`SELECT coalesce(max(decided),0) FROM reviews WHERE network=? AND outcome='person'`, network).Scan(&at)
	return at
}

// HasListed: the network was already listed for the rule (dry run, Watch, Off).
func (s *Store) HasListed(network, rule string) bool {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM decisions WHERE network=? AND rule=? AND applied=0 AND protected=''`, network, rule).Scan(&n)
	return n > 0
}
