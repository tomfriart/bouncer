package store

import (
	"database/sql"

	"bouncer/detect"
	"bouncer/learn"
)

// What was learned from people: the days an address was provably one, the
// requests that are normal here, the counts that follow them, and the found
// probe patterns that were wrong.

// PersonDay is a day (unix/86400) an address group was provably a person, and
// by what: "home", "allowed", "login", or "you" said so.
type PersonDay struct {
	Network string
	Day     int64
	Why     string
}

// AddPersonDays notes days. Your word goes before what was noted for a day.
func (s *Store) AddPersonDays(ds []PersonDay) error {
	if len(ds) == 0 {
		return nil
	}
	return s.inTx(func(tx *sql.Tx) error {
		for _, d := range ds {
			if _, err := tx.Exec(`INSERT INTO person_days(network,day,why) VALUES(?,?,?)
			  ON CONFLICT(network,day) DO UPDATE SET why='you' WHERE excluded.why='you' AND why<>'you'`, d.Network, d.Day, d.Why); err != nil {
				return err
			}
		}
		return nil
	})
}

// PersonDays lists the days noted since a day, oldest first.
func (s *Store) PersonDays(since int64) ([]PersonDay, error) {
	rows, err := s.db.Query(`SELECT network, day, why FROM person_days WHERE day>=? ORDER BY day, network`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PersonDay
	for rows.Next() {
		var d PersonDay
		if err := rows.Scan(&d.Network, &d.Day, &d.Why); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneLearned forgets who was here, and which counts moved, before a day.
func (s *Store) PruneLearned(before int64) error {
	if _, err := s.db.Exec(`DELETE FROM person_days WHERE day<?`, before); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM limit_changes WHERE at<?`, before*86400)
	return err
}

// Normal is a request people here make although it is refused: it counts
// against nobody.
type Normal struct {
	detect.Asked
	Who   string `json:"who"` // what showed that the first one was a person (PersonDay.Why)
	Added int64  `json:"added"`
	Used  int64  `json:"used"` // when a person last made it
}

// Normals is the "Normal here" list, last used first.
func (s *Store) Normals() ([]Normal, error) { return s.normals(0) }

// ForgottenNormals are the requests the owner took off the list.
func (s *Store) ForgottenNormals() ([]Normal, error) { return s.normals(1) }

func (s *Store) normals(forgotten int) ([]Normal, error) {
	rows, err := s.db.Query(`SELECT host, page, who, added, used FROM normal WHERE forgotten=? ORDER BY used DESC, host, page`, forgotten)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Normal{}
	for rows.Next() {
		var n Normal
		if err := rows.Scan(&n.Host, &n.Page, &n.Who, &n.Added, &n.Used); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// LearnNormal puts requests on the list, or notes that people made them again.
// The longest unused go when there are more than keep.
func (s *Store) LearnNormal(ns []Normal, keep int) error {
	if len(ns) == 0 {
		return nil
	}
	return s.inTx(func(tx *sql.Tx) error {
		for _, n := range ns {
			if _, err := tx.Exec(`INSERT INTO normal(host,page,who,added,used) VALUES(?,?,?,?,?)
			  ON CONFLICT(host,page) DO UPDATE SET used=max(used, excluded.used)`, n.Host, n.Page, n.Who, n.Added, n.Used); err != nil {
				return err
			}
		}
		_, err := tx.Exec(`DELETE FROM normal WHERE forgotten=0 AND rowid NOT IN (SELECT rowid FROM normal WHERE forgotten=0 ORDER BY used DESC, added DESC LIMIT ?)`, keep)
		return err
	})
}

// ForgetUnused takes off the list what no person asked for since a time.
func (s *Store) ForgetUnused(before int64) (int64, error) {
	r, err := s.db.Exec(`DELETE FROM normal WHERE forgotten=0 AND used<?`, before)
	if err != nil {
		return 0, err
	}
	return r.RowsAffected()
}

// ForgetNormal takes a request off the list for good: it isn't learned again.
// It reports whether the request was on it.
func (s *Store) ForgetNormal(a detect.Asked) (bool, error) {
	r, err := s.db.Exec(`UPDATE normal SET forgotten=1 WHERE host=? AND page=? AND forgotten=0`, a.Host, a.Page)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n > 0, err
}

// WrongPattern is a found probe pattern that took a person's request for a
// probe, and that request.
type WrongPattern struct {
	Pattern string `json:"pattern"`
	Page    string `json:"page"`
	Host    string `json:"host"`
	Who     string `json:"who"`
	At      int64  `json:"at"`   // when it was dropped
	Back    bool   `json:"back"` // the owner put it back
}

// AddWrongPattern notes a dropped pattern.
func (s *Store) AddWrongPattern(p WrongPattern) error {
	_, err := s.db.Exec(`INSERT INTO patterns(pattern,page,host,who,at,back) VALUES(?,?,?,?,?,0)
	  ON CONFLICT(pattern) DO UPDATE SET page=excluded.page, host=excluded.host, who=excluded.who, at=excluded.at, back=0`, p.Pattern, p.Page, p.Host, p.Who, p.At)
	return err
}

// PatternBack notes that the owner put a dropped pattern back.
func (s *Store) PatternBack(pattern string) error {
	_, err := s.db.Exec(`UPDATE patterns SET back=1 WHERE pattern=?`, pattern)
	return err
}

// WrongPatterns lists the dropped patterns, newest first.
func (s *Store) WrongPatterns() ([]WrongPattern, error) {
	rows, err := s.db.Query(`SELECT pattern, page, host, who, at, back FROM patterns ORDER BY at DESC, pattern`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []WrongPattern{}
	for rows.Next() {
		var p WrongPattern
		var back int
		if err := rows.Scan(&p.Pattern, &p.Page, &p.Host, &p.Who, &p.At, &back); err != nil {
			return nil, err
		}
		p.Back = back == 1
		out = append(out, p)
	}
	return out, rows.Err()
}

// Limits are the learned counts.
func (s *Store) Limits() ([]learn.Limit, error) {
	rows, err := s.db.Query(`SELECT rule, base, win, value, most, days, held FROM limits ORDER BY rule`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []learn.Limit
	for rows.Next() {
		var l learn.Limit
		if err := rows.Scan(&l.Rule, &l.Base, &l.Win, &l.Value, &l.Most, &l.Days, &l.Held); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// SaveLimits replaces the learned counts, and notes which moved.
func (s *Store) SaveLimits(ls []learn.Limit, moved []learn.Change, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`DELETE FROM limits`); err != nil {
			return err
		}
		for _, l := range ls {
			if _, err := tx.Exec(`INSERT INTO limits(rule,base,win,value,most,days,held) VALUES(?,?,?,?,?,?,?)`, l.Rule, l.Base, l.Win, l.Value, l.Most, l.Days, l.Held); err != nil {
				return err
			}
		}
		for _, c := range moved {
			if _, err := tx.Exec(`INSERT INTO limit_changes(at,rule,was,now,most,undone) VALUES(?,?,?,?,?,?)`, at, c.Rule, c.Was, c.Now, c.Most, c.Undone); err != nil {
				return err
			}
		}
		return nil
	})
}

// LimitChange is a count that moved, and when.
type LimitChange struct {
	At int64 `json:"at"`
	learn.Change
}

// LimitChanges lists the counts that moved since a time, newest first.
func (s *Store) LimitChanges(since int64) ([]LimitChange, error) {
	rows, err := s.db.Query(`SELECT at, rule, was, now, most, undone FROM limit_changes WHERE at>=? ORDER BY at DESC, rowid DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LimitChange{}
	for rows.Next() {
		var c LimitChange
		if err := rows.Scan(&c.At, &c.Rule, &c.Was, &c.Now, &c.Most, &c.Undone); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
