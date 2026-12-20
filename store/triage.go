package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"bouncer/detect"
)

// Review is an address Triage couldn't tell: a person or a bot? The owner decides.
type Review struct {
	ID       int64   `json:"id"`
	Network  string  `json:"network"`
	Created  int64   `json:"created"`
	Rule     string  `json:"rule"`
	Reason   string  `json:"reason"`   // what the rule saw
	Why      string  `json:"why"`      // why Triage couldn't tell
	Signs    string  `json:"-"`        // triage.Result as JSON
	Evidence []int64 `json:"evidence"` // event ids
	Decided  int64   `json:"decided,omitempty"`
	Outcome  string  `json:"outcome,omitempty"` // "ban", "person", "banned: …"
}

// AddReview opens a review, unless one is open for that network.
func (s *Store) AddReview(r Review) (bool, error) {
	if s.Reviewing(r.Network) {
		return false, nil
	}
	ev, _ := json.Marshal(r.Evidence)
	err := s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO reviews(network, created, rule, reason, why, signs, evidence) VALUES(?,?,?,?,?,?,?)`,
			r.Network, r.Created, r.Rule, r.Reason, r.Why, r.Signs, string(ev)); err != nil {
			return err
		}
		return syncCase(tx, r.Network, r.Created, "review opened: "+r.Reason, byOld)
	})
	return err == nil, err
}

// Reviewing says whether a network waits for the owner's decision.
func (s *Store) Reviewing(network string) bool {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM reviews WHERE decided=0 AND network=?`, network).Scan(&n)
	return n > 0
}

// OpenReviews lists the reviews waiting for a decision, oldest first.
func (s *Store) OpenReviews() ([]Review, error) {
	rows, err := s.db.Query(`SELECT id, network, created, rule, reason, why, signs, evidence FROM reviews WHERE decided=0 ORDER BY created, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Review{}
	for rows.Next() {
		var r Review
		var ev string
		rows.Scan(&r.ID, &r.Network, &r.Created, &r.Rule, &r.Reason, &r.Why, &r.Signs, &ev)
		json.Unmarshal([]byte(ev), &r.Evidence)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DecideReview closes a network's open review.
func (s *Store) DecideReview(network, outcome string, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE reviews SET decided=?, outcome=? WHERE decided=0 AND network=?`, at, outcome, network)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New(network + " has no open review")
		}
		return syncCase(tx, network, at, "review decided: "+outcome, byOld)
	})
}

// Person is an address the owner said is a person.
type Person struct {
	Network string `json:"network"`
	Why     string `json:"why"`
	Until   int64  `json:"until"`
}

func (s *Store) MarkPerson(network, why string, until int64) error {
	_, err := s.db.Exec(`INSERT INTO people(network, why, until) VALUES(?,?,?) ON CONFLICT(network) DO UPDATE SET why=excluded.why, until=excluded.until`,
		network, why, until)
	return err
}

func (s *Store) UnmarkPerson(network string) error {
	_, err := s.db.Exec(`DELETE FROM people WHERE network=?`, network)
	return err
}

// Marked says whether a network is marked as a person at a time, and why: a
// mark on it, on a range holding it, or on an address inside it.
func (s *Store) Marked(network string, now int64) (string, bool) {
	p, err := detect.ParsePrefix(network)
	if err != nil {
		return "", false
	}
	rows, err := s.db.Query(`SELECT network, why FROM people WHERE until>=?`, now)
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
	s.db.Exec(`DELETE FROM people WHERE until<?`, now)
	rows, err := s.db.Query(`SELECT network, why, until FROM people ORDER BY network`)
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

// TriageEntry is one of Triage's verdicts; Mode "trial" for what it would have done.
type TriageEntry struct {
	Time    int64  `json:"time"`
	Network string `json:"network"`
	Rule    string `json:"rule"`
	Verdict string `json:"verdict"`
	Why     string `json:"why"`
	Mode    string `json:"mode"`
}

// LogTriage keeps verdicts for 30 days.
func (s *Store) LogTriage(es []TriageEntry) error {
	if len(es) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, e := range es {
		if _, err := tx.Exec(`INSERT INTO triage_log(time, network, rule, verdict, why, mode) VALUES(?,?,?,?,?,?)`,
			e.Time, e.Network, e.Rule, e.Verdict, e.Why, e.Mode); err != nil {
			return err
		}
	}
	if len(es) > 0 {
		tx.Exec(`DELETE FROM triage_log WHERE time<?`, es[0].Time-30*86400)
	}
	return tx.Commit()
}

// Logged says whether this verdict was logged for a network and rule since a time.
func (s *Store) Logged(network, rule, verdict, mode string, since int64) bool {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM triage_log WHERE network=? AND rule=? AND verdict=? AND mode=? AND time>=?`, network, rule, verdict, mode, since).Scan(&n)
	return n > 0
}

// TriageLog lists verdicts since a time, newest first; mode "" for all.
func (s *Store) TriageLog(since int64, mode string) ([]TriageEntry, error) {
	var rows *sql.Rows
	var err error
	if mode == "" {
		rows, err = s.db.Query(`SELECT time, network, rule, verdict, why, mode FROM triage_log WHERE time>=? ORDER BY time DESC, id DESC LIMIT 2000`, since)
	} else {
		rows, err = s.db.Query(`SELECT time, network, rule, verdict, why, mode FROM triage_log WHERE time>=? AND mode=? ORDER BY time DESC, id DESC LIMIT 2000`, since, mode)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TriageEntry{}
	for rows.Next() {
		var e TriageEntry
		rows.Scan(&e.Time, &e.Network, &e.Rule, &e.Verdict, &e.Why, &e.Mode)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AddWrongBan notes a ban the owner said hit a person.
func (s *Store) AddWrongBan(network, rule string, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO wrong_bans(time, network, rule) VALUES(?,?,?)`, at, network, rule); err != nil {
			return err
		}
		return syncCase(tx, network, at, "wrong ban: "+rule, byOld)
	})
}

// WrongBans counts wrong bans per rule since a time.
func (s *Store) WrongBans(since int64) (map[string]int, error) {
	rows, err := s.db.Query(`SELECT rule, count(*) FROM wrong_bans WHERE time>=? GROUP BY rule`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var r string
		var n int
		rows.Scan(&r, &n)
		out[r] = n
	}
	return out, rows.Err()
}

// SetShort notes whether a ban got the short lengths although its network is
// a hosting provider's (Triage was sure by its signs), so new lengths keep it.
func (s *Store) SetShort(network string, short bool) error {
	q := `INSERT OR IGNORE INTO short_bans(network) VALUES(?)`
	if !short {
		q = `DELETE FROM short_bans WHERE network=?`
	}
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(q, network); err != nil {
			return err
		}
		return syncCase(tx, network, nowUnix(), "ban length kind changed", byOld)
	})
}

// Short says whether a ban got the short lengths on purpose.
func (s *Store) Short(network string) bool {
	var n int
	s.db.QueryRow(`SELECT count(*) FROM short_bans WHERE network=?`, network).Scan(&n)
	return n > 0
}

// Sign is a stored login ("login:app") or known app ("client:name") of a network.
type Sign struct {
	Network, Sign string
	At            int64
}

// SaveSign stores a login or known app seen at a time (the newer time wins).
func (s *Store) SaveSign(network, sign string, at int64) error {
	_, err := s.db.Exec(`INSERT INTO person_signs(network, sign, at) VALUES(?,?,?)
	  ON CONFLICT(network, sign) DO UPDATE SET at=max(at, excluded.at)`, network, sign, at)
	return err
}

// Signs lists the logins and known apps seen since a time; older ones are deleted.
func (s *Store) Signs(since int64) ([]Sign, error) {
	if _, err := s.db.Exec(`DELETE FROM person_signs WHERE at<?`, since); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT network, sign, at FROM person_signs ORDER BY at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Sign
	for rows.Next() {
		var g Sign
		if err := rows.Scan(&g.Network, &g.Sign, &g.At); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
