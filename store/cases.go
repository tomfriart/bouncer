package store

import (
	"database/sql"
	"fmt"
	"time"
)

// Case is what bouncer thinks of one network. In 0.20 cases follow the bans
// and reviews (syncCase); nothing reads them yet.
type Case struct {
	Network  string `json:"network"`
	State    string `json:"state"` // watching, review, banned, ended, pardoned
	Score    int    `json:"score"`
	Strikes  int    `json:"strikes"`
	BanStart int64  `json:"banStart,omitempty"`
	BanEnd   *int64 `json:"banEnd,omitempty"` // nil: no end
	Length   string `json:"length,omitempty"` // rule, short (uncertain evidence), hand, manual
	Updated  int64  `json:"updated"`
}

// CaseEvent is one change of a case's state. Rows are only ever added.
type CaseEvent struct {
	ID      int64  `json:"id"`
	Network string `json:"network"`
	At      int64  `json:"at"`
	From    string `json:"from"`
	To      string `json:"to"`
	Reason  string `json:"reason"`
	By      string `json:"by"`
}

const caseSchema = `
CREATE TABLE cases(network TEXT PRIMARY KEY, state TEXT NOT NULL, score INTEGER NOT NULL DEFAULT 0,
  strikes INTEGER NOT NULL DEFAULT 0, ban_start INTEGER NOT NULL DEFAULT 0, ban_end INTEGER,
  length TEXT NOT NULL DEFAULT '', updated INTEGER NOT NULL);
CREATE INDEX cases_state ON cases(state);
CREATE INDEX cases_updated ON cases(updated);
CREATE TABLE case_history(id INTEGER PRIMARY KEY, network TEXT NOT NULL, at INTEGER NOT NULL,
  from_ TEXT NOT NULL, to_ TEXT NOT NULL, reason TEXT NOT NULL, by_ TEXT NOT NULL);
CREATE INDEX case_history_net ON case_history(network, id);
CREATE INDEX case_history_at ON case_history(at);
`

// who made a change, in the history
const (
	byBouncer = "bouncer"
	byYou     = "you"
)

var nowUnix = func() int64 { return time.Now().Unix() }

type querier interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

func (s *Store) inTx(f func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// syncCase brings a network's case in line with its ban and open review, and
// notes a change of state in its history.
func syncCase(q querier, network string, at int64, reason, by string) error {
	return noteCase(q, network, at, reason, by, false)
}

// noteCase is syncCase; with always the history gets a line although the state
// is the same: another ban took over.
func noteCase(q querier, network string, at int64, reason, by string, always bool) error {
	var (
		have     bool
		active   bool
		unbanned sql.NullInt64
		strikes  int
		created  int64
		started  int64
		expires  sql.NullInt64
		source   string
		handset  bool
	)
	err := q.QueryRow(`SELECT active, unbanned, strikes, created, started, expires, source, handset FROM bans WHERE network=?`, network).
		Scan(&active, &unbanned, &strikes, &created, &started, &expires, &source, &handset)
	switch err {
	case nil:
		have = true
	case sql.ErrNoRows:
	default:
		return err
	}
	var reviews, step int
	if err := q.QueryRow(`SELECT count(*) FROM reviews WHERE decided=0 AND network=?`, network).Scan(&reviews); err != nil {
		return err
	}
	q.QueryRow(`SELECT step FROM bans WHERE network=?`, network).Scan(&step) // no such column yet while upgrade 2 runs
	old := ""
	if err := q.QueryRow(`SELECT state FROM cases WHERE network=?`, network).Scan(&old); err != nil && err != sql.ErrNoRows {
		return err
	}

	state := ""
	switch {
	case have && active:
		state = "banned"
	case reviews > 0:
		state = "review"
	case have && source == "manual" && expires.Valid && unbanned.Valid && unbanned.Int64 >= expires.Int64:
		state = "ended"
	case have && strikes == 0 && step == 0 && unbanned.Valid:
		state = "pardoned"
	case have:
		state = "ended"
	case old != "":
		state = "watching"
	default:
		return nil // nothing to remember
	}
	c := Case{Network: network, State: state, Updated: at}
	if have {
		c.Strikes = strikes
		c.BanStart = created
		if started > 0 {
			c.BanStart = started
		}
		if expires.Valid {
			e := expires.Int64
			c.BanEnd = &e
		}
		switch {
		case source == "manual":
			c.Length = "manual"
		case handset:
			c.Length = "hand"
		case step > 0:
			c.Length = "short"
		default:
			c.Length = "rule"
		}
	}
	if _, err := q.Exec(`INSERT INTO cases(network,state,strikes,ban_start,ban_end,length,updated) VALUES(?,?,?,?,?,?,?)
	  ON CONFLICT(network) DO UPDATE SET state=excluded.state, strikes=excluded.strikes, ban_start=excluded.ban_start,
	  ban_end=excluded.ban_end, length=excluded.length, updated=excluded.updated`,
		c.Network, c.State, c.Strikes, c.BanStart, c.BanEnd, c.Length, c.Updated); err != nil {
		return err
	}
	if old == state && !always {
		return nil
	}
	_, err = q.Exec(`INSERT INTO case_history(network,at,from_,to_,reason,by_) VALUES(?,?,?,?,?,?)`, network, at, old, state, reason, by)
	return err
}

// importCases makes the cases of a database from before 0.20.
func importCases(tx *sql.Tx) error {
	rows, err := tx.Query(`SELECT network FROM bans UNION SELECT network FROM reviews WHERE decided=0`)
	if err != nil {
		return err
	}
	var nets []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		nets = append(nets, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	at := nowUnix()
	for _, n := range nets {
		if err := syncCase(tx, n, at, "imported from 0.19", "upgrade"); err != nil {
			return err
		}
	}
	return nil
}

// Case returns a network's case, or nil.
func (s *Store) Case(network string) (*Case, error) {
	var c Case
	var end sql.NullInt64
	err := s.db.QueryRow(`SELECT network,state,score,strikes,ban_start,ban_end,length,updated FROM cases WHERE network=?`, network).
		Scan(&c.Network, &c.State, &c.Score, &c.Strikes, &c.BanStart, &end, &c.Length, &c.Updated)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if end.Valid {
		e := end.Int64
		c.BanEnd = &e
	}
	return &c, nil
}

// CaseHistory lists a network's changes of state, oldest first.
func (s *Store) CaseHistory(network string) ([]CaseEvent, error) {
	rows, err := s.db.Query(`SELECT id,network,at,from_,to_,reason,by_ FROM case_history WHERE network=? ORDER BY id`, network)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaseEvent
	for rows.Next() {
		var e CaseEvent
		if err := rows.Scan(&e.ID, &e.Network, &e.At, &e.From, &e.To, &e.Reason, &e.By); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// recordDays: a watching record with no score for this long is forgotten.
const recordDays = 30

// NoteScores puts the new engine's scores on the records: an address from
// its first score gets a watching record; the other records' scores go to 0;
// watching records quiet for recordDays are forgotten.
func (s *Store) NoteScores(scores map[string]int, at int64) error {
	return s.inTx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE cases SET score=0 WHERE score>0`); err != nil {
			return err
		}
		for n, sc := range scores {
			res, err := tx.Exec(`UPDATE cases SET score=?, updated=CASE WHEN state='watching' THEN ? ELSE updated END WHERE network=?`, sc, at, n)
			if err != nil {
				return err
			}
			if k, _ := res.RowsAffected(); k > 0 {
				continue
			}
			if _, err := tx.Exec(`INSERT INTO cases(network,state,score,updated) VALUES(?,'watching',?,?)`, n, sc, at); err != nil {
				return err
			}
			if _, err := tx.Exec(`INSERT INTO case_history(network,at,from_,to_,reason,by_) VALUES(?,?,'','watching',?,?)`,
				n, at, fmt.Sprintf("score %d", sc), byBouncer); err != nil {
				return err
			}
		}
		old := at - recordDays*86400
		// only records that never were more than watched
		gone := `SELECT network FROM cases WHERE state='watching' AND score=0 AND updated<?
		  AND network NOT IN (SELECT network FROM case_history WHERE to_<>'watching')`
		if _, err := tx.Exec(`DELETE FROM case_history WHERE network IN (`+gone+`)`, old); err != nil {
			return err
		}
		_, err := tx.Exec(`DELETE FROM cases WHERE network IN (`+gone+`)`, old)
		return err
	})
}
