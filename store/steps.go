package store

import "database/sql"

// Bans that rest on counts have steps of their own, apart from the strikes for
// hard proof: the table steps holds the step each address was on and when that
// ban ended, or will.

// Step is the step an address was last on, and when that ban ends or ended;
// 0 when it has none.
func (s *Store) Step(network string) (step int, until int64, err error) {
	err = s.db.QueryRow(`SELECT step, until FROM steps WHERE network=?`, network).Scan(&step, &until)
	if err == sql.ErrNoRows {
		return 0, 0, nil
	}
	return step, until, err
}

// PutUnsure stores a ban that rests on counts (b.Step), and when it ends. With
// climb the address moves to that step; without, it stays on the one it had.
func (s *Store) PutUnsure(b *Ban, climb bool) error {
	until := b.Created
	if b.Expires != nil {
		until = *b.Expires
	}
	return s.inTx(func(tx *sql.Tx) error {
		if err := putBanWords(tx, b, b.words(!climb)); err != nil {
			return err
		}
		if !climb {
			_, err := tx.Exec(`UPDATE steps SET until=? WHERE network=?`, until, b.Network)
			return err
		}
		_, err := tx.Exec(`INSERT INTO steps(network,step,until) VALUES(?,?,?) ON CONFLICT(network) DO UPDATE SET step=excluded.step, until=excluded.until`,
			b.Network, b.Step, until)
		return err
	})
}

// Due says whether a running ban has reached its end.
func (s *Store) Due(now int64) bool {
	var due bool
	s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM bans WHERE active=1 AND expires<=?)`, now).Scan(&due)
	return due
}

// PruneSteps forgets the steps of bans that ended before a time.
func (s *Store) PruneSteps(before int64) error {
	_, err := s.db.Exec(`DELETE FROM steps WHERE until<?`, before)
	return err
}

// stepEnded notes that a network's ban ends now, if it rests on counts: from
// here its quiet days count. Before the ban's row loses its step.
func stepEnded(q querier, network string, at int64) error {
	_, err := q.Exec(`UPDATE steps SET until=? WHERE network=? AND EXISTS(SELECT 1 FROM bans WHERE network=? AND step>0 AND active=1)`, at, network, network)
	return err
}
