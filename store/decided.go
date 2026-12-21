package store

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
