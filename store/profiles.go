package store

import (
	"database/sql"
	"net/netip"
	"slices"

	"bouncer/triage"
)

// SaveProfiles stores what addresses did in the last 24 hours, and forgets the
// ones last seen before a time. In parts, so nothing waits long for it.
func (s *Store) SaveProfiles(ps []triage.Saved, before int64) error {
	if _, err := s.db.Exec(`DELETE FROM profiles WHERE last<?`, before); err != nil {
		return err
	}
	for part := range slices.Chunk(ps, 2000) {
		if err := s.inTx(func(tx *sql.Tx) error {
			put, err := tx.Prepare(`INSERT INTO profiles(network, last, data) VALUES(?,?,?)
			  ON CONFLICT(network) DO UPDATE SET last=excluded.last, data=excluded.data`)
			if err != nil {
				return err
			}
			defer put.Close()
			for _, p := range part {
				if _, err := put.Exec(p.Network.String(), p.Last, p.Data); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// Profiles lists the saved profiles last seen since a time, newest first.
func (s *Store) Profiles(since int64) ([]triage.Saved, error) {
	rows, err := s.db.Query(`SELECT network, last, data FROM profiles WHERE last>=? ORDER BY last DESC`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []triage.Saved
	for rows.Next() {
		var p triage.Saved
		var network string
		if err := rows.Scan(&network, &p.Last, &p.Data); err != nil {
			return nil, err
		}
		if p.Network, err = netip.ParsePrefix(network); err == nil {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}
