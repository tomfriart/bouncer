package engine

import (
	"bouncer/firewall"
)

// blockedHours: how long what country blocking stopped is kept per hour; then
// per day.
const blockedHours = 8 * 86400

// SaveTries keeps what country blocking stopped, per country, of a table about
// to be replaced (Table.OnResetTries).
func (e *Engine) SaveTries(tries []firewall.BanHit) {
	if err := e.St.AddBlocked(e.byCountry(tries), e.now()); err != nil {
		e.Log.Warn("save what country blocking stopped", "err", err)
	}
}

func (e *Engine) byCountry(tries []firewall.BanHit) map[string]uint64 {
	out := map[string]uint64{}
	for _, x := range tries {
		c := "??"
		if e.Country != nil {
			c = e.Country(x.From.String())
		}
		out[c] += x.Packets
	}
	return out
}

// BlockedTries is how often country blocking stopped a new connection since a
// time, per country, and since when that is counted: what was kept plus the
// live table's counts.
func (e *Engine) BlockedTries(since int64) (map[string]uint64, int64, error) {
	out, first, err := e.St.Blocked(since)
	if err != nil || e.Table == nil || since > e.now() {
		return out, first, err
	}
	live, err := e.Table.Tries()
	if err != nil {
		return out, first, nil // no table, or one without these counts
	}
	for c, n := range e.byCountry(live) {
		out[c] += n
		if first == 0 {
			first = e.now()
		}
	}
	return out, first, nil
}
