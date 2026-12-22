package web

import "bouncer/store"

// blocked is what the map on Statistics shows of country blocking: how often it
// stopped a new connection per country since a time, which countries it is for,
// and the ports open to every country.
func (s *Server) blocked(since int64) map[string]any {
	tries, first, _ := s.eng.BlockedTries(since)
	n := make(map[string]int, len(tries))
	for c, k := range tries {
		n[c] = int(k)
	}
	st, err := s.st.Settings()
	if err != nil {
		st = store.Settings{}
	}
	mode := "block"
	if st.CountryMode == "allow" {
		mode = "allow"
	}
	svc, _ := s.eng.Services()
	return map[string]any{"countries": topMap(n, len(n), nil), "since": first, "mode": mode, "chosen": append([]string{}, st.Countries...),
		"on": len(st.Countries) > 0 && !s.eng.Off(), "open": portStrings(append(svc.CountryExempt, svc.Off...))}
}
