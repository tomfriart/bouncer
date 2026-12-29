package detect

import "bouncer/event"

// Category groups the uncertain kinds the page sets as one: careful, normal or strict.
type Category struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Categories, in the page's order.
var Categories = []Category{{"web", "Web"}, {"logins", "Logins"}, {"ssh", "SSH"}, {"firewall", "Firewall"}}

// Levels a category can be at; "custom" is only read, when a count was changed.
var Levels = []string{"careful", "normal", "strict"}

// thresholds are a category's counts in s, to read or write.
func thresholds(s *Settings, cat string) (ts []*Threshold, b *Burst) {
	switch cat {
	case "web":
		return []*Threshold{&s.Web, &s.NoHost, &s.NoHostOwn}, &s.Burst
	case "logins":
		return []*Threshold{&s.Login}, nil
	case "ssh":
		return []*Threshold{&s.SSH}, nil
	case "firewall":
		return []*Threshold{&s.ScanPorts, &s.ScanEvents}, nil
	}
	return nil, nil
}

// levelCount is the count at a level: normal is the default, careful twice it,
// strict half of it (at least 1).
func levelCount(normal int, level string) int {
	switch level {
	case "careful":
		return normal * 2
	case "strict":
		return max(1, normal/2)
	}
	return normal
}

// Level reads a category's level from its counts; "custom" when they match none.
func Level(s Settings, cat string) string {
	d := DefaultSettings
	ts, b := thresholds(&s, cat)
	dts, db := thresholds(&d, cat)
	if ts == nil {
		return ""
	}
	for _, l := range Levels {
		ok := true
		for i, t := range ts {
			ok = ok && *t == Threshold{levelCount(dts[i].Count, l), dts[i].Minutes}
		}
		if b != nil {
			ok = ok && *b == Burst{levelCount(db.Count, l), db.Seconds}
		}
		if ok {
			return l
		}
	}
	return "custom"
}

// SetLevel sets a category's counts to a level, minutes to their defaults.
// false: an unknown category or level.
func SetLevel(s *Settings, cat, level string) bool {
	d := DefaultSettings
	ts, b := thresholds(s, cat)
	dts, db := thresholds(&d, cat)
	known := false
	for _, l := range Levels {
		known = known || l == level
	}
	if ts == nil || !known {
		return false
	}
	for i, t := range ts {
		*t = Threshold{levelCount(dts[i].Count, level), dts[i].Minutes}
	}
	if b != nil {
		*b = Burst{levelCount(db.Count, level), db.Seconds}
	}
	return true
}

// Worth is what one event of kind k adds to its address's score in the new
// engine: 100 for certain kinds, else 100 ÷ its rule's count (0: the rule is off).
func Worth(s Settings, k event.Kind) float64 {
	var th Threshold
	switch k {
	case event.Probe, event.Exploit, event.TrapName, event.Agent:
		return 100
	case event.SSH:
		th = s.SSH
	case event.Web:
		th = s.Web
	case event.WAF:
		th = s.WAF
	case event.Login:
		th = s.Login
	case event.NoHost:
		th = s.NoHost
	case event.Scan:
		th = s.ScanEvents
	}
	if th.Count <= 0 {
		return 0
	}
	return 100 / float64(th.Count)
}
