package detect

import (
	"fmt"
	"testing"

	"bouncer/event"
)

func TestBugProtectedRangeHidesAttacker(t *testing.T) {
	var bans []BanInfo
	for i := 1; i <= 5; i++ {
		bans = append(bans, BanInfo{Network: fmt.Sprintf("198.51.100.%d/32", i), Source: "rule", Created: now - 86400, Active: true})
	}
	var b evb
	b.burst(5, 60, event.SSH, "198.51.100.9", same("root"))
	in := Input{Now: now, Events: b.evs, Bans: bans, Allow: []string{"198.51.100.200/32"}, Settings: DefaultSettings}
	ds := reached(in)
	for _, d := range ds {
		if d.Network == "198.51.100.9/32" && d.Protected == "" {
			return
		}
	}
	t.Fatalf("198.51.100.9 not banned; decisions %+v", ds)
}

func TestBugMultiCountUnits(t *testing.T) {
	var b evb
	for i := 0; i < 4; i++ {
		b.add(now-3000+int64(i)*60, event.SSH, "203.0.113.5", "root")
		b.add(now-1200+int64(i)*60, event.SSH, "203.0.113.5", "root")
	}
	b.add(now, event.Scan, "203.0.113.5", "tcp/8080")
	var got []string
	for _, s := range Scores(Input{Now: now, Events: b.evs, Settings: DefaultSettings}) {
		if s.Count >= s.Need {
			got = append(got, fmt.Sprintf("%s %d/%d", s.Rule, s.Count, s.Need))
		}
	}
	if len(got) != 1 || got[0] != "multi 2/2" {
		t.Fatalf("reached %q, want multi 2/2 (kinds)", got)
	}
}
