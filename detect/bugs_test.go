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
