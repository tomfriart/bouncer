package detect

import (
	"fmt"
	"net/netip"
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
	ds := Evaluate(in)
	for _, d := range ds {
		if d.Network == "198.51.100.9/32" && d.Protected == "" {
			return
		}
	}
	t.Fatalf("198.51.100.9 not banned; decisions %+v", ds)
}

func TestBugUncertainHidesExploit(t *testing.T) {
	var b evb
	b.burst(40, 5, event.Web, "203.0.113.5", same("/missing"))
	b.add(now, event.Exploit, "203.0.113.5", "/?q=${jndi:ldap://x}")
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		Regular: func(k netip.Prefix) (string, bool) { return "regular visitor (answered on 5 days)", true }}
	ds := Evaluate(in)
	for _, d := range ds {
		if d.Rule == "exploit" && d.Protected == "" {
			return
		}
	}
	t.Fatalf("no exploit ban; decisions %+v", ds)
}

func TestBugUnsureHidesExploit(t *testing.T) {
	var b evb
	b.burst(40, 5, event.Web, "203.0.113.5", same("/missing"))
	b.add(now, event.Exploit, "203.0.113.5", "/?q=${jndi:ldap://x}")
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		Judge: func(k netip.Prefix, rule string, count, need int) Judgement {
			return Judgement{Verdict: "unsure", Why: "no clear sign either way"}
		}}
	ds := Evaluate(in)
	for _, d := range ds {
		if d.Rule == "exploit" && d.Review == "" && d.Protected == "" {
			return
		}
	}
	t.Fatalf("no exploit ban; decisions %+v", ds)
}

func TestBugMultiCountUnits(t *testing.T) {
	var b evb
	for i := 0; i < 4; i++ {
		b.add(now-3000+int64(i)*60, event.SSH, "203.0.113.5", "root")
		b.add(now-1200+int64(i)*60, event.SSH, "203.0.113.5", "root")
	}
	b.add(now, event.Scan, "203.0.113.5", "tcp/8080")
	var got []string
	in := Input{Now: now, Events: b.evs, Settings: DefaultSettings,
		Judge: func(k netip.Prefix, rule string, count, need int) Judgement {
			got = append(got, fmt.Sprintf("%s %d/%d", rule, count, need))
			return Judgement{Verdict: "unsure"}
		}}
	Evaluate(in)
	if len(got) != 1 || got[0] != "multi 2/2" {
		t.Fatalf("judge asked %q, want multi 2/2 (kinds)", got)
	}
}
