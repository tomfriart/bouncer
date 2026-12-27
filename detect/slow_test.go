package detect

import (
	"fmt"
	"testing"

	"bouncer/event"
)

// Phones and mail programs ask for their own pages under the mail names; those
// never add up. Anything else there counts as on any unknown name.
func TestMailNamesOnlyForMailPages(t *testing.T) {
	var b evb
	for i, a := range [][2]string{{"autodiscover.", "/"}, {"autodiscover.", "/autodiscover/autodiscover.xml"}, {"autodiscover.", "/autodiscover/autodiscover.json/v1.0/sam@example.com"},
		{"autodiscover.", "/microsoft-server-activesync"}, {"autodiscover.", "/ews/exchange.asmx"}, {"autoconfig.", "/mail/config-v1.1.xml"},
		{"autoconfig.", "/.well-known/autoconfig/mail/config-v1.1.xml"}, {"mta-sts.", "/.well-known/mta-sts.txt"}, {"openpgpkey.", "/.well-known/openpgpkey/example.com/policy"}} {
		b.ask(now-int64(i), event.NoHost, "203.0.113.5", a[0]+"example.com", a[1])
	}
	for i := range int64(6) {
		b.ask(now-i, event.NoHost, "203.0.113.6", "autoconfig.example.com", fmt.Sprintf("/try%d", i))
	}
	in := Input{Events: b.evs, Settings: ownSettings()}
	for _, rule := range []string{"owndomain", "nohost", "burst"} {
		if s := scoreOf(t, in, "203.0.113.5", rule); s != nil {
			t.Errorf("mail programs, %s: %+v", rule, s)
		}
	}
	if s := scoreOf(t, in, "203.0.113.6", "owndomain"); s == nil || s.Count != 6 {
		t.Errorf("scanner: %+v", s)
	}
}

// Day holds a day of requests for unknown names, for the slow ones under your
// own domains: twice the count of the rule's own window. The nearer of the two
// is what counts, and one address has one score for it.
func TestDayCount(t *testing.T) {
	st := ownSettings()
	st.NoHostOwn = Threshold{5, 10}
	var b evb
	for i := range int64(8) { // every hour
		b.ask(now-i*3600, event.NoHost, "203.0.113.5", "old.example.com", fmt.Sprintf("/a%d", i))
		b.ask(now-i*3600, event.NoHost, "203.0.113.5", "old.example.com", "/again")
		b.ask(now-i*3600, event.NoHost, "203.0.113.7", "shop.example.org", fmt.Sprintf("/a%d", i)) // not yours
	}
	for i := range int64(4) { // now
		b.ask(now-i, event.NoHost, "203.0.113.6", "old.example.com", fmt.Sprintf("/b%d", i))
	}
	b.ask(now-90000, event.NoHost, "203.0.113.5", "old.example.com", "/yesterday")
	var recent []Stored
	for _, ev := range b.evs {
		if ev.Time > now-3600 {
			recent = append(recent, ev)
		}
	}
	in := Input{Events: recent, Day: b.evs, Settings: st}
	if s := scoreOf(t, in, "203.0.113.5", "owndomain"); s == nil || s.Count != 9 || s.Need != 10 || s.Reason != "9 different requests for 1 unknown name under your domains within 24 hours" || len(s.EvidenceIDs) != 9 {
		t.Errorf("slow: %+v", s)
	}
	if s := scoreOf(t, in, "203.0.113.6", "owndomain"); s == nil || s.Count != 4 || s.Need != 5 {
		t.Errorf("fast: %+v", s)
	}
	if s := scoreOf(t, in, "203.0.113.7", "nohost"); s == nil || s.Count != 1 {
		t.Errorf("another domain counts over the day: %+v", s)
	}
	n := 0
	in.Now = now
	for _, s := range Scores(in) {
		if s.Rule == "owndomain" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d scores for two addresses", n)
	}
	for name, off := range map[string]func(*Settings){
		"the rule is off":             func(s *Settings) { s.RulesOff = []string{"nohostOwn"} },
		"its own window is that long": func(s *Settings) { s.NoHostOwn.Minutes = 1440 },
	} {
		in := in
		off(&in.Settings)
		if s := scoreOf(t, in, "203.0.113.5", "owndomain"); s != nil && s.Need == 10 {
			t.Errorf("%s: %+v", name, s)
		}
	}
	// after a ban it starts over
	ended := now - 5*3600
	in.Bans = []BanInfo{{Network: "203.0.113.5/32", Source: "rule", Created: ended - 60, Unbanned: &ended, Unsure: true, Brief: true}}
	if s := scoreOf(t, in, "203.0.113.5", "owndomain"); s == nil || s.Count > 6 {
		t.Errorf("after a ban: %+v", s)
	}
}
