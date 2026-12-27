package web

import (
	"context"
	"fmt"
	"testing"

	"bouncer/detect"
	"bouncer/engine"
	"bouncer/event"
	"bouncer/store"
)

func TestAddressPage(t *testing.T) {
	v := setup(t)
	v.eng.Hosting = func(string) bool { return true }
	var evs []event.Event
	for i := 0; i < 300; i++ {
		evs = append(evs, event.Event{Time: now() - int64(300-i), Kind: event.Probe, IP: "203.0.113.40", Detail: fmt.Sprintf("/p%d", i), Source: "traefik"})
	}
	if _, err := v.st.AddEvents("traefik", "", evs); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"203.0.113.40/32", "203.0.113.41/32"} {
		if err := v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Reason: "1 probe", Created: now(), Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	var a struct {
		Network string
		Case    *store.Case
		History []store.CaseEvent
		Ban     *store.Ban
		Events  pageResp[detect.Stored]
		Range   struct {
			Network      string
			Banned, Need int
		}
		Never struct{ Listed bool }
	}
	v.get(t, "/api/v1/address?network=203.0.113.40&limit=25&offset=25", &a)
	if a.Network != "203.0.113.40/32" || a.Case == nil || a.Case.State != "banned" || len(a.History) == 0 || a.Ban == nil {
		t.Fatalf("address %+v", a)
	}
	if a.Events.Total != 300 || len(a.Events.Items) != 25 || a.Events.Items[0].Detail != "/p274" {
		t.Errorf("events %d %d %+v", a.Events.Total, len(a.Events.Items), a.Events.Items[0])
	}
	if a.Range.Network != "203.0.113.0/24" || a.Range.Banned != 2 || a.Range.Need != 5 {
		t.Errorf("range %+v", a.Range)
	}
	if w := v.do("GET", "/api/v1/address?network=nonsense", "", lan, nil); w.Code != 400 {
		t.Errorf("nonsense: %d", w.Code)
	}
}

// An address inside a banned range: banned now, and its page says by which range.
func TestAddressInsideRange(t *testing.T) {
	v := setup(t)
	if _, err := v.st.AddEvents("traefik", "", []event.Event{{Time: now() - 5, Kind: event.Probe, IP: "2001:db8::23", Detail: "/.env", Source: "traefik"}}); err != nil {
		t.Fatal(err)
	}
	if err := v.st.PutBan(&store.Ban{Network: "2001:db8::/64", Source: "rule", Rule: "probe", Reason: "r", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	var a struct{ CoveredBy string }
	v.get(t, "/api/v1/address?network=2001:db8::23", &a)
	if a.CoveredBy != "2001:db8::/64" {
		t.Errorf("coveredBy %q", a.CoveredBy)
	}
	var p pageResp[activityRow]
	v.get(t, "/api/v1/activity?offset=0", &p)
	if len(p.Items) != 1 || p.Items[0].Result != "banned" {
		t.Errorf("activity %+v", p.Items)
	}
}

// A range ban outranks the address's own record: watching inside a banned /64 is banned.
func TestRangeBanOutranksCase(t *testing.T) {
	v := setup(t)
	if _, err := v.st.AddEvents("traefik", "", []event.Event{{Time: now() - 5, Kind: event.Web, IP: "2001:db8::24", Detail: "404 /x", Source: "traefik"}}); err != nil {
		t.Fatal(err)
	}
	if err := v.st.NoteScores(map[string]int{"2001:db8::24/128": 40}, now()); err != nil {
		t.Fatal(err)
	}
	if c, _ := v.st.Case("2001:db8::24/128"); c == nil || c.State != "watching" {
		t.Fatalf("case %+v", c)
	}
	if err := v.st.PutBan(&store.Ban{Network: "2001:db8::/64", Source: "rule", Rule: "probe", Reason: "r", Created: now(), Active: true}); err != nil {
		t.Fatal(err)
	}
	var p pageResp[activityRow]
	v.get(t, "/api/v1/activity?offset=0", &p)
	if len(p.Items) != 1 || p.Items[0].Result != "banned" {
		t.Errorf("activity %+v", p.Items)
	}
}

// How long a ban on uncertain evidence lasts, which time it is, and what
// the next one would be.
func TestAddressSaysTheLength(t *testing.T) {
	v := setup(t)
	const n = "203.0.113.40/32"
	type length struct {
		Step, Minutes, Next int
		Waiting             bool
	}
	var a struct {
		History []store.CaseEvent
		Ban     *store.Ban
		Length  *length
	}
	get := func() {
		t.Helper()
		a.Ban, a.Length, a.History = nil, nil, nil
		v.get(t, "/api/v1/address?network="+n, &a)
	}
	ban := func(ago int64, step int, secs int64, climb bool) {
		t.Helper()
		at := now() - ago
		end := at + secs
		if err := v.st.PutUnsure(&store.Ban{Network: n, Source: "rule", Rule: "nohost", Reason: "r", Created: at, Started: at, Expires: &end, Active: true, Step: step}, climb); err != nil {
			t.Fatal(err)
		}
	}
	get()
	if a.Length != nil {
		t.Fatalf("never banned: %+v", a.Length)
	}
	ban(10, 2, 300, true)
	get()
	if a.Ban == nil || a.Ban.Step != 2 || a.Length == nil || *a.Length != (length{Step: 2, Minutes: 5, Next: 10}) || a.History[0].Reason != "2nd time: 5 minutes" || a.History[0].By != "bouncer" {
		t.Fatalf("%+v %+v %+v", a.Ban, a.Length, a.History)
	}
	v.st.Unban(n, now())
	get()
	if a.Length == nil || *a.Length != (length{Step: 2, Minutes: 5, Next: 10}) { // it ended: what comes next still holds
		t.Fatalf("ended: %+v", a.Length)
	}
	ban(31*86400, 2, 300, true)
	v.st.Unban(n, now()-31*86400+300)
	get()
	if *a.Length != (length{Step: 2, Minutes: 5, Next: 1}) {
		t.Fatalf("after a quiet month: %+v", a.Length)
	}
	ban(10, 3, 600, true)
	v.st.AddReview(store.Review{Network: n, Created: now() - 5, Rule: "nohost", Reason: "r"})
	ban(5, 3, 600, false)
	get()
	if *a.Length != (length{Step: 3, Minutes: 10, Next: 1440, Waiting: true}) || a.History[0].Reason != "10 minutes, until you decide in Review" {
		t.Fatalf("waiting: %+v %+v", a.Length, a.History)
	}
	v.st.Unban(n, now())
	get()
	if *a.Length != (length{Step: 3, Minutes: 10, Next: 1440, Waiting: true}) { // the next try gets ten minutes too
		t.Fatalf("waiting, between two tries: %+v", a.Length)
	}
	ban(5, 1, 60, true) // a review of hard proof, with person signs: small counts go on as usual
	get()
	if *a.Length != (length{Step: 1, Minutes: 1, Next: 5}) {
		t.Fatalf("in Review for another reason: %+v", a.Length)
	}
	ban(5, 6, 30*86400, true)
	v.st.DecideReview(n, "ban", now())
	get()
	if *a.Length != (length{Step: 6, Minutes: 43200, Next: 43200}) {
		t.Fatalf("the last step: %+v", a.Length)
	}
	v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Reason: "r", Created: now(), Started: now(), Active: true, Strikes: 1})
	get()
	if a.Length != nil {
		t.Fatalf("hard proof has strikes: %+v", a.Length)
	}
}

// The page says why an address was banned as long as the ban is there: what the
// engine weighed then, not what it finds now.
func TestAddressSaysWhy(t *testing.T) {
	v := setup(t)
	const n = "203.0.113.41/32"
	end := now() + 200
	b := &store.Ban{Network: n, Source: "rule", Rule: "owndomain", Reason: "r", Created: now() - 100, Expires: &end, Active: true, Step: 2,
		Weighed: `{"evidence":[{"rule":"owndomain","certain":false,"count":12,"need":8,"reason":"12 different unknown names"}],"bot":[],"strong":null,"weak":["answered pages"],"result":"ban","score":150,"certain":false,"wait":false,"why":"12 different unknown names"}`}
	if err := v.st.PutUnsure(b, true); err != nil {
		t.Fatal(err)
	}
	var a struct {
		Judgement *struct {
			Evidence []struct {
				Rule        string
				Count, Need int
			}
			Bot, Weak   []string
			Result, Why string
			Score       int
		}
	}
	v.get(t, "/api/v1/address?network="+n, &a)
	j := a.Judgement
	if j == nil || j.Result != "ban" || j.Score != 150 || j.Why != "12 different unknown names" || len(j.Evidence) != 1 || j.Evidence[0].Rule != "owndomain" || j.Evidence[0].Count != 12 || j.Evidence[0].Need != 8 || len(j.Weak) != 1 {
		t.Fatalf("%+v", j)
	}
	for _, broken := range []string{"", "{", "null"} { // from before 0.28, or cut
		b.Weighed, a.Judgement = broken, nil
		v.st.PutBan(b)
		if v.get(t, "/api/v1/address?network="+n, &a); a.Judgement != nil {
			t.Fatalf("%q: %+v", broken, a.Judgement)
		}
	}
}

// bouncer weighs IPv6 by its /64: the page of one address in it says the same,
// also when the ban is hours old.
func TestAddressSaysWhyIPv6(t *testing.T) {
	v := setup(t)
	s, _ := v.st.Settings()
	s.DryRun = false
	v.st.SaveSettings(s)
	if _, err := v.st.AddEvents("traefik", "", []event.Event{{Time: now() - 5, Kind: event.Probe, IP: "2001:db8::25", Detail: "/.env", Page: "/.env", Source: "traefik"}}); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := v.eng.Evaluate(context.Background()); err != nil {
			t.Fatal(err)
		}
		var a struct {
			CoveredBy string
			Judgement *engine.Weighing
		}
		v.get(t, "/api/v1/address?network=2001:db8::25", &a)
		if a.CoveredBy != "2001:db8::/64" || a.Judgement == nil || a.Judgement.Result != "ban" || !a.Judgement.Certain {
			t.Fatalf("round %d: %+v", i+1, a)
		}
	}
}
