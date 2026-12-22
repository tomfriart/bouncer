package engine

import (
	"encoding/json"
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/readers"
	"bouncer/store"
	"bouncer/triage"
)

// nosign is an engine for an address that gives no sign either way: at home,
// and nothing known about it.
func nosign(t *testing.T) *env {
	t.Helper()
	v := unsure(t, false)
	v.e.Triage = nil
	return v
}

func (v *env) reviews(t *testing.T, want int) {
	t.Helper()
	open, err := v.st.OpenReviews()
	if err != nil || len(open) != want {
		t.Fatalf("reviews %+v %v, want %d", open, err, want)
	}
}

// waits makes tripIP trip a rule, and wants the ten minutes of an address that
// waits for the owner.
func (v *env) waits(t *testing.T) {
	t.Helper()
	v.trip(t, 3, 10*minute)
	v.reviews(t, 1)
	if !v.fw.drops(tripNet) {
		t.Fatal("not in the table")
	}
	if step, until, _ := v.st.Step(tripNet); step != 3 || until != v.now+10*minute {
		t.Fatalf("waiting made it climb: step %d until %d", step, until)
	}
}

// Without a clear sign the short bans come at once. Only before one of a day
// the owner is asked, once; until then each new try gets ten minutes.
func TestReviewBeforeTheDay(t *testing.T) {
	v := nosign(t)
	for i, secs := range []int64{minute, 5 * minute, 10 * minute} {
		v.trip(t, i+1, secs)
		v.reviews(t, 0)
		v.end(t)
		v.now += hour
	}
	if len(*v.sent) != 0 {
		t.Fatalf("messages %+v", *v.sent)
	}
	for i := 0; i < 3; i++ {
		v.waits(t)
		v.now += 30 // a round during the ban changes nothing
		v.round(t)
		v.reviews(t, 1)
		if len(*v.sent) != 1 || (*v.sent)[0].title != "bouncer: "+tripIP+" needs a review" {
			t.Fatalf("messages %+v", *v.sent)
		}
		v.end(t)
		v.reviews(t, 1)
		v.now += hour
	}
	open, _ := v.st.OpenReviews()
	if r := open[0]; r.Rule != "nohost" || r.Why != "Came back a 4th time, with no clear sign either way" || r.Reason != "2 different unknown names within 60 minutes" {
		t.Fatalf("review %+v", r)
	}
	if ds, _ := v.st.DecisionsFor(tripNet); !ds[0].Applied || ds[0].Step != 3 || ds[0].Secs != 600 {
		t.Fatalf("decision %+v", ds[0])
	}
}

// Bot signs answer the question: the ban of a day goes ahead, also when a
// review is open.
func TestSignsSkipTheReview(t *testing.T) {
	v := unsure(t, true)
	v.onStep(t, tripNet, 3)
	v.trip(t, 4, days)
	v.reviews(t, 0)

	v = nosign(t)
	v.onStep(t, tripNet, 3)
	v.waits(t)
	v.end(t)
	v.now += hour
	v.e.Hosting = func(string) bool { return true }
	v.trip(t, 4, days)
	v.reviews(t, 0)
}

// "Ban it" gives the length that was waiting, over a running ten-minute ban too.
func TestYesBotGivesTheDay(t *testing.T) {
	for _, running := range []bool{true, false} {
		v := nosign(t)
		v.onStep(t, tripNet, 3)
		v.waits(t)
		if !running {
			v.end(t)
		}
		v.now += 60
		if err := v.e.DecideReview(tripNet, "ban"); err != nil {
			t.Fatal(err)
		}
		v.reviews(t, 0)
		if b := v.ban(t); !b.Active || b.Step != 4 || b.Strikes != 0 || *b.Expires != v.now+days || !strings.HasSuffix(b.Reason, "; you judged it a bot") {
			t.Fatalf("running %v: %+v", running, b)
		}
		v.end(t)
		v.now += hour
		v.waits5(t)
	}
}

// A review is about a ban of a day or longer. "Ban it" gives no less, also when
// the review is from before 0.28 or waited until the lengths started over.
func TestYesBotNeverUnderADay(t *testing.T) {
	for name, c := range map[string]struct {
		quiet   bool
		minutes []int
		step    int
		secs    int64
	}{
		"from before 0.28": {step: 4, secs: days},
		"31 quiet days":    {quiet: true, step: 4, secs: days},
		"other lengths":    {minutes: []int{1, 1440, 2880, 2880, 2880, 2880}, step: 2, secs: days},
		"none of a day":    {minutes: []int{1, 2, 3, 4, 5, 60}, step: 6, secs: hour},
	} {
		v := nosign(t)
		if c.minutes != nil {
			s, _ := v.st.Settings()
			s.UnsureMinutes = c.minutes
			v.st.SaveSettings(s)
		}
		if c.quiet {
			v.onStep(t, tripNet, 3)
		}
		v.st.AddReview(store.Review{Network: tripNet, Created: v.now, Rule: "nohost", Reason: "2 different unknown names within 60 minutes", Why: "no clear sign either way"})
		v.now += 31 * days
		if err := v.e.DecideReview(tripNet, "ban"); err != nil {
			t.Fatal(err)
		}
		if b := v.ban(t); !b.Active || b.Step != c.step || *b.Expires != v.now+c.secs {
			t.Errorf("%s: %+v", name, b)
		}
	}
}

// waits5: after the owner's day-long ban the next is three days, so it asks again.
func (v *env) waits5(t *testing.T) {
	t.Helper()
	v.trip(t, 4, 10*minute)
	v.reviews(t, 1)
	if open, _ := v.st.OpenReviews(); open[0].Why != "Came back a 5th time, with no clear sign either way" {
		t.Fatalf("%+v", open[0])
	}
}

// "It's a person" lifts the ten minutes and starts the lengths over.
func TestYesPersonStartsOver(t *testing.T) {
	v := nosign(t)
	v.onStep(t, tripNet, 3)
	v.waits(t)
	v.now += 60
	if err := v.e.DecideReview(tripNet, "person"); err != nil {
		t.Fatal(err)
	}
	v.reviews(t, 0)
	if b := v.ban(t); b.Active || b.Step != 0 || b.Strikes != 0 {
		t.Fatalf("still banned: %+v", b)
	}
	if step, _, _ := v.st.Step(tripNet); step != 0 {
		t.Fatalf("step %d", step)
	}
	v.now += hour
	v.ask(2)
	v.round(t)
	if v.ban(t).Active {
		t.Fatal("banned a marked person")
	}
	v.now += (PersonDays + 1) * days // the mark is gone
	v.trip(t, 1, minute)
}

// Calling the ten-minute ban wrong is the same answer.
func TestWrongBanAnswersTheReview(t *testing.T) {
	v := nosign(t)
	v.onStep(t, tripNet, 3)
	v.waits(t)
	if err := v.e.WrongBan(tripNet); err != nil {
		t.Fatal(err)
	}
	v.reviews(t, 0)
	if step, _, _ := v.st.Step(tripNet); step != 0 || v.ban(t).Active {
		t.Fatalf("step %d, ban %+v", step, v.ban(t))
	}
}

// Hard proof needs no answer: 30 days (3 at home), and the review closes.
func TestProofClosesTheReview(t *testing.T) {
	v := nosign(t)
	v.onStep(t, tripNet, 3)
	v.waits(t)
	v.now += 60
	v.probe(tripIP)
	v.round(t)
	if b := v.ban(t); !b.Active || b.Rule != "probe" || b.Step != 0 || b.Strikes != 1 || *b.Expires != v.now+3*days {
		t.Fatalf("%+v", b)
	}
	v.reviews(t, 0)
}

// With every length under a day there is nothing to ask.
func TestAllUnderADayNeverAsks(t *testing.T) {
	v := nosign(t)
	s, _ := v.st.Settings()
	s.UnsureMinutes = []int{1, 2, 3, 4, 5, 1439}
	v.st.SaveSettings(s)
	for i := 0; i < 8; i++ {
		v.trip(t, min(i+1, 6), []int64{60, 120, 180, 240, 300, 1439 * 60}[min(i, 5)])
		v.reviews(t, 0)
		v.end(t)
		v.now += hour
	}
}

// Weak person signs ask too, whatever else speaks against it; strong ones spare
// the address from the first length on.
func TestPersonSignsBeforeTheDay(t *testing.T) {
	v := unsure(t, true)
	for i := 0; i < 12; i++ {
		v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Host: "www.example.com", Path: "/", Status: 200, Proto: "HTTP/2.0", UA: iPhone, Time: v.now - 100 + int64(i)})
	}
	v.trip(t, 1, minute)
	v.end(t)
	v.onStep(t, tripNet, 3)
	v.now += hour
	v.waits(t)
	open, _ := v.st.OpenReviews()
	if open[0].Why != "Came back a 4th time, but it has person signs: got 12 answers from your sites" {
		t.Fatalf("%+v", open[0])
	}
	v.end(t)
	v.now += hour
	v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Status: 200, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.ask(2)
	v.round(t)
	if v.ban(t).Active {
		t.Fatal("banned after a login")
	}
	v.reviews(t, 0) // a person after all
}

// A request for /.env from an address that logged in is still the owner's to
// judge, without a ban meanwhile.
func TestProofFromAPersonAsksWithoutABan(t *testing.T) {
	v := unsure(t, true)
	v.e.Triage = triage.New()
	v.e.Triage.Saw(readers.Request{IP: tripIP, Site: true, Answered: true, Status: 200, Path: "/users/authenticatebyname", Login: "Jellyfin", Time: v.now - 5})
	v.at(v.now, event.Probe, "/.env")
	v.round(t)
	v.reviews(t, 1)
	if b := v.ban(t); b != nil {
		t.Fatalf("banned: %+v", b)
	}
}

// Each answer is one line in the address's history, by you: while the ten
// minutes run, and after.
func TestAnswersAreOneLine(t *testing.T) {
	for _, c := range []struct {
		answer func(*env) error
		want   string
	}{
		{func(v *env) error { return v.e.DecideReview(tripNet, "person") }, "pardoned: a person · you"},
		{func(v *env) error { return v.e.WrongBan(tripNet) }, "pardoned: a person · you"},
		{func(v *env) error { return v.e.DecideReview(tripNet, "ban") }, "banned: 4th time: 1 day · you"},
	} {
		for _, running := range []bool{true, false} {
			v := nosign(t)
			v.onStep(t, tripNet, 3)
			v.waits(t)
			last := "10 minutes, until you decide in Review"
			if v.now += 60; !running {
				v.end(t)
				last = "the 10 minutes were over"
			}
			before, _ := v.st.CaseHistory(tripNet)
			if l := before[len(before)-1]; l.Reason != last || l.By != "bouncer" {
				t.Fatalf("%+v", l)
			}
			if err := c.answer(v); err != nil {
				t.Fatal(err)
			}
			h, _ := v.st.CaseHistory(tripNet)
			var got []string
			for _, l := range h[len(before):] {
				got = append(got, l.To+": "+l.Reason+" · "+l.By)
			}
			if len(got) != 1 || got[0] != c.want {
				t.Errorf("running %v: got %q, want %q", running, got, c.want)
			}
			if v.st.Reviewing(tripNet) {
				t.Error("still in Review")
			}
			if step, _, _ := v.st.Step(tripNet); (c.want[0] == 'p') != (step == 0) {
				t.Errorf("step %d after %q", step, c.want)
			}
		}
	}
}

// A review keeps what its card says: the score, how sure it is, and whether new
// tries are banned while it waits. Someone you know isn't, whatever they do.
func TestReviewSaysHowSure(t *testing.T) {
	v := nosign(t)
	signs := func() (r triage.Result) {
		t.Helper()
		open, err := v.st.OpenReviews()
		if err != nil || len(open) != 1 {
			t.Fatalf("%+v %v", open, err)
		}
		if err := json.Unmarshal([]byte(open[0].Signs), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	v.onStep(t, tripNet, 3)
	v.waits(t)
	if r := signs(); r.Score != 100 || r.Certain || !r.Wait || r.Strong != 0 || r.Why != "Came back a 4th time, with no clear sign either way" {
		t.Fatalf("%+v", r)
	}
	v.end(t)
	if err := v.e.DecideReview(tripNet, "person"); err != nil {
		t.Fatal(err)
	}
	v.now += hour
	v.src.queue = append(v.src.queue, event.Event{Time: v.now, Kind: event.Probe, IP: tripIP, Detail: "/.env", Page: "/.env", Source: "traefik"})
	v.round(t)
	if r := signs(); r.Score != 100 || !r.Certain || r.Wait || len(r.PersonSigns) == 0 || r.Strong != 1 || v.banned(t, tripIP) {
		t.Fatalf("%+v", r)
	}
}
