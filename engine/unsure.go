package engine

import (
	"bouncer/detect"
	"bouncer/store"
)

// Bans on uncertain evidence, counts that add up, start at a minute: a mistake
// costs a person that much. Coming back after such a ban ended makes the next
// one longer (Settings.UnsureMinutes). Hard proof has strikes of its own
// (Ban.Strikes, banEnd), and neither moves the other.

// quietDays: this long after such a ban ended the lengths start over; phone
// addresses change hands.
const quietDays = 30

// onStep is which of the lengths for uncertain evidence a network's last such
// ban had, from 1; 0 when it had none, or the quiet days passed since.
func (e *Engine) onStep(network string, now int64) int {
	step, until, _ := e.St.Step(network)
	if now >= until+quietDays*86400 {
		return 0
	}
	return step
}

// nextStep is which length its next one gets, and how many seconds that is.
func (e *Engine) nextStep(network string, st store.Settings, now int64) (int, int64) {
	step := min(e.onStep(network, now)+1, len(unsureMinutes(st)))
	return step, e.stepSecs(st, network, step)
}

func unsureMinutes(st store.Settings) []int {
	if len(st.UnsureMinutes) == 0 {
		return detect.DefaultUnsureMinutes
	}
	return st.UnsureMinutes
}

// stepSecs is how long a step lasts, in seconds.
func stepSecs(st store.Settings, step int) int64 {
	m := unsureMinutes(st)
	return int64(m[max(0, min(step, len(m))-1)]) * 60
}

// stepSecs is how long a step of a network lasts: on a shared one no longer
// than a ban on hard proof does there.
func (e *Engine) stepSecs(st store.Settings, network string, step int) int64 {
	secs := stepSecs(st, step)
	if e.shared(network) {
		secs = min(secs, sharedSecs(st))
	}
	return secs
}

// sharedSecs is the longest a rule bans an address of a shared network. Whoever
// comes from there next is someone else, so a new ban is no step up.
func sharedSecs(st store.Settings) int64 { return int64(st.HomeFirstDays) * 86400 }

// hardStrikes are the strikes on hard proof a network's last ban leaves it.
// Bans on uncertain evidence carry them on; before 0.28 those counted as
// strikes themselves, and are left out.
func hardStrikes(old *store.Ban) int {
	if old == nil || old.Source != "rule" || old.Step == 0 && !detect.CertainRules[old.Rule] {
		return 0
	}
	return old.Strikes
}

// ruleBan is the ban a rule gives a network now: on hard proof the next
// strike, on uncertain evidence the next step.
func (e *Engine) ruleBan(st store.Settings, d detect.Decision, now int64) (*store.Ban, error) {
	b := &store.Ban{Network: d.Network, Source: "rule", Rule: d.Rule, Reason: d.Reason, Created: now, Started: now, Active: true, EvidenceIDs: d.EvidenceIDs}
	old, err := e.St.BanByNetwork(d.Network)
	if err != nil {
		return nil, err
	}
	b.Weighed = d.Weighed
	if old != nil {
		b.Note = old.Note
		if b.Weighed == "" && !d.Certain { // your "ban" in a review: what its short bans rested on
			b.Weighed = old.Weighed
		}
	}
	b.Strikes = hardStrikes(old)
	if d.Certain {
		b.Strikes++
		b.Expires = e.banEnd(st, b)
		return b, nil
	}
	step, secs := e.nextStep(d.Network, st, now)
	end := now + secs
	b.Step, b.Expires = step, &end
	return b, nil
}

// putRuleBan stores a rule's ban, and with a step that the address is on it.
func (e *Engine) putRuleBan(b *store.Ban) error {
	if b.Step > 0 {
		return e.St.PutUnsure(b, true)
	}
	return e.St.PutBan(b)
}

// banSecs is how long a new ban is to last, 0 for good.
func banSecs(b *store.Ban) int64 {
	if b.Expires == nil {
		return 0
	}
	return *b.Expires - b.Created
}

// waitSecs is the ban for each new try of an address that waits for your
// review: its next real one would last a day or longer.
const waitSecs = 600

// waitBan is that ban. It keeps the address on the step it was on.
func (e *Engine) waitBan(d detect.Decision, now int64) (*store.Ban, error) {
	b := &store.Ban{Network: d.Network, Source: "rule", Rule: d.Rule, Reason: d.Reason, Created: now, Started: now, Active: true, EvidenceIDs: d.EvidenceIDs}
	old, err := e.St.BanByNetwork(d.Network)
	if err != nil {
		return nil, err
	}
	if old != nil {
		b.Note = old.Note
	}
	step, _, err := e.St.Step(d.Network)
	if err != nil {
		return nil, err
	}
	end := now + waitSecs
	b.Strikes, b.Step, b.Expires, b.Weighed = hardStrikes(old), max(1, step), &end, d.Weighed
	return b, nil
}

// reviewBan is the ban your "ban" in a review gives. A review is about one of a
// day or longer: an older one, or one that waited until the lengths started
// over, gets no less.
func (e *Engine) reviewBan(st store.Settings, r store.Review, now int64) (*store.Ban, error) {
	b, err := e.ruleBan(st, detect.Decision{Network: r.Network, Rule: r.Rule, Reason: r.Reason + "; you judged it a bot", EvidenceIDs: r.Evidence, Certain: detect.CertainRules[r.Rule]}, now)
	if err != nil {
		return nil, err
	}
	b.By = "you"
	for b.Step > 0 && brief(b) && b.Step < len(unsureMinutes(st)) {
		b.Step++
		end := now + e.stepSecs(st, b.Network, b.Step)
		b.Expires = &end
	}
	return b, nil
}

// Length is how long a ban on uncertain evidence lasts, in minutes (0: for good).
type Length struct {
	Step    int   `json:"step"` // which such ban it is, from 1
	Minutes int64 `json:"minutes"`
	Next    int64 `json:"next"`    // what the next one lasts
	Waiting bool  `json:"waiting"` // each new try gets ten minutes instead, until you decide in Review
}

// Length is about a network's last ban; nil when that rests on hard proof, or
// is your own.
func (e *Engine) Length(b *store.Ban) (*Length, error) {
	if b == nil || b.Step == 0 {
		return nil, nil
	}
	st, err := e.St.Settings()
	if err != nil {
		return nil, err
	}
	_, next := e.nextStep(b.Network, st, e.now())
	return &Length{Step: b.Step, Minutes: banSecs(b) / 60, Next: next / 60, Waiting: next >= 86400 && e.St.Reviewing(b.Network)}, nil
}

// ReviewLengths says which bans on uncertain evidence an address in Review had
// so far, and which one your "ban" gives, in minutes (0: for good).
func (e *Engine) ReviewLengths(r store.Review) (soFar []int64, next int64, err error) {
	soFar = []int64{}
	st, err := e.St.Settings()
	if err != nil {
		return soFar, 0, err
	}
	now := e.now()
	for i := range e.onStep(r.Network, now) {
		soFar = append(soFar, e.stepSecs(st, r.Network, i+1)/60)
	}
	b, err := e.reviewBan(st, r, now)
	if err != nil {
		return soFar, 0, err
	}
	return soFar, banSecs(b) / 60, nil
}

// brief: a ban of less than a day.
func brief(b *store.Ban) bool { return b.Expires != nil && banSecs(b) < 86400 }
