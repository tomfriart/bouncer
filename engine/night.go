package engine

import (
	"errors"
	"net/netip"
	"slices"
	"time"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/learn"
	"bouncer/store"
)

const (
	maxNormal  = 2000           // the most requests on the "Normal here" list
	normalDays = 90             // one that no person made for this long goes
	nightHour  = 4              // when it learns
	nightKey   = "learnedNight" // the day it last did
)

// MaybeNight learns once a day: at four in the morning, or at the first minute
// after it that bouncer runs.
func (e *Engine) MaybeNight(t time.Time) {
	if t.Hour() < nightHour {
		t = t.AddDate(0, 0, -1) // this is still last night
	}
	day := t.Format(time.DateOnly)
	if last, err := e.St.Get(nightKey); err != nil || last == day {
		return
	}
	err := e.St.Put(nightKey, day)
	if err == nil {
		err = e.Night(e.now())
	}
	if err != nil {
		e.Log.Warn("learning what is normal here", "err", err)
	}
}

// Night draws the lessons of the last 30 days: what people ask for is normal,
// found probe patterns that match it go, and the limits follow what people do.
// It reads a month of events: not under the lock.
func (e *Engine) Night(now int64) error {
	e.lessons.Lock()
	defer e.lessons.Unlock()
	gone, err := e.St.ForgetUnused(now - normalDays*86400)
	if err != nil {
		return err
	}
	if gone > 0 {
		e.normalChanged()
	}
	in, err := e.lesson(now)
	if err != nil {
		return err
	}
	if err := e.learnRequests(in, now); err != nil {
		return err
	}
	if in.Spared, err = e.spared(in.In.Events, now); err != nil {
		return err
	}
	old, err := e.St.Limits()
	if err != nil {
		return err
	}
	ls := learn.Limits(in, old)
	moved := learn.Moved(old, ls)
	for _, c := range moved {
		e.Log.Info("a limit moved", "rule", c.Rule, "was", c.Was, "now", c.Now, "mostAPersonDid", c.Most)
	}
	return e.St.SaveLimits(ls, moved, now)
}

// normal says whether a request is on the "Normal here" list, as it is now.
func (e *Engine) normal() func(detect.Asked) bool {
	e.normalMu.Lock()
	defer e.normalMu.Unlock()
	if e.normals == nil {
		ns, err := e.St.Normals()
		if err != nil {
			e.Log.Warn("read what is normal here", "err", err)
			return nil
		}
		e.normals = map[detect.Asked]bool{}
		for _, n := range ns {
			e.normals[n.Asked] = true
		}
	}
	list := e.normals // replaced as a whole when it changes
	return func(a detect.Asked) bool { return list[a] }
}

// normalChanged has the list read again.
func (e *Engine) normalChanged() {
	e.normalMu.Lock()
	e.normals = nil
	e.normalMu.Unlock()
}

// effective are the settings with the learned counts in force; most is what
// people here did at most, for the reasons.
func (e *Engine) effective(st store.Settings) (now store.Settings, most map[string]int) {
	ls, err := e.St.Limits()
	if err != nil {
		e.Log.Warn("read the learned limits", "err", err)
		return st, nil
	}
	return learn.Apply(st, ls)
}

// lesson gathers what the lessons are drawn from: the last 30 days of events,
// the settings, the list as it is, and who was provably a person when.
func (e *Engine) lesson(now int64) (learn.Input, error) {
	st, err := e.St.Settings()
	if err != nil {
		return learn.Input{}, err
	}
	svc, err := e.buildServices(now, false)
	if err != nil {
		return learn.Input{}, err
	}
	evs, err := e.St.Events(store.EventQuery{Since: now - learnDays*86400, Not: event.CrowdSec, NoRaw: true, Limit: learnMaxEvent})
	if err != nil {
		return learn.Input{}, err
	}
	days, err := e.St.PersonDays(now/86400 - learnDays)
	if err != nil {
		return learn.Input{}, err
	}
	gone, err := e.St.ForgottenNormals()
	if err != nil {
		return learn.Input{}, err
	}
	in := learn.Input{In: detect.Input{Now: now, Events: evs, Settings: st, IsOpen: isOpen(svc), UsedPath: e.usedPath(now), ServedPage: e.Paths.Answered, Normal: e.normal()},
		People: map[learn.Day]string{}}
	if e.Sites != nil {
		in.In.Seen = e.Sites.Seen
	}
	for _, d := range days {
		if p, err := netip.ParsePrefix(d.Network); err == nil {
			in.People[learn.Day{Net: p, Day: d.Day}] = d.Why
		}
	}
	e.kvList(patternsKey, &in.Learned)
	never := map[detect.Asked]bool{}
	for _, n := range gone {
		never[n.Asked] = true
	}
	in.Never = func(a detect.Asked) bool { return never[a] }
	return in, nil
}

// learnRequests puts what people asked for on the "Normal here" list, and drops
// the found probe patterns that took one of them for an attack.
func (e *Engine) learnRequests(in learn.Input, now int64) error {
	fresh, used, wrong := learn.Requests(in)
	var ns []store.Normal
	for _, f := range slices.Concat(fresh, used) {
		ns = append(ns, store.Normal{Asked: f.Asked, Who: f.Who, Added: now, Used: f.Last})
	}
	if err := e.St.LearnNormal(ns, maxNormal); err != nil {
		return err
	}
	if len(fresh) > 0 {
		e.normalChanged()
		e.Log.Info("learned what is normal here", "requests", len(fresh))
	}
	return e.dropPatterns(wrong, now)
}

// teach makes your "yes, a person" work at once: the address was one on each day
// it asked for something since the day before its ban (from), and what people
// ask for is learned now. It reads a month of events: not under the lock.
func (e *Engine) teach(network string, from int64) {
	if err := e.taught(network, from); err != nil {
		e.Log.Warn("learning from your answer", "network", network, "err", err)
	}
}

func (e *Engine) taught(network string, from int64) error {
	p, err := detect.ParsePrefix(network)
	if err != nil || p.Bits() < detect.Key(p.Addr()).Bits() { // a range holds strangers too
		return err
	}
	e.lessons.Lock()
	defer e.lessons.Unlock()
	k, now := detect.Key(p.Addr()).String(), e.now()
	evs, err := e.St.Events(store.EventQuery{Network: k, Since: max(from-86400, now-learnDays*86400), Not: event.CrowdSec, NoRaw: true})
	if err != nil {
		return err
	}
	var days []store.PersonDay
	for _, ev := range evs {
		if d := (store.PersonDay{Network: k, Day: ev.Time / 86400, Why: "you"}); !slices.Contains(days, d) {
			days = append(days, d)
		}
	}
	if err := e.St.AddPersonDays(days); err != nil {
		return err
	}
	in, err := e.lesson(now)
	if err != nil {
		return err
	}
	return e.learnRequests(in, now)
}

// dropPatterns takes wrong patterns off the probe list, and never suggests them
// again.
func (e *Engine) dropPatterns(wrong []learn.Wrong, now int64) error {
	if len(wrong) == 0 {
		return nil
	}
	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	var never []string
	var added []Learned
	e.kvList(neverKey, &never)
	e.kvList(learnedKey, &added)
	for _, w := range wrong {
		st.ProbePaths = slices.DeleteFunc(st.ProbePaths, func(p string) bool { return p == w.Pattern })
		added = slices.DeleteFunc(added, func(l Learned) bool { return l.Pattern == w.Pattern })
		if !slices.Contains(never, w.Pattern) {
			never = append(never, w.Pattern)
		}
		if err := e.St.AddWrongPattern(store.WrongPattern{Pattern: w.Pattern, Page: w.Page, Host: w.Host, Who: w.Who, At: now}); err != nil {
			return err
		}
		e.Log.Info("dropped a probe pattern a person's request matches", "pattern", w.Pattern, "page", w.Page)
	}
	if err := e.kvSave(neverKey, never[max(0, len(never)-maxNever):]); err != nil {
		return err
	}
	if err := e.kvSave(learnedKey, added); err != nil {
		return err
	}
	return e.St.SaveSettings(st)
}

// ErrNotLearned: there is no such thing to undo.
var ErrNotLearned = errors.New("that was not learned")

// LimitsNow are the limits in force, with what people here did at most.
func (e *Engine) LimitsNow() ([]learn.Limit, error) {
	st, err := e.St.Settings()
	if err != nil {
		return nil, err
	}
	ls, err := e.St.Limits()
	return learn.Current(st, ls), err
}

// UndoLimit gives a limit back to the owner: their count, until they let it
// learn again.
func (e *Engine) UndoLimit(rule string) error { return e.hold(rule, true) }

// LetLearn lets an undone limit follow people again, from the next night on.
func (e *Engine) LetLearn(rule string) error { return e.hold(rule, false) }

func (e *Engine) hold(rule string, held bool) error {
	e.lessons.Lock()
	defer e.lessons.Unlock()
	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	old, err := e.St.Limits()
	if err != nil {
		return err
	}
	ls, ok := learn.Hold(st, old, rule, held)
	if !ok {
		return ErrNotLearned
	}
	return e.St.SaveLimits(ls, learn.Moved(old, ls), e.now())
}

// ForgetNormal takes a request off the "Normal here" list, for good.
func (e *Engine) ForgetNormal(host, page string) error {
	e.lessons.Lock()
	defer e.lessons.Unlock()
	ok, err := e.St.ForgetNormal(detect.Asked{Host: host, Page: page})
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotLearned
	}
	e.normalChanged()
	return nil
}

// PutBackPattern puts a dropped pattern on the probe list again. From then on it
// is the owner's own: learning leaves it alone.
func (e *Engine) PutBackPattern(pattern string) error {
	e.lessons.Lock()
	defer e.lessons.Unlock()
	dropped, err := e.St.WrongPatterns()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(dropped, func(p store.WrongPattern) bool { return p.Pattern == pattern && !p.Back }) {
		return ErrNotLearned
	}
	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	if !slices.Contains(st.ProbePaths, pattern) {
		st.ProbePaths = append(st.ProbePaths, pattern)
		if err := e.St.SaveSettings(st); err != nil {
			return err
		}
	}
	for _, key := range []string{neverKey, patternsKey} {
		var l []string
		e.kvList(key, &l)
		if err := e.kvSave(key, slices.DeleteFunc(l, func(p string) bool { return p == pattern })); err != nil {
			return err
		}
	}
	return e.St.PatternBack(pattern)
}
