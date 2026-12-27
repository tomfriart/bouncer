package engine

import (
	"encoding/json"
	"fmt"
	"slices"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/learn"
	"bouncer/store"
)

const (
	neverKey      = "suggestNever"    // patterns the owner said never to suggest
	learnedKey    = "learnedAuto"     // patterns added by themselves, for the page
	patternsKey   = "learnedPatterns" // every pattern learning put on the probe list
	learnEvery    = 600               // seconds between learning runs
	learnedShown  = 50
	maxNever      = 500
	autoPerRun    = 5    // patterns added by themselves in one run, at most
	maxProbeAuto  = 1000 // the probe list size past which nothing is added by itself
	learnMaxEvent = 300000
)

// Learned is a pattern bouncer added by itself.
type Learned struct {
	Pattern   string `json:"pattern"`
	Time      int64  `json:"time"`
	Addresses int    `json:"addresses"`
}

func (e *Engine) kvList(key string, v any) {
	if s, _ := e.St.Get(key); s != "" {
		json.Unmarshal([]byte(s), v)
	}
}

func (e *Engine) kvSave(key string, v any) error {
	b, _ := json.Marshal(v)
	return e.St.Put(key, string(b))
}

// Learn works out the suggestions, at most every learnEvery seconds, and adds
// the safest of them when the owner chose so. It reads outside the engine's
// lock: the rules don't wait for it.
func (e *Engine) Learn() error {
	now := e.now()
	e.mu.Lock()
	if e.learnedAt != 0 && now-e.learnedAt < learnEvery {
		e.mu.Unlock()
		return nil
	}
	e.learnedAt = now
	e.mu.Unlock()

	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	evs, err := e.St.Events(store.EventQuery{Since: now - learnDays*86400, Kind: event.Web, NoRaw: true, Limit: learnMaxEvent})
	if err != nil {
		return err
	}
	bans, err := e.St.AllBans()
	if err != nil {
		return err
	}
	var never, learnedAll []string
	e.kvList(neverKey, &never)
	e.kvList(patternsKey, &learnedAll)
	if st, err = e.dropEveryones(st, learnedAll, now); err != nil {
		return err
	}
	evidence := map[int64]string{}
	if len(learnedAll) > 0 {
		var ids []int64
		for _, b := range bans {
			if b.Rule == "probe" {
				ids = append(ids, b.EvidenceIDs...)
			}
		}
		evs, err := e.St.EventsByID(ids)
		if err != nil {
			return err
		}
		for _, ev := range evs {
			evidence[ev.ID] = ev.Detail
		}
	}
	ns, err := e.St.Normals()
	if err != nil {
		return err
	}
	var normal []string
	for _, n := range ns {
		normal = append(normal, n.Page)
	}
	s := Suggest(LearnInput{Events: evs, Bans: bans, Probe: st.ProbePaths, Ignore: st.WebIgnore, Never: never, Normal: normal,
		Answered: e.Paths.Snapshot().Covers, Learned: learnedAll, Evidence: evidence})
	if st.LearnAuto {
		var picks []Suggestion
		for _, x := range s {
			if scannerLike(x.Pattern) && len(picks) < autoPerRun {
				picks = append(picks, x)
			}
		}
		added, err := e.addPatterns(picks, now, true)
		if err != nil {
			return err
		}
		s = slices.DeleteFunc(s, func(x Suggestion) bool { return slices.Contains(added, x.Pattern) })
	}
	e.mu.Lock()
	e.suggestions = s
	e.mu.Unlock()
	return nil
}

// dropEveryones takes the patterns off the probe list that were added from a
// suggestion before 0.28.3 and that everyone asks for. It returns the settings
// as they are then.
func (e *Engine) dropEveryones(st store.Settings, learned []string, now int64) (store.Settings, error) {
	var wrong []learn.Wrong
	for _, p := range learned {
		if everyones(p) && slices.Contains(st.ProbePaths, p) {
			wrong = append(wrong, learn.Wrong{Pattern: p, Found: learn.Found{Asked: detect.Asked{Page: p}, Who: "everyone"}})
		}
	}
	if len(wrong) == 0 {
		return st, nil
	}
	e.lessons.Lock()
	defer e.lessons.Unlock()
	if err := e.dropPatterns(wrong, now); err != nil {
		return st, err
	}
	return e.St.Settings()
}

// addPatterns puts patterns on the probe list, reading the settings again
// just before, so a change the owner saved meanwhile stays. It returns the
// patterns added.
func (e *Engine) addPatterns(picks []Suggestion, now int64, auto bool) ([]string, error) {
	if len(picks) == 0 {
		return nil, nil
	}
	e.lessons.Lock() // both change the probe list
	defer e.lessons.Unlock()
	st, err := e.St.Settings()
	if err != nil {
		return nil, err
	}
	var added []string
	for _, x := range picks {
		if slices.Contains(st.ProbePaths, x.Pattern) || auto && len(st.ProbePaths) >= maxProbeAuto {
			continue
		}
		st.ProbePaths = append(st.ProbePaths, x.Pattern)
		added = append(added, x.Pattern)
	}
	if len(added) == 0 {
		return nil, nil
	}
	if err := e.St.SaveSettings(st); err != nil {
		return nil, err
	}
	var all []string
	e.kvList(patternsKey, &all)
	for _, p := range added {
		if !slices.Contains(all, p) {
			all = append(all, p)
		}
	}
	if err := e.kvSave(patternsKey, all); err != nil {
		return added, err
	}
	if !auto {
		return added, nil
	}
	var learned []Learned
	e.kvList(learnedKey, &learned)
	for _, x := range picks {
		if slices.Contains(added, x.Pattern) {
			learned = append(learned, Learned{x.Pattern, now, x.Addresses})
			e.Log.Info("learned a probe pattern", "pattern", x.Pattern, "scanners", x.Addresses)
		}
	}
	if len(learned) > learnedShown {
		learned = learned[len(learned)-learnedShown:]
	}
	return added, e.kvSave(learnedKey, learned)
}

// Suggestions returns the suggested probe patterns of the latest learning.
func (e *Engine) Suggestions() []Suggestion {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]Suggestion{}, e.suggestions...)
}

// Learned returns the patterns added by themselves, newest last.
func (e *Engine) Learned() []Learned {
	var l []Learned
	e.kvList(learnedKey, &l)
	return l
}

// ActOnSuggestion adds a suggested pattern to the probe list ("add"), or
// keeps it from being suggested again ("never").
func (e *Engine) ActOnSuggestion(pattern, action string) error {
	e.mu.Lock()
	i := slices.IndexFunc(e.suggestions, func(s Suggestion) bool { return s.Pattern == pattern })
	var x Suggestion
	if i >= 0 {
		x = e.suggestions[i]
	}
	e.mu.Unlock()
	if i < 0 {
		return fmt.Errorf("%s is %w", pattern, ErrNotSuggested)
	}
	switch action {
	case "add":
		if _, err := e.addPatterns([]Suggestion{x}, e.now(), false); err != nil {
			return err
		}
	case "never":
		e.lessons.Lock()
		defer e.lessons.Unlock()
		var never []string
		e.kvList(neverKey, &never)
		if never = append(never, pattern); len(never) > maxNever {
			never = never[len(never)-maxNever:]
		}
		if err := e.kvSave(neverKey, never); err != nil {
			return err
		}
	default:
		return fmt.Errorf("action: add or never")
	}
	e.mu.Lock()
	e.suggestions = slices.DeleteFunc(slices.Clone(e.suggestions), func(s Suggestion) bool { return s.Pattern == pattern })
	e.mu.Unlock()
	return nil
}
