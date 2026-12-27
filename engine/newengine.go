package engine

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"bouncer/detect"
	"bouncer/store"
	"bouncer/triage"
	"bouncer/verdict"
)

// The engine (the only one since 0.26). Each round it counts every rule's
// evidence in its window now (detect.Scores), adds Triage's stray pages as
// certain evidence, weighs each address's signs and decides with
// verdict.Decide: bans, reviews, the spared list, Watch and the daily summary.

// judged is one network the new engine weighed in a round.
type judged struct {
	out     verdict.Out
	in      verdict.Input
	top     verdict.Evidence // the evidence that decides: its rule names a ban
	setting string           // that rule's setting, for its mode
	ids     []int64
}

type evidence struct {
	verdict.Evidence
	setting string
	ids     []int64
}

// judgeAll weighs every network whose evidence could reach from (a score)
// with the most bot signs, and the networks in also whatever their evidence.
func (e *Engine) judgeAll(st store.Settings, in detect.Input, strays []detect.Decision, from int, also []string, now int64) map[string]*judged {
	byNet := map[string][]evidence{}
	for _, s := range detect.Scores(in) {
		byNet[s.Network] = append(byNet[s.Network], evidence{verdict.Evidence{Rule: s.Rule, Certain: detect.CertainRules[s.Rule],
			Count: s.Count, Need: s.Need, Reason: s.Reason}, s.Setting, s.EvidenceIDs})
	}
	for _, d := range strays {
		byNet[d.Network] = append(byNet[d.Network], evidence{verdict.Evidence{Rule: "stray", Certain: true, Count: 1, Need: 1, Reason: d.Reason}, "stray", d.EvidenceIDs})
	}
	when := map[int64]int64{}
	for _, ev := range slices.Concat(in.Events, in.Day) {
		when[ev.ID] = ev.Time
	}
	out := map[string]*judged{}
	judge := func(n string) {
		ev := byNet[n]
		var enforced, all []verdict.Evidence
		for _, x := range ev {
			all = append(all, x.Evidence)
			if !st.Watching(x.setting) {
				enforced = append(enforced, x.Evidence)
			}
		}
		vin := e.verdictInput(st, n, all, now)
		j := &judged{in: vin}
		// the rules in Enforce decide; the ones in Watch only show what they would add
		ein := vin
		ein.Evidence = enforced
		j.out = verdict.Decide(ein)
		use := func(x evidence) bool { return !st.Watching(x.setting) }
		if r := j.out.Result; r != verdict.Ban && r != verdict.Review {
			if o := verdict.Decide(vin); o.Result == verdict.Ban || o.Result == verdict.Review {
				j.out, use = o, func(evidence) bool { return true }
			}
		}
		best := -1.0
		for _, x := range ev {
			if !use(x) || x.Need <= 0 {
				continue
			}
			if j.out.Score >= 100 && x.Certain != j.out.Certain { // the evidence that made it names it
				continue
			}
			s := float64(x.Count) / float64(x.Need)
			if x.Certain && x.Count >= x.Need {
				s += 1000 // certain evidence names the ban
			}
			if s > best {
				best, j.top, j.setting = s, x.Evidence, x.setting
			}
		}
		for _, x := range ev { // the deciding rule's events, and those of any rule at its count
			if use(x) && (x.Evidence == j.top || x.Count >= x.Need) {
				j.ids = append(j.ids, x.ids...)
			}
		}
		slices.Sort(j.ids) // two rules can count the same events
		j.ids = slices.Compact(j.ids)
		if j.out.Result == verdict.Review { // you said "person": the evidence from before that doesn't ask again
			if at := e.St.PersonDecidedAt(n); at > 0 {
				var newest int64
				for _, id := range j.ids {
					newest = max(newest, when[id])
				}
				if newest <= at {
					j.out.Result, j.out.Why = verdict.Spared, j.out.Why+"; you said it's a person"
				}
			}
		}
		out[n] = j
	}
	for n, ev := range byNet {
		var plain []verdict.Evidence
		for _, x := range ev {
			plain = append(plain, x.Evidence)
		}
		if reachable(plain, from) {
			judge(n)
		}
	}
	for _, n := range also {
		if _, ok := out[n]; !ok {
			judge(n)
		}
	}
	return out
}

// reachable: the evidence could reach a score with the most bot signs.
func reachable(ev []verdict.Evidence, score int) bool {
	for _, x := range ev {
		if x.Need <= 0 {
			continue
		}
		if x.Certain && 100*x.Count >= score*x.Need || !x.Certain && 7*100*x.Count >= 2*score*x.Need { // bot signs make up to ×3.5
			return true
		}
	}
	return false
}

// decision turns the new engine's verdict into a decision like the rules'
// ones; false: nothing to do (watching, or no evidence).
func (j *judged) decision(network string, now int64) (detect.Decision, bool) {
	if j.top.Rule == "" {
		return detect.Decision{}, false
	}
	d := detect.Decision{Time: now, Network: network, Rule: j.top.Rule, Setting: j.setting, EvidenceIDs: j.ids}
	r := triage.Result{Why: j.out.Why, BotSigns: j.in.Bot, PersonSigns: append(slices.Clone(j.in.Strong), j.in.Weak...), Strong: len(j.in.Strong),
		Score: j.out.Score, Certain: j.out.Certain, Wait: j.out.Wait}
	switch j.out.Result {
	case verdict.Ban:
		r.Verdict = triage.Bot
		d.Reason, d.Certain = j.out.Why, j.out.Certain
	case verdict.Review:
		r.Verdict = triage.Unsure
		d.Reason, d.Review, d.Certain, d.Wait = j.top.Reason, j.out.Why, j.out.Certain, j.out.Wait
	case verdict.Spared:
		r.Verdict = triage.Person
		d.Reason, d.Protected = "the "+j.setting+" rule", strings.Join(r.PersonSigns, ", ")
		if !strings.HasPrefix(d.Protected, "regular visitor") { // regular visitors stay on the spared list, as before
			d.Verdict = string(triage.Person)
		}
	case verdict.Never:
		if j.out.Score < 100 { // listed as spared only where it would have been banned
			return detect.Decision{}, false
		}
		d.Reason, d.Protected = "the "+j.setting+" rule", j.in.Never
		return d, true
	default:
		return detect.Decision{}, false
	}
	if d.Verdict == "" && j.out.Result != verdict.Spared {
		d.Verdict = string(r.Verdict)
	}
	signs, _ := json.Marshal(r)
	weighed, _ := json.Marshal(j.weighing())
	d.Signs, d.Weighed = string(signs), string(weighed)
	return d, true
}

// newDecisions: the new engine's decisions, by network.
// covers says whether a ban under that setting is applied: a range in Watch
// is only listed, so it covers nothing and its addresses keep their own bans.
func newDecisions(js map[string]*judged, now int64, covers func(setting string) bool) []detect.Decision {
	nets := make([]string, 0, len(js))
	for n := range js {
		nets = append(nets, n)
	}
	slices.Sort(nets)
	var out []detect.Decision
	var bans []netip.Prefix
	for _, n := range nets {
		if d, ok := js[n].decision(n, now); ok {
			out = append(out, d)
			if j := js[n]; j.out.Result == verdict.Ban && (covers == nil || covers(j.setting)) {
				if p, err := detect.ParsePrefix(n); err == nil {
					bans = append(bans, p)
				}
			}
		}
	}
	// a range ban covers its addresses: they need no ban or review of their own
	return slices.DeleteFunc(out, func(d detect.Decision) bool {
		p, err := detect.ParsePrefix(d.Network)
		return err == nil && slices.ContainsFunc(bans, func(b netip.Prefix) bool { return b.Bits() < p.Bits() && b.Contains(p.Addr()) })
	})
}

const (
	recordEvery = 30 // seconds between notes of the scores on the address records
	recordFrom  = 50 // the score from which an address gets a record
)

// judgeSafe judges a round's networks that reach 100; a fault in the engine
// is an error, not a crash.
func (e *Engine) judgeSafe(st store.Settings, in detect.Input, strays []detect.Decision, now int64) (js map[string]*judged, err error) {
	defer func() {
		if r := recover(); r != nil {
			js, err = nil, fmt.Errorf("engine: %v", r)
		}
	}()
	return e.judgeAll(st, in, strays, 100, nil, now), nil
}

// judgeRound runs the engine on a round: its verdicts on the networks it
// would act on. Every recordEvery seconds it notes the scores on the address
// records too. A fault in it is an error: nothing is banned that round.
func (e *Engine) judgeRound(st store.Settings, in detect.Input, evs []detect.Stored, infos []detect.BanInfo, allow []string, use func(detect.Stored) bool, now int64) (js map[string]*judged, err error) {
	defer func() {
		if r := recover(); r != nil {
			e.Log.Error("the engine failed; nothing is banned this round", "panic", fmt.Sprint(r))
			js, err = nil, fmt.Errorf("engine: %v", r)
		}
	}()
	var also []string
	from := 100
	record := now-e.recordAt >= recordEvery
	if record {
		from = recordFrom
	}
	js = e.judgeAll(st, in, e.strays(st, evs, infos, allow, nil, use, now), from, also, now)
	if record {
		e.recordAt = now
		scores := map[string]int{}
		for n, j := range js {
			if s := j.out.Score; s >= recordFrom && j.out.Result != verdict.Never {
				scores[n] = s
			}
		}
		if err := e.St.NoteScores(scores, now); err != nil {
			e.Log.Warn("noting scores on the address records", "err", err)
		}
	}
	return js, nil
}

// Weighing is how a network was weighed: its evidence and signs, and what came
// out.
type Weighing struct {
	Evidence []verdict.Evidence `json:"evidence"`
	Bot      []string           `json:"bot"`
	Strong   []string           `json:"strong"`
	Weak     []string           `json:"weak"`
	verdict.Out
}

func (j *judged) weighing() *Weighing {
	return &Weighing{Evidence: j.in.Evidence, Bot: j.in.Bot, Strong: j.in.Strong, Weak: j.in.Weak, Out: j.out}
}

// Judgement is how a network was weighed, for its page. While a ban runs that
// is what led to it (nothing, when you made it): the rules don't weigh it
// again, and proof gets too old to count. Else it is the last round's, and when
// that found nothing, what led to its last ban (b; nil: it had none).
func (e *Engine) Judgement(network string, b *store.Ban) *Weighing {
	var led *Weighing
	if b != nil && json.Unmarshal([]byte(b.Weighed), &led) != nil {
		led = nil
	}
	if b != nil && b.Active && (led != nil || b.Source == "manual") {
		return led
	}
	e.judgedMu.Lock()
	defer e.judgedMu.Unlock()
	if j, ok := e.lastJudged[network]; ok {
		return j.weighing()
	}
	return led
}
