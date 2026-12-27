package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
	"bouncer/triage"
)

// reviewEvery: at most one review message this often; the next counts those held back.
const reviewEvery = 600

// PersonDays: how long "It's a person" protects an address.
const PersonDays = 90

// personOrRegular spares an address the owner marked as a person, or a
// regular visitor, from the uncertain rules (detect.Input.Regular).
func (e *Engine) personOrRegular(now int64) func(netip.Prefix) (string, bool) {
	return func(k netip.Prefix) (string, bool) {
		h, ok := e.personOrRegularHit(k, now)
		return h.Why, ok
	}
}

// strays are bans for asking a site this server doesn't have for a page, on
// the bare IP or a name that isn't the owner's.
func (e *Engine) strays(st store.Settings, evs []detect.Stored, infos []detect.BanInfo, allow []string, decided []detect.Decision, use func(detect.Stored) bool, now int64) []detect.Decision {
	if e.Triage == nil || st.Off("stray") {
		return nil
	}
	var active []netip.Prefix
	for _, b := range infos {
		if p, err := detect.ParsePrefix(b.Network); err == nil && b.Active && !b.Unsure {
			active = append(active, p)
		}
	}
	for _, d := range decided {
		if p, err := detect.ParsePrefix(d.Network); err == nil {
			active = append(active, p)
		}
	}
	var out []detect.Decision
	for k, list := range e.Triage.Strays(now - 3600) {
		if slices.ContainsFunc(active, func(p netip.Prefix) bool { return p.Overlaps(k) }) {
			continue
		}
		if why, _ := detect.Protected(k.String(), allow); why != "" {
			continue
		}
		if _, ok := e.personOrRegular(now)(k); ok { // the owner said so, or a regular visitor
			continue
		}
		var lifted int64 // only requests after its last ban ended count, but for a ban on counts
		for _, b := range infos {
			if p, err := detect.ParsePrefix(b.Network); err == nil && b.Unbanned != nil && !b.Unsure && p.Overlaps(k) {
				lifted = max(lifted, *b.Unbanned)
			}
		}
		var pages []string
		for _, s := range list {
			web := detect.Stored{Event: event.Event{Time: s.Time, Kind: event.NoHost, IP: k.Addr().String(), Detail: s.Host, Source: "traefik"}}
			if use != nil && !use(web) { // bouncer is off for the web, or was then
				continue
			}
			if s.Time > lifted && triage.IsStray(s.Host, s.Path, st.OwnDomains) {
				if p := strings.TrimSpace(s.Host + " " + s.Path); !slices.Contains(pages, p) {
					pages = append(pages, p)
				}
			}
		}
		if len(pages) == 0 {
			continue
		}
		reason := "asked a site this server doesn't have for a page: " + pages[0]
		if len(pages) > 1 {
			reason += fmt.Sprintf(" and %d more", len(pages)-1)
		}
		var ids []int64
		for _, ev := range evs {
			if ev.Kind == event.NoHost && ev.Time >= now-3600 {
				if a, err := netip.ParseAddr(ev.IP); err == nil && k.Contains(a.Unmap()) {
					ids = append(ids, ev.ID)
				}
			}
		}
		r := triage.Result{Verdict: triage.Bot, Why: "a bot: " + reason, BotSigns: []string{reason}}
		signs, _ := json.Marshal(r)
		out = append(out, detect.Decision{Time: now, Network: k.String(), Rule: "stray", Setting: "stray", Reason: reason, EvidenceIDs: ids, Verdict: string(triage.Bot), Signs: string(signs)})
	}
	slices.SortFunc(out, func(a, b detect.Decision) int { return strings.Compare(a.Network, b.Network) })
	return out
}

// logVerdicts notes Triage's verdicts, once a day per network, rule and verdict.
func (e *Engine) logVerdicts(ds []detect.Decision, mode string, now int64) {
	var es []store.TriageEntry
	for _, d := range ds {
		if d.Verdict == "" || e.St.Logged(d.Network, d.Rule, d.Verdict, mode, now-86400) {
			continue
		}
		why := d.Review
		if d.Verdict == string(triage.Person) {
			why = d.Protected
		} else if d.Verdict == string(triage.Bot) {
			why = d.Reason
		}
		es = append(es, store.TriageEntry{Time: now, Network: d.Network, Rule: d.Rule, Verdict: d.Verdict, Why: why, Mode: mode})
	}
	if err := e.St.LogTriage(es); err != nil {
		e.Log.Warn("Triage log", "err", err)
	}
}

type reviewMsg struct{ title, text string }

// reviewAlert builds the message for a new review, or holds it back (reviewEvery).
// Hold e.mu.
func (e *Engine) reviewAlert(d store.Decision, now int64) *reviewMsg {
	if e.Alerts == nil {
		return nil
	}
	if e.reviewAlertAt > 0 && now-e.reviewAlertAt < reviewEvery {
		e.reviewHeld++
		return nil
	}
	n := strings.SplitN(d.Network, "/", 2)[0]
	var r triage.Result
	json.Unmarshal([]byte(d.Signs), &r)
	var lines []string
	who := ""
	if e.Owner != nil {
		who = e.Owner(n)
	}
	if who == "" {
		who = "unknown network"
	}
	if e.hosting(n) {
		who += " (hosting network)"
	} else if e.shared(n) {
		who += " (shared network)"
	} else {
		who += " (home or mobile network)"
	}
	if e.Country != nil {
		if c := e.Country(n); c != "" && c != "??" {
			who += ", " + c
		}
	}
	lines = append(lines, who, "Tripped: "+d.Reason, "Why unsure: "+d.Review)
	none := func(s []string) string {
		if len(s) == 0 {
			return "none"
		}
		return strings.Join(s, ", ")
	}
	lines = append(lines, "Person signs: "+none(r.PersonSigns), "Bot signs: "+none(r.BotSigns))
	if asked := askedFor(e.St, d.EvidenceIDs); asked != "" {
		lines = append(lines, "Asked for: "+asked)
	}
	if e.PageURL != "" {
		lines = append(lines, "Review: "+strings.TrimSuffix(e.PageURL, "/")+"/#review")
	}
	if e.reviewHeld > 0 {
		lines = append(lines, fmt.Sprintf("%d more %s a review.", e.reviewHeld, map[bool]string{true: "address needs", false: "addresses need"}[e.reviewHeld == 1]))
	}
	e.reviewAlertAt, e.reviewHeld = now, 0
	return &reviewMsg{"bouncer: " + n + " needs a review", strings.Join(lines, "\n")}
}

// askedFor sums up what the evidence asked for: "name /path (3×), …".
func askedFor(st *store.Store, ids []int64) string {
	evs, err := st.EventsByID(ids)
	if err != nil {
		return ""
	}
	count := map[string]int{}
	var order []string
	for _, ev := range evs {
		var l struct{ RequestHost, RequestPath string }
		what := ev.Detail
		if json.Unmarshal([]byte(ev.Raw), &l) == nil && (l.RequestHost != "" || l.RequestPath != "") {
			p, _, _ := strings.Cut(l.RequestPath, "?")
			what = strings.TrimSpace(l.RequestHost + " " + p)
		}
		if count[what] == 0 {
			order = append(order, what)
		}
		count[what]++
	}
	var parts []string
	for i, w := range order {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(order)-5))
			break
		}
		if count[w] > 1 {
			w += fmt.Sprintf(" (%d×)", count[w])
		}
		parts = append(parts, w)
	}
	return strings.Join(parts, ", ")
}

func (e *Engine) sendReview(ctx context.Context, m *reviewMsg) {
	e.Alerts.Notify(ctx, m.title, m.text)
}

// triageLine sums up Triage's day for the morning summary.
func (e *Engine) triageLine(since int64) string {
	l, _ := e.St.TriageLog(since, triage.On)
	n := map[string]int{}
	for _, x := range l {
		n[x.Verdict]++
	}
	open, _ := e.St.OpenReviews()
	pl := func(c int, one, many string) string {
		if c == 1 {
			return "1 " + one
		}
		return fmt.Sprintf("%d %s", c, many)
	}
	if len(l) == 0 && len(open) == 0 {
		return ""
	}
	return fmt.Sprintf("Triage: %s, %s, %s waiting for review", pl(n["bot"], "bot banned", "bots banned"),
		pl(n["person"], "person spared", "people spared"), pl(len(open), "address", "addresses"))
}

// DecideReview settles an open review: "ban" bans the address as its rule
// would have, "person" marks it as a person for PersonDays, lifts the short ban
// it waited in and starts its lengths over.
func (e *Engine) DecideReview(network, decision string) error {
	since, err := e.decideReview(network, decision)
	if err == nil && decision == "person" {
		e.teach(network, since)
	}
	return err
}

// decideReview returns when the review opened.
func (e *Engine) decideReview(network, decision string) (int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var r *store.Review
	open, err := e.St.OpenReviews() // the one that is asked
	if err != nil {
		return 0, err
	}
	for i := range open {
		if open[i].Network == network {
			r = &open[i]
		}
	}
	if r == nil {
		return 0, ErrNoReview
	}
	old, err := e.St.BanByNetwork(network)
	if err != nil {
		return 0, err
	}
	banned := old != nil && old.Active
	if waiting := banned && old.Step > 0 && brief(old); decision == "ban" && banned && !waiting { // some other way meanwhile: leave that ban as it is
		return 0, e.St.DecideReview(network, "banned: "+old.Reason, now)
	}
	switch decision {
	case "ban":
		st, err := e.St.Settings()
		if err != nil {
			return 0, err
		}
		b, err := e.reviewBan(st, *r, now)
		if err != nil {
			return 0, err
		}
		if err := e.putRuleBan(b); err != nil {
			return 0, err
		}
	case "person":
		return r.Created, e.St.SayPerson(network, "you marked it as a person", now+PersonDays*86400, now, old != nil && old.Step > 0)
	default:
		return 0, fmt.Errorf("decision is ban or person, not %q", decision)
	}
	return r.Created, e.St.DecideReview(network, decision, now)
}

// ErrNoReview: the network has no open review.
var ErrNoReview = fmt.Errorf("no open review for that address")

// WrongBan is your "yes, a person" to a ban: it is lifted if it still runs, the
// address counts as a person for PersonDays, the mistake counts against the ban's
// rule, and what the address asked for is learned.
func (e *Engine) WrongBan(network string) error {
	since, err := e.wrongBan(network)
	if err == nil {
		e.teach(network, since)
	}
	return err
}

// wrongBan returns when the ban began. One that ended by itself can be wrong
// too: a minute is over before anyone can say so.
func (e *Engine) wrongBan(network string) (int64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	b, err := e.St.BanByNetwork(network)
	if err != nil {
		return 0, err
	}
	if b == nil || !b.Active && (b.Unbanned == nil || *b.Unbanned < now-learnDays*86400) {
		return 0, ErrNotBanned
	}
	if _, said := e.St.Marked(network, now); b.Active || !said { // once per ban
		rule := b.Rule
		if b.Source != "rule" || rule == "" {
			rule = b.Source
		}
		if err := e.St.AddWrongBan(network, rule, now); err != nil {
			return 0, err
		}
	}
	return b.Created, e.St.SayPerson(network, "you said its ban was wrong", now+PersonDays*86400, now, true)
}

// ErrNotBanned: the network isn't banned, nor was in the last month.
var ErrNotBanned = fmt.Errorf("that address is not banned")

// closeSettled closes reviews that no longer need you: the address got banned
// some other way (by hand, a range, hard proof) or is allowed now. The short
// bans it gets while it waits leave the question open.
func (e *Engine) closeSettled(infos []detect.BanInfo, allow []string, now int64) {
	open, err := e.St.OpenReviews()
	if err != nil {
		return
	}
	for _, r := range open {
		p, err := detect.ParsePrefix(r.Network)
		if err != nil {
			continue
		}
		if why, _ := detect.Protected(r.Network, allow); why != "" {
			e.St.DecideReview(r.Network, "allowed: "+why, now)
			continue
		}
		for _, b := range infos {
			if q, err := detect.ParsePrefix(b.Network); err == nil && b.Active && !(b.Unsure && b.Brief) && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				e.St.DecideReview(r.Network, "banned: "+b.Network, now)
				break
			}
		}
	}
}
