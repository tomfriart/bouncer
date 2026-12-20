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

func triageMode(st store.Settings) string {
	switch st.Triage {
	case triage.Off, triage.On:
		return st.Triage
	}
	return triage.Trial
}

// personOrRegular spares an address the owner marked as a person, or a
// regular visitor, from the uncertain rules (detect.Input.Regular).
func (e *Engine) personOrRegular(now int64) func(netip.Prefix) (string, bool) {
	return func(k netip.Prefix) (string, bool) {
		if why, ok := e.St.Marked(k.String(), now); ok {
			return why, true
		}
		if e.Served != nil {
			return e.Served.Regular(k)
		}
		return "", false
	}
}

// facts gathers what Triage weighs about an address group.
func (e *Engine) facts(st store.Settings, k netip.Prefix, now int64) triage.Facts {
	addr := k.Addr().String()
	f := triage.Facts{}
	if e.Triage != nil {
		f.Profile = e.Triage.Get(k, now)
	}
	f.Hosting = e.hosting(addr)
	if e.Owner != nil {
		f.Owner = e.Owner(addr)
	}
	if e.Served != nil {
		f.Regular, _ = e.Served.Regular(k)
	}
	f.Marked, _ = e.St.Marked(k.String(), now)
	evs, _ := e.St.Events(store.EventQuery{Network: k.String(), Since: now - triage.Window, NoRaw: true})
	var names []string
	for _, ev := range evs {
		switch {
		case ev.Kind == event.Scan || ev.Kind == event.SSH:
			f.ScanOrSSH = true
		case ev.Kind == event.NoHost && ev.Time >= now-3600 && triage.Own(ev.Detail, st.OwnDomains) && !slices.Contains(names, ev.Detail):
			names = append(names, ev.Detail)
		}
	}
	f.UnknownNames = len(names)
	return f
}

// judge is detect.Input.Judge: Triage's verdict on an uncertain rule's address.
func (e *Engine) judge(st store.Settings, now int64) func(netip.Prefix, string, int, int) detect.Judgement {
	return func(k netip.Prefix, rule string, count, need int) detect.Judgement {
		f := e.facts(st, k, now)
		f.Count, f.Need = count, need
		f.Reviewing = e.St.Reviewing(k.String())
		r := triage.Judge(f)
		signs, _ := json.Marshal(r)
		return detect.Judgement{Verdict: string(r.Verdict), Why: r.Why, Short: r.Short, Signs: string(signs)}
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
		if p, err := detect.ParsePrefix(b.Network); err == nil && b.Active {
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
		var lifted int64 // only requests after the owner last lifted a ban count
		for _, b := range infos {
			if p, err := detect.ParsePrefix(b.Network); err == nil && b.Unbanned != nil && p.Overlaps(k) {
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
		out = append(out, detect.Decision{Time: now, Network: k.String(), Rule: "stray", Reason: reason, EvidenceIDs: ids, Verdict: string(triage.Bot), Signs: string(signs)})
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
func (e *Engine) triageLine(st store.Settings, since int64) string {
	mode := triageMode(st)
	if mode == triage.Off {
		return ""
	}
	l, _ := e.St.TriageLog(since, mode)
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
	if mode == triage.Trial {
		if len(l) == 0 {
			return ""
		}
		return fmt.Sprintf("Triage (trial) would have: %s, %s, %s", pl(n["bot"], "bot banned", "bots banned"),
			pl(n["person"], "person spared", "people spared"), pl(n["unsure"], "address to review", "addresses to review"))
	}
	if len(l) == 0 && len(open) == 0 {
		return ""
	}
	return fmt.Sprintf("Triage: %s, %s, %s waiting for review", pl(n["bot"], "bot banned", "bots banned"),
		pl(n["person"], "person spared", "people spared"), pl(len(open), "address", "addresses"))
}

// DecideReview settles an open review: "ban" bans the address as its rule
// would have, "person" marks it as a person for PersonDays.
func (e *Engine) DecideReview(network, decision string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	var r *store.Review
	open, err := e.St.OpenReviews()
	if err != nil {
		return err
	}
	for i := range open {
		if open[i].Network == network {
			r = &open[i]
		}
	}
	if r == nil {
		return ErrNoReview
	}
	if decision == "ban" { // banned some other way meanwhile: leave that ban as it is
		if old, _ := e.St.BanByNetwork(network); old != nil && old.Active {
			return e.St.DecideReview(network, "banned: "+old.Reason, now)
		}
	}
	switch decision {
	case "ban":
		st, err := e.St.Settings()
		if err != nil {
			return err
		}
		b := &store.Ban{Network: network, Source: "rule", Rule: r.Rule, Reason: r.Reason + "; you judged it a bot", Created: now, Started: now,
			Active: true, EvidenceIDs: r.Evidence, Strikes: 1}
		if old, _ := e.St.BanByNetwork(network); old != nil {
			b.Note = old.Note
			if old.Source == "rule" {
				b.Strikes = old.Strikes + 1
			}
		}
		b.Expires = banEnd(st, b, e.hosting(network))
		if err := e.St.PutBan(b); err != nil {
			return err
		}
		e.St.SetShort(network, false)
	case "person":
		if err := e.St.MarkPerson(network, "you marked it as a person", now+PersonDays*86400); err != nil {
			return err
		}
	default:
		return fmt.Errorf("decision is ban or person, not %q", decision)
	}
	return e.St.DecideReview(network, decision, now)
}

// ErrNoReview: the network has no open review.
var ErrNoReview = fmt.Errorf("no open review for that address")

// WrongBan lifts a ban that hit a person, marks the address as a person and
// counts the mistake against the ban's rule.
func (e *Engine) WrongBan(network string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	b, err := e.St.BanByNetwork(network)
	if err != nil || b == nil || !b.Active {
		return ErrNotBanned
	}
	if err := e.St.Unban(network, now); err != nil {
		return err
	}
	e.St.ResetStrikes(network)
	rule := b.Rule
	if b.Source != "rule" || rule == "" {
		rule = b.Source
	}
	if err := e.St.AddWrongBan(network, rule, now); err != nil {
		return err
	}
	return e.St.MarkPerson(network, "you said its ban was wrong", now+PersonDays*86400)
}

// ErrNotBanned: the network isn't banned.
var ErrNotBanned = fmt.Errorf("that address is not banned")

// closeSettled closes reviews that no longer need you: the address got banned
// some other way (by hand, a range, another rule) or is allowed now.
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
			if q, err := detect.ParsePrefix(b.Network); err == nil && b.Active && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				e.St.DecideReview(r.Network, "banned: "+b.Network, now)
				break
			}
		}
	}
}
