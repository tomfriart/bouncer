package engine

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"bouncer/detect"
	"bouncer/firewall"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
)

// loginKeep: an address that logged in over SSH within this long is known.
const loginKeep = 90 * 86400

// detected is the latest good result of each detection part, and its error.
type detected struct {
	fwd       []services.Forward
	listening []services.Port
	err       string
	// whether the latest listing of each kind worked; until it does, the stored
	// ports of that kind keep their time (a failed listing never closes a port)
	fwdOK, listenOK bool
	natRules        int   // rules read in the last good NAT listing
	checked         int64 // when Detect last ran
}

// Read is what the last detection read, for the page.
type Read struct {
	Listed    bool  `json:"listed"`            // the NAT tables were listed
	NATRules  int   `json:"natRules"`          // rules read in them
	Forwarded int   `json:"forwarded"`         // forwarded ports found
	Listening int   `json:"listening"`         // listening ports found
	Checked   int64 `json:"checked,omitempty"` // when the last search ran (unix seconds)
}

// Read returns what the last detection read.
func (e *Engine) Read() Read {
	e.smu.Lock()
	defer e.smu.Unlock()
	r := Read{Listed: e.det.fwdOK, NATRules: e.det.natRules, Listening: len(e.det.listening), Checked: e.det.checked}
	for _, f := range e.det.fwd {
		r.Forwarded += len(f.Ports)
	}
	return r
}

// Detect lists the NAT tables and the listening sockets. A part that fails
// keeps its last good result; the error is shown on the page.
func (e *Engine) Detect(ctx context.Context) {
	var errs []string
	var fwd []services.Forward
	var fwdOK bool
	var natRules int
	if tables, err := e.Table.R.ListNAT(); err != nil {
		errs = append(errs, "listing the forwards: "+err.Error())
	} else if f, err := services.ParseNAT(tables...); err != nil {
		errs = append(errs, err.Error())
	} else {
		fwd, fwdOK, natRules = f, true, services.CountNATRules(tables...)
	}
	var listen []services.Port
	var listenOK bool
	if e.Listening != nil {
		if l, err := e.Listening(); err != nil {
			errs = append(errs, "reading the listening ports: "+err.Error())
		} else {
			listen, listenOK = l, true
		}
	}
	e.smu.Lock()
	defer e.smu.Unlock()
	e.det.fwdOK, e.det.listenOK = fwdOK, listenOK || e.Listening == nil
	e.det.checked = e.now()
	if fwdOK {
		e.det.fwd, e.det.natRules = fwd, natRules
	}
	if listenOK {
		e.det.listening = listen
	}
	e.det.err = ""
	for i, s := range errs {
		if i > 0 {
			e.det.err += "; "
		}
		e.det.err += s
	}
	if e.det.err != "" {
		e.Log.Warn("finding services", "err", e.det.err)
	}
}

// Services builds the services now and returns them with the detection error.
func (e *Engine) Services() (services.Result, string) {
	r, err := e.buildServices(e.now(), false)
	e.smu.Lock()
	msg := e.det.err
	e.smu.Unlock()
	if err != nil {
		msg = strings.TrimPrefix(msg+"; "+err.Error(), "; ")
	}
	return r, msg
}

// buildServices puts the found ports, the services added by hand and the
// owner's choices together; with save, the "last seen" times are stored.
func (e *Engine) buildServices(now int64, save bool) (services.Result, error) {
	manual, err := e.St.ManualServices()
	if err != nil {
		return services.Result{}, err
	}
	prefs, err := e.St.PortPrefs()
	if err != nil {
		return services.Result{}, err
	}
	seen, err := e.St.PortSeen()
	if err != nil {
		return services.Result{}, err
	}
	e.smu.Lock()
	hold := map[string]bool{"forward": !e.det.fwdOK, "listening": !e.det.listenOK}
	for k, s := range seen {
		if hold[s.Source] {
			s.At = now
			seen[k] = s
		}
	}
	r := services.Build(now, e.det.fwd, e.det.listening, manual, seen, prefs)
	e.smu.Unlock()
	offs, err := e.St.PortOff()
	if err != nil {
		return r, err
	}
	r.ApplyOff(offs)
	if save {
		if err := e.St.SavePortSeen(r.Seen); err != nil {
			return r, err
		}
	}
	return r, nil
}

// isOpen reports whether a port belongs to a service.
func isOpen(r services.Result) func(string, uint16) bool {
	return func(proto string, n uint16) bool {
		for _, p := range r.Open {
			if p.Contains(proto, n) {
				return true
			}
		}
		return false
	}
}

func ranges(ps []services.Port) []firewall.PortRange {
	out := make([]firewall.PortRange, len(ps))
	for i, p := range ps {
		out[i] = firewall.PortRange{Proto: p.Proto, From: p.From, To: p.To}
	}
	return out
}

// country fills the country set; on failure there is none, and an alert says so.
func (e *Engine) country(ctx context.Context, st store.Settings, spec *firewall.Spec) {
	if len(st.Countries) == 0 || e.Countries == nil {
		e.clear(ctx, "country", "Country blocking works again.")
		return
	}
	v4, v6, err := e.Countries(st.Countries)
	if err != nil {
		e.problem(ctx, "country", "bouncer can't block countries",
			"Building the country networks failed: "+err.Error()+"\nNo country is blocked until it works.")
		return
	}
	spec.Country = firewall.List{V4: v4, V6: v6}
	spec.CountryAllow = st.CountryMode == "allow"
	e.clear(ctx, "country", "Country blocking works again.")
}

// SettingsChanged applies what a settings save changes outside the rules: the
// addresses and host names protected on the page. The table is written again
// at the next reconcile.
func (e *Engine) SettingsChanged(ctx context.Context, st store.Settings) error {
	nets, hosts, err := detect.SplitProtect(st.Protect)
	if err != nil {
		return err
	}
	if err := detect.SetExtraProtected(nets); err != nil {
		return err
	}
	if e.Home != nil {
		names := append([]string(nil), e.EnvProtectHosts...)
		for _, h := range append(hosts, e.AllowNames()...) {
			if !contains(names, h) {
				names = append(names, h)
			}
		}
		e.Home.SetNames(names)
		e.Home.Refresh(ctx)
	}
	e.Rewrite()
	return nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

// SeenLogin alerts on a successful SSH login from an address that hasn't
// logged in within 90 days. The home connection never alerts.
func (e *Engine) SeenLogin(ctx context.Context, l readers.SSHLogin) {
	a, err := netip.ParseAddr(l.IP)
	if err != nil {
		return
	}
	if e.Home != nil {
		if _, ok := e.Home.Covers(netip.PrefixFrom(a, a.BitLen())); ok {
			return
		}
	}
	key := "sshlogin:" + a.String()
	raw, _ := e.St.Get(key)
	last, _ := strconv.ParseInt(raw, 10, 64)
	e.St.Put(key, strconv.FormatInt(max(last, l.Time), 10))
	if raw != "" && l.Time-last < loginKeep {
		return
	}
	country := "??"
	if e.Country != nil {
		country = e.Country(l.IP)
	}
	text := fmt.Sprintf("%s logged in from %s (%s) at %s.", l.User, l.IP, country, time.Unix(l.Time, 0).Format("2006-01-02 15:04"))
	e.Log.Info("SSH login from a new address", "user", l.User, "ip", l.IP)
	if e.Alerts != nil {
		e.Alerts.Notify(ctx, "bouncer: SSH login from a new address", text)
	}
}

// AllowNames returns the host names on the allowlist (switched on).
func (e *Engine) AllowNames() []string {
	entries, err := e.St.AllowEntries()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range entries {
		if _, err := detect.ParsePrefix(a.Network); err != nil && a.On {
			out = append(out, a.Network)
		}
	}
	return out
}

// HostsChanged looks up the protected host names again, after the allowlist's
// names changed.
func (e *Engine) HostsChanged(ctx context.Context) error {
	st, err := e.St.Settings()
	if err != nil {
		return err
	}
	return e.SettingsChanged(ctx, st)
}

// MailActive reports whether this server receives mail (25/tcp is a service), so
// mail providers' networks are allowed.
func (e *Engine) MailActive() bool { return e.mailPort.Load() }

// AllowStrings is the allowlist as the rules and the ban list see it: the
// page's entries, plus the mail providers' networks while this server receives
// mail, and Cloudflare's when they are allowed.
func (e *Engine) AllowStrings() ([]string, error) {
	allow, err := e.St.Allowlist()
	if err != nil {
		return nil, err
	}
	if e.Mail != nil && e.mailPort.Load() {
		for _, p := range e.Mail.Networks() {
			allow = append(allow, p.String())
		}
	}
	if e.Cloudflare != nil {
		for _, p := range e.Cloudflare.Networks() {
			allow = append(allow, p.String())
		}
	}
	return allow, nil
}
