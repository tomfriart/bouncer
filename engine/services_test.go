package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"bouncer/alerts"
	"bouncer/detect"
	"bouncer/event"
	"bouncer/firewall"
	"bouncer/readers"
	"bouncer/services"
	"bouncer/store"
)

// natJSON is `nft -j list table ip nat` with one DNAT rule per port.
func natJSON(dest string, ports ...int) []byte {
	var rules []string
	for _, p := range ports {
		rules = append(rules, fmt.Sprintf(`{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%d}},{"dnat":{"addr":%q}}]}}`, p, dest))
	}
	return []byte(`{"nftables":[` + strings.Join(rules, ",") + `]}`)
}

func setLine(t *testing.T, script, name string) string {
	t.Helper()
	for _, l := range strings.Split(script, "\n") {
		if strings.Contains(l, "set "+name+" ") {
			return l
		}
	}
	return ""
}

func TestServicesOpenPorts(t *testing.T) {
	v := setup(t, false)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.e.Detect(v.ctx)
	v.round(t)
	if l := setLine(t, v.fw.last(), "open_tcp"); !strings.Contains(l, "25") {
		t.Fatalf("open_tcp: %q", l)
	}
}

func TestDetectErrorKeepsLast(t *testing.T) {
	v := setup(t, false)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.e.Detect(v.ctx)
	v.fw.nat, v.fw.natErr = nil, errors.New("nft: permission denied")
	v.e.Detect(v.ctx)
	v.round(t)
	if l := setLine(t, v.fw.last(), "open_tcp"); !strings.Contains(l, "25") {
		t.Fatalf("open_tcp after a failed listing: %q", l)
	}
	if _, msg := v.e.Services(); !strings.Contains(msg, "permission denied") {
		t.Fatalf("error %q", msg)
	}
}

func TestCountryBlocking(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Countries = []string{"NL"}
	v.st.SaveSettings(s)
	v.e.Countries = func(codes []string) ([]netip.Prefix, []netip.Prefix, error) {
		if len(codes) != 1 || codes[0] != "NL" {
			t.Fatalf("codes %v", codes)
		}
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil, nil
	}
	mail := services.Service{Name: "Mail", Ports: []services.Port{{Proto: "tcp", From: 25, To: 25}}, Country: false, Lists: true}
	v.st.PutService(&mail)
	v.round(t)
	if l := setLine(t, v.fw.last(), "country4"); !strings.Contains(l, "198.51.100.0/24") {
		t.Fatalf("country4: %q\n%s", l, v.fw.last())
	}
	if l := setLine(t, v.fw.last(), "cx_tcp"); !strings.Contains(l, "{ 25 }") {
		t.Fatalf("cx_tcp: %q", l)
	}
}

func TestCountryNeverBlocksHome(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Countries = []string{"NL"}
	v.st.SaveSettings(s)
	v.e.Countries = func([]string) ([]netip.Prefix, []netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil, nil
	}
	v.round(t)
	sc := v.fw.last()
	if !strings.Contains(setLine(t, sc, "allow4"), "192.0.2.77") {
		t.Fatalf("home not in allow4: %s", setLine(t, sc, "allow4"))
	}
	if strings.Index(sc, `comment "allow"`) > strings.Index(sc, `comment "country"`) {
		t.Fatal("country rule before allow")
	}
}

func TestCountryErrorRaisesAlert(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Countries = []string{"NL"}
	v.st.SaveSettings(s)
	v.e.Countries = func([]string) ([]netip.Prefix, []netip.Prefix, error) {
		return nil, nil, errors.New("the country database isn't downloaded yet")
	}
	v.round(t)
	if strings.Contains(v.fw.last(), "country4") || len(*v.sent) != 1 {
		t.Fatalf("sent %v", *v.sent)
	}
}

func TestSettingsChangedProtects(t *testing.T) {
	v := setup(t, false)
	t.Cleanup(func() { detect.SetExtraProtected(nil) })
	s, _ := v.st.Settings()
	s.Protect = []string{"198.51.100.4", "other.example.net"}
	if err := v.e.SettingsChanged(v.ctx, s); err != nil {
		t.Fatal(err)
	}
	if _, ok := detect.Protected("198.51.100.4", nil); !ok {
		t.Fatal("page address not protected")
	}
	names := map[string]bool{}
	for _, n := range v.e.Home.Status() {
		names[n.Name] = true
	}
	if !names["home.example.net"] || !names["other.example.net"] {
		t.Fatalf("names %v", names)
	}
}

func TestSeenLoginAlerts(t *testing.T) {
	v := setup(t, false)
	l := readers.SSHLogin{Time: v.now, User: "deploy", IP: "203.0.113.7"}
	v.e.SeenLogin(v.ctx, l)
	if len(*v.sent) != 1 || (*v.sent)[0].title != "bouncer: SSH login from a new address" {
		t.Fatalf("sent %v", *v.sent)
	}
	l.Time += 30 * days
	v.e.SeenLogin(v.ctx, l)
	v.e.SeenLogin(v.ctx, readers.SSHLogin{Time: v.now, User: "deploy", IP: "192.0.2.77"})
	if len(*v.sent) != 1 {
		t.Fatalf("sent %v", *v.sent)
	}
	l.Time += 91 * days
	v.e.SeenLogin(v.ctx, l)
	if len(*v.sent) != 2 {
		t.Fatalf("not alerted after 91 days away: %v", *v.sent)
	}
}

func TestTrapUsesOpenPorts(t *testing.T) {
	v := setup(t, false)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 6379)}
	v.e.Detect(v.ctx)
	v.src.queue = []event.Event{{Time: v.now, Kind: event.Scan, IP: "203.0.113.5", Detail: "tcp/6379", Source: "nflog"}}
	v.round(t)
	if bans, _ := v.st.ActiveBans(); len(bans) != 0 {
		t.Fatalf("banned for a forwarded port: %+v", bans)
	}
}

func TestSaveDroppedCountry(t *testing.T) {
	v := setup(t, false)
	v.e.SaveDropped(map[string]uint64{"country": 5})
	v.e.SaveDropped(map[string]uint64{"country": 2})
	if got, _ := v.st.Get("dropped:country"); got != "7" {
		t.Fatalf("got %q", got)
	}
}

// After a restart nothing is held in memory: while the listing keeps failing,
// the stored ports must not run out their 24 hours.
func TestFailedListingDoesNotAgeStoredPorts(t *testing.T) {
	v := setup(t, false)
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.e.Detect(v.ctx)
	v.round(t) // stores 25/tcp as seen now

	v2 := setup(t, false) // a fresh engine on a fresh store, with the stored seen map copied
	seen, _ := v.e.St.PortSeen()
	v2.e.St.SavePortSeen(seen)
	v2.now = v.now + 2*86400
	v2.fw.natErr = errors.New("nft: permission denied")
	v2.e.Detect(v2.ctx)
	v2.round(t)
	if l := setLine(t, v2.fw.last(), "open_tcp"); !strings.Contains(l, "25") {
		t.Fatalf("a failed listing closed the stored port: %q", l)
	}
}

func TestCountryAllowModePassed(t *testing.T) {
	v := setup(t, false)
	s, _ := v.st.Settings()
	s.Countries, s.CountryMode = []string{"NL"}, "allow"
	v.st.SaveSettings(s)
	v.e.Countries = func([]string) ([]netip.Prefix, []netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, nil, nil
	}
	v.round(t)
	if !strings.Contains(v.fw.last(), "ip saddr != @country4") {
		t.Fatalf("allow mode not written:\n%s", v.fw.last())
	}
}

func TestOffDeletesTable(t *testing.T) {
	v := setup(t, false)
	v.round(t)
	n := len(v.fw.applied)
	if err := v.e.SetOff(v.ctx, true); err != nil {
		t.Fatal(err)
	}
	if v.fw.deleted == 0 {
		t.Fatal("table not deleted")
	}
	v.round(t)
	if len(v.fw.applied) != n {
		t.Fatal("table written while off")
	}
	if !v.e.Off() {
		t.Fatal("not off")
	}
	v.e.SetOff(v.ctx, false)
	if len(v.fw.applied) == n {
		t.Fatal("table not written again when turned on")
	}
}

// Off is stored: a restart (a new engine on the same database) stays off.
func TestOffStaysOff(t *testing.T) {
	v := setup(t, false)
	v.e.SetOff(v.ctx, true)
	fresh := &fakeRunner{}
	v.e.Table = &firewall.Table{R: fresh} // a restart
	v.e.forceFull()
	v.round(t)
	if len(fresh.applied) != 0 || fresh.deleted == 0 {
		t.Fatalf("applied %d deleted %d", len(fresh.applied), fresh.deleted)
	}
}

func TestOffDeletesOnce(t *testing.T) {
	v := setup(t, false)
	v.e.SetOff(v.ctx, true)
	v.round(t)
	v.round(t)
	if v.fw.deleted != 1 {
		t.Fatalf("deleted %d times", v.fw.deleted)
	}
}

// Turned off, the rules only list what they would ban, as in dry run: no bans
// pile up to be applied at once when bouncer is turned on.
func TestOffNoNewBans(t *testing.T) {
	v := setup(t, false)
	v.e.SetOff(v.ctx, true)
	v.ssh("203.0.113.5", 6)
	v.round(t)
	if act, _ := v.st.ActiveBans(); len(act) != 0 {
		t.Fatalf("banned while off: %+v", act)
	}
	if len(v.e.Pending()) == 0 {
		t.Fatal("not listed as would-ban")
	}
}

type fakeMail struct{}

func (fakeMail) Networks() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
}

// Mail providers are only let in while this server receives mail (25/tcp is a
// service): a server with only Pangolin gets nothing mail-related.
func TestMailProvidersOnlyWithMailPort(t *testing.T) {
	v := setup(t, false)
	v.e.Mail = fakeMail{}
	v.round(t)
	v.round(t)
	if l := setLine(t, v.fw.last(), "allow4"); strings.Contains(l, "198.51.100.0/24") {
		t.Fatalf("allowed without a mail port: %s", l)
	}
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.e.Detect(v.ctx)
	v.round(t)
	v.round(t)
	if l := setLine(t, v.fw.last(), "allow4"); !strings.Contains(l, "198.51.100.0/24") {
		t.Fatalf("not allowed with 25/tcp forwarded: %s", l)
	}
	if why, ok := detect.Protected("198.51.100.9", mustAllow(t, v)); !ok || why == "" {
		t.Fatal("a mail provider's address can still be banned")
	}
}

func mustAllow(t *testing.T, v *env) []string {
	_, allow, err := v.e.Allowed()
	if err != nil {
		t.Fatal(err)
	}
	return allow
}

// While mail providers are allowed, the rules never store a ban on them: the
// table isn't the only place a ban counts (the list, strikes, bad ranges).
func TestMailProviderNeverBanned(t *testing.T) {
	v := setup(t, false)
	v.e.Mail = fakeMail{}
	v.fw.nat = [][]byte{natJSON("10.9.0.2", 25)}
	v.e.Detect(v.ctx)
	v.round(t)
	v.ssh("198.51.100.9", 6)
	v.round(t)
	if b, _ := v.st.BanByNetwork("198.51.100.9/32"); b != nil && b.Active {
		t.Fatalf("a mail provider's server was banned: %+v", b)
	}
}

func (v *env) logins(ip string, n int) {
	for i := 0; i < n; i++ {
		v.src.queue = append(v.src.queue, event.Event{Time: v.now - int64(n-i)*10, Kind: event.Login, IP: ip, Detail: "Username or password incorrect.", Source: "pangolin"})
	}
}

// A ban that could be a mistake (someone who forgot a password) is reported at
// once, so the owner can lift it; obvious attacks wait for the daily summary.
func TestBanAlertMaybeMistake(t *testing.T) {
	v := setup(t, false)
	v.e.Owner = func(string) string { return "Example Cloud" }
	v.e.Hosting = func(string) bool { return true } // a bot sign: with none either way, failed logins go to review
	v.onStep(t, "203.0.113.9/32", 3)                // the next one lasts a day
	v.logins("203.0.113.9", 10)
	v.round(t)
	var found bool
	for _, m := range *v.sent {
		if strings.Contains(m.title, "203.0.113.9") {
			found = true
			if strings.Contains(m.title, "/32") {
				t.Errorf("a single address shown as a range: %q", m.title)
			}
			if !strings.Contains(m.text, "\nNetwork: Example Cloud.") {
				t.Errorf("no network owner in %q", m.text)
			}
		}
	}
	if !found {
		t.Fatalf("no message for a login ban: %+v", *v.sent)
	}
}

func TestNoBanAlertForAttacks(t *testing.T) {
	v := setup(t, false)
	v.ssh("203.0.113.10", 6)
	v.round(t)
	if b, _ := v.st.BanByNetwork("203.0.113.10/32"); b == nil || !b.Active {
		t.Fatal("not banned")
	}
	for _, m := range *v.sent {
		if strings.Contains(m.title, "203.0.113.10") {
			t.Fatalf("message for an SSH attack: %+v", *v.sent)
		}
	}
}

// The could-be-a-mistake alert says "address" for one address and "range" for a range.
func TestBanAlertWordsRange(t *testing.T) {
	v := setup(t, false)
	var texts []string
	v.e.Alerts.Channels = func() []alerts.Channel {
		return []alerts.Channel{{Name: "t", Send: func(ctx context.Context, title, text string, urgent bool) error {
			texts = append(texts, title+"\n"+text)
			return nil
		}}}
	}
	v.e.banAlert(v.ctx, &store.Ban{Network: "198.51.100.0/24", Reason: "r"})
	v.e.banAlert(v.ctx, &store.Ban{Network: "203.0.113.9/32", Reason: "r"})
	if len(texts) != 2 || !strings.Contains(texts[0], "If you know this range") || !strings.Contains(texts[1], "If you know this address") {
		t.Fatalf("%q", texts)
	}
}
