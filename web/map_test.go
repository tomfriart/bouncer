package web

import (
	"fmt"
	"reflect"
	"testing"

	"bouncer/services"
	"bouncer/store"
)

type mapStats struct {
	BanCountries []kv `json:"banCountries"`
	Blocked      struct {
		Countries []kv     `json:"countries"`
		Since     int64    `json:"since"`
		Mode      string   `json:"mode"`
		Chosen    []string `json:"chosen"`
		On        bool     `json:"on"`
		Open      []string `json:"open"`
	} `json:"blocked"`
}

// The map on Statistics: every country's bans and blocked tries in the period,
// which countries are blocked, and the ports open to every country.
func TestStatsMap(t *testing.T) {
	v := setup(t)
	var s mapStats
	v.get(t, "/api/v1/stats?days=7", &s)
	if s.Blocked.On || s.Blocked.Mode != "block" || s.Blocked.Since != 0 || s.Blocked.Countries == nil || s.Blocked.Chosen == nil || s.Blocked.Open == nil {
		t.Fatalf("nothing set: %+v", s.Blocked)
	}

	st, err := v.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	st.Countries, st.CountryMode = []string{"BE", "NL"}, "allow"
	if err := v.st.SaveSettings(st); err != nil {
		t.Fatal(err)
	}
	v.fw.nat = [][]byte{[]byte(`{"nftables":[{"rule":{"family":"ip","table":"nat","chain":"PREROUTING","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":25}},{"dnat":{"addr":"10.9.0.2"}}]}}]}`)}
	v.eng.Detect(t.Context())
	if err := v.st.SavePortPrefs(map[string]services.Pref{"25/tcp": {Lists: true, Answered: true}}); err != nil { // country blocks off
		t.Fatal(err)
	}
	n := now()
	many := map[string]uint64{"US": 9}
	for i := range 20 { // more than the 15 the other lists stop at
		many[fmt.Sprintf("%c%c", 'A'+i, 'Z')] = 1
	}
	v.st.AddBlocked(many, n)
	v.st.AddBlocked(map[string]uint64{"US": 5, "CN": 2}, n-3*86400)
	v.st.AddBlocked(map[string]uint64{"US": 100}, n-20*86400)

	v.get(t, "/api/v1/stats?days=7", &s)
	b := s.Blocked
	if !b.On || b.Mode != "allow" || !reflect.DeepEqual(b.Chosen, []string{"BE", "NL"}) {
		t.Errorf("which are blocked: %+v", b)
	}
	if len(b.Countries) != 22 || b.Countries[0].Key != "US" || b.Countries[0].Count != 14 || b.Countries[1].Key != "CN" || b.Countries[1].Count != 2 {
		t.Errorf("tries in 7 days: %+v", b.Countries)
	}
	if !reflect.DeepEqual(b.Open, []string{"25/tcp"}) {
		t.Errorf("open to every country: %v", b.Open)
	}
	if want := (n - 20*86400) / 3600 * 3600; b.Since != want {
		t.Errorf("counted since %d, want %d", b.Since, want)
	}
	v.get(t, "/api/v1/stats?hours=24", &s)
	if s.Blocked.Countries[0].Count != 9 {
		t.Errorf("tries in 24 hours: %+v", s.Blocked.Countries[0])
	}

	// off: no table, so nothing is blocked
	if w := v.do("POST", "/api/v1/power", `{"on": false}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	v.get(t, "/api/v1/stats?days=7", &s)
	if s.Blocked.On {
		t.Error("says countries are blocked while bouncer is off")
	}
}

// The map's list opens the bans of one country; "Unban all" takes the same filter.
func TestBansOfACountry(t *testing.T) {
	v := setup(t)
	for _, n := range []string{"203.0.113.1/32", "203.0.113.2/32"} {
		if err := v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Reason: "x", Created: now(), Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	var p struct {
		Total int `json:"total"`
	}
	for q, want := range map[string]int{"": 2, "&country=%3F%3F": 2, "&country=US": 0} { // no country database here: unknown
		v.get(t, "/api/v1/bans?offset=0"+q, &p)
		if p.Total != want {
			t.Errorf("%q: %d, want %d", q, p.Total, want)
		}
	}
	if w := v.do("GET", "/api/v1/bans?offset=0&country=usa", "", lan, nil); w.Code != 400 {
		t.Errorf("a wrong country: %d", w.Code)
	}
}
