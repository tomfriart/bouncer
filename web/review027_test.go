package web

import (
	"strings"
	"testing"

	"bouncer/store"
)

// "Ban the whole /24 (or /48)" on a new ban bans the range, not the address.
func TestAddBanWiden(t *testing.T) {
	v := setup(t)
	for in, want := range map[string]string{"203.0.113.5": "203.0.113.0/24", "2001:db8::5": "2001:db8::/48", "198.51.100.0/24": "198.51.100.0/24"} {
		if w := v.do("POST", "/api/v1/bans", `{"network":"`+in+`","widen":true}`, lan, nil); w.Code != 201 || !strings.Contains(w.Body.String(), `"network":"`+want+`"`) {
			t.Errorf("%s: %d %s", in, w.Code, w.Body.String())
		}
		if b, _ := v.st.BanByNetwork(want); b == nil || !b.Active {
			t.Errorf("%s not banned", want)
		}
	}
	if b, _ := v.st.BanByNetwork("203.0.113.5/32"); b != nil {
		t.Errorf("the address got its own ban: %+v", b)
	}
}

// A ban that ran out is "ended", not "pardoned"; one lifted before its end is pardoned.
func TestEndedNotPardoned(t *testing.T) {
	v := setup(t)
	t0 := now() - 3600
	end := t0 + 600
	ran := &store.Ban{Network: "203.0.113.7/32", Source: "rule", Rule: "probe", Reason: "probe", Created: t0, Expires: &end, Active: true}
	early := &store.Ban{Network: "203.0.113.8/32", Source: "rule", Rule: "probe", Reason: "probe", Created: t0, Expires: &end, Active: true}
	good := &store.Ban{Network: "203.0.113.9/32", Source: "manual", Reason: "by hand", Created: t0, Active: true}
	for _, b := range []*store.Ban{ran, early, good} {
		if err := v.st.PutBan(b); err != nil {
			t.Fatal(err)
		}
	}
	v.st.Unban("203.0.113.7/32", end+30) // the engine lets it expire
	v.st.Unban("203.0.113.8/32", t0+60)  // lifted by hand
	v.st.Unban("203.0.113.9/32", t0+60)  // a ban for good, lifted
	var p struct {
		Total int `json:"total"`
		Items []struct {
			Network string `json:"network"`
		} `json:"items"`
	}
	nets := func() string {
		var s []string
		for _, it := range p.Items {
			s = append(s, it.Network)
		}
		return strings.Join(s, ",")
	}
	v.get(t, "/api/v1/bans?limit=25&state=ended&offset=0", &p)
	if nets() != "203.0.113.7/32" {
		t.Errorf("ended: %s", nets())
	}
	v.get(t, "/api/v1/bans?limit=25&state=pardoned&offset=0", &p)
	if got := nets(); !strings.Contains(got, "203.0.113.8/32") || !strings.Contains(got, "203.0.113.9/32") || strings.Contains(got, "203.0.113.7/32") {
		t.Errorf("pardoned: %s", got)
	}
}
