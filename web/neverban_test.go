package web

import (
	"encoding/json"
	"strconv"
	"testing"

	"bouncer/modes"
)

func TestNeverBanAPI(t *testing.T) {
	v := setup(t)
	v.st.SetAllow("198.51.100.200", "my other server", true)
	v.st.MarkPerson("192.0.2.33/32", "you marked it as a person", now()+86400)
	var out struct {
		Entries []struct {
			Entry, Kind, Note string
		} `json:"entries"`
	}
	v.get(t, "/api/v1/neverban", &out)
	kinds := map[string]string{}
	for _, e := range out.Entries {
		kinds[e.Entry] = e.Kind
	}
	for entry, want := range map[string]string{"198.51.100.200": "allowed", "192.0.2.33/32": "person", "home.example.net": "home"} {
		if kinds[entry] != want {
			t.Errorf("%s: %q, want %q (%+v)", entry, kinds[entry], want, out.Entries)
		}
	}
	var one struct {
		Listed    bool
		Kind, Why string
	}
	v.get(t, "/api/v1/neverban?network=192.0.2.77", &one)
	if !one.Listed || one.Kind != "home" {
		t.Errorf("home check %+v", one)
	}
	v.get(t, "/api/v1/neverban?network=203.0.113.9", &one)
	if one.Listed {
		t.Errorf("unlisted check %+v", one)
	}
	if w := v.do("GET", "/api/v1/neverban?network=nonsense", "", lan, nil); w.Code != 400 {
		t.Errorf("bad network: %d", w.Code)
	}
}

func TestModesAPI(t *testing.T) {
	v := setup(t)
	put := func(scope, mode string) int {
		b, _ := json.Marshal(map[string]string{"scope": scope, "mode": mode})
		return v.do("PUT", "/api/v1/modes", string(b), lan, nil).Code
	}
	if c := put("rule:ssh", modes.Watch); c != 200 {
		t.Fatalf("rule watch: %d", c)
	}
	if c := put("port:443/tcp", modes.Watch); c != 200 {
		t.Fatalf("port watch: %d", c)
	}
	if c := put("port:443/tcp", modes.Off); c != 200 || v.st.Mode("port:443/tcp") != modes.Off {
		t.Errorf("port off: %d", c)
	}
	if c := put("rule:nope", modes.Watch); c != 400 {
		t.Errorf("bad rule: %d", c)
	}
	if c := put(modes.All, modes.Enforce); c != 200 {
		t.Fatalf("all enforce: %d", c)
	}
	if c := put(modes.All, modes.Off); c != 200 || !v.eng.Off() {
		t.Fatalf("all off: %d %v", c, v.eng.Off())
	}
	if c := put(modes.All, modes.Watch); c != 200 || v.eng.Off() || v.st.Mode(modes.All) != modes.Watch {
		t.Fatalf("all watch after off: %d %q", c, v.st.Mode(modes.All))
	}
	var out struct {
		All   struct{ Mode string }
		Rules map[string]string
		Ports map[string]struct{ Mode string }
	}
	v.get(t, "/api/v1/modes", &out)
	if out.All.Mode != modes.Watch || out.Rules["ssh"] != modes.Watch || out.Rules["web"] != modes.Enforce || out.Ports["443/tcp"].Mode != modes.Off {
		t.Errorf("modes %+v", out)
	}
	// The old settings answer the same, and keep the rule in Watch.
	var st struct {
		DryRun     bool     `json:"dryRun"`
		RulesWatch []string `json:"rulesWatch"`
	}
	v.get(t, "/api/v1/settings", &st)
	if !st.DryRun || len(st.RulesWatch) != 1 || st.RulesWatch[0] != "ssh" {
		t.Errorf("settings %+v", st)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"rulesWatch":["nope"]}`, lan, nil); w.Code != 400 {
		t.Errorf("bad rulesWatch: %d %s", w.Code, w.Body)
	}
	// The old page turns a rule in Watch off: off wins.
	if w := v.do("PUT", "/api/v1/settings", `{"rulesOff":["ssh"],"rulesWatch":["ssh"]}`, lan, nil); w.Code != 200 || v.st.Mode("rule:ssh") != modes.Off {
		t.Errorf("a rule both off and in watch: %d %q", w.Code, v.st.Mode("rule:ssh"))
	}
}

// An allowed address can be given an end; the never-ban list shows it.
func TestAllowWithEnd(t *testing.T) {
	v := setup(t)
	end := now() + 86400
	if w := v.do("POST", "/api/v1/allow", `{"network":"203.0.113.9","note":"a day","expires":`+strconv.FormatInt(end, 10)+`}`, lan, nil); w.Code != 201 {
		t.Fatalf("add: %d %s", w.Code, w.Body)
	}
	if w := v.do("POST", "/api/v1/allow", `{"network":"203.0.113.10","expires":`+strconv.FormatInt(now()-5, 10)+`}`, lan, nil); w.Code != 400 {
		t.Fatalf("past end: %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/allow", `{"network":"friend.example.org","expires":`+strconv.FormatInt(end, 10)+`}`, lan, nil); w.Code != 400 {
		t.Fatalf("host name with an end: %d", w.Code)
	}
	var out struct {
		Entries []struct {
			Entry, Kind string
			Until       int64
		} `json:"entries"`
	}
	v.get(t, "/api/v1/neverban", &out)
	var found bool
	for _, e := range out.Entries {
		if e.Entry == "203.0.113.9/32" && e.Kind == "allowed" {
			found = true
			if e.Until != end {
				t.Errorf("until %d, want %d", e.Until, end)
			}
		}
	}
	if !found {
		t.Fatalf("not listed: %+v", out.Entries)
	}
	var al struct {
		List []struct {
			Network string
			Until   int64
		}
	}
	v.get(t, "/api/v1/allow", &al)
	for _, e := range al.List {
		if e.Network == "203.0.113.9/32" && e.Until != end {
			t.Errorf("allow until %+v", e)
		}
	}
}
