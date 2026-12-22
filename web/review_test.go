package web

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"bouncer/event"
	"bouncer/store"
)

func TestReviewAPI(t *testing.T) {
	v := setup(t)
	ids, _ := v.st.AddEvents("traefik", "1", []event.Event{{Time: now() - 30, Kind: event.NoHost, IP: "203.0.113.5", Detail: "old.example.org", Source: "traefik",
		Raw: `{"RequestHost":"old.example.org","RequestPath":"/x?y=1","DownstreamStatus":404,"RequestProtocol":"HTTP/2.0","request_User-Agent":"Mozilla/5.0 (iPhone)"}`}})
	_ = ids
	evs, _ := v.st.Events(store.EventQuery{Network: "203.0.113.5"})
	signs := `{"verdict":"unsure","why":"no clear sign either way","personSigns":[],"botSigns":["never HTTP/2"]}`
	for _, n := range []string{"203.0.113.5/32", "203.0.113.6/32"} {
		v.st.AddReview(store.Review{Network: n, Created: now() - 20, Rule: "nohost", Reason: "2 requests for sites this server doesn't have within 60 minutes", Why: "no clear sign either way", Signs: signs, Evidence: []int64{evs[0].ID}})
	}
	var got struct {
		Mode string `json:"mode"`
		Open []struct {
			Network  string          `json:"network"`
			Signs    json.RawMessage `json:"signs"`
			Requests []struct {
				Host, Path, UA string
				Status         int
			} `json:"requests"`
		} `json:"open"`
	}
	v.get(t, "/api/v1/review", &got)
	if got.Mode != "on" || len(got.Open) != 2 || len(got.Open[0].Requests) != 1 || got.Open[0].Requests[0].Path != "/x" ||
		got.Open[0].Requests[0].Status != 404 || got.Open[0].Requests[0].UA != "Mozilla/5.0 (iPhone)" || string(got.Open[0].Signs) == "" {
		t.Fatalf("review %+v", got)
	}
	if w := v.do("POST", "/api/v1/review", `{"network":"203.0.113.5/32","decision":"person"}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if _, ok := v.st.Marked("203.0.113.5/32", now()); !ok || v.st.Reviewing("203.0.113.5/32") {
		t.Fatal("not marked, or still open")
	}
	if w := v.do("POST", "/api/v1/review", `{"network":"203.0.113.6/32","decision":"ban"}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || !b.Active || b.Rule != "nohost" {
		t.Fatalf("ban %+v", b)
	}
	if w := v.do("POST", "/api/v1/review", `{"network":"203.0.113.6/32","decision":"ban"}`, lan, nil); w.Code != 404 {
		t.Fatalf("decided twice: %d", w.Code)
	}
	if w := v.do("POST", "/api/v1/review", `{"network":"203.0.113.7/32","decision":"maybe"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad decision: %d", w.Code)
	}
	// a wrong ban: unbanned, marked, counted for its rule
	if w := v.do("POST", "/api/v1/bans/wrong", `{"network":"203.0.113.6/32"}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if b, _ := v.st.BanByNetwork("203.0.113.6/32"); b == nil || b.Active {
		t.Fatalf("still banned %+v", b)
	}
	var page struct {
		People    []store.Person `json:"people"`
		WrongBans map[string]int `json:"wrongBans"`
	}
	v.get(t, "/api/v1/review", &page)
	if len(page.People) != 2 || page.WrongBans["nohost"] != 1 {
		t.Fatalf("page %+v", page)
	}
	if w := v.do("DELETE", "/api/v1/people?network=203.0.113.5/32", "", lan, nil); w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	if _, ok := v.st.Marked("203.0.113.5/32", now()); ok {
		t.Fatal("still marked")
	}
	if w := v.do("PUT", "/api/v1/settings", `{"triage":"sometimes"}`, lan, nil); w.Code != 400 {
		t.Fatalf("bad position: %d", w.Code)
	}
	if w := v.do("PUT", "/api/v1/settings", `{"triage":"on"}`, lan, nil); w.Code != 200 {
		t.Fatalf("on: %d %s", w.Code, w.Body)
	}
}

func TestStrayRuleCanBeOff(t *testing.T) {
	v := setup(t)
	if w := v.do("PUT", "/api/v1/settings", `{"rulesOff":["stray"]}`, lan, nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// A review says which bans the address had so far, and which one "ban" gives.
func TestReviewSaysSoFar(t *testing.T) {
	v := setup(t)
	s, _ := v.st.Settings()
	s.Escalate = false // on certain evidence: for good
	v.st.SaveSettings(s)
	end := now() - 10
	v.st.PutUnsure(&store.Ban{Network: "203.0.113.5/32", Source: "rule", Rule: "nohost", Created: end - 600, Expires: &end, Active: true, Step: 3}, true)
	v.st.Unban("203.0.113.5/32", end)
	for i, rv := range []store.Review{{Network: "203.0.113.5/32", Rule: "nohost"}, {Network: "203.0.113.6/32", Rule: "nohost"}, {Network: "203.0.113.7/32", Rule: "probe"}} {
		rv.Created, rv.Reason = now()-20+int64(i), "r"
		v.st.AddReview(rv)
	}
	type card struct {
		Network     string
		SoFar       []int
		NextMinutes *int
	}
	var old struct{ Open []card }
	v.get(t, "/api/v1/review", &old)
	var paged struct{ Items []card }
	v.get(t, "/api/v1/review?offset=0", &paged)
	for _, got := range [][]card{old.Open, paged.Items} {
		if len(got) != 3 {
			t.Fatalf("%+v", got)
		}
		slices.SortFunc(got, func(a, b card) int { return strings.Compare(a.Network, b.Network) })
		for i, want := range []struct {
			soFar []int
			next  int
		}{{[]int{1, 5, 10}, 1440}, {[]int{}, 1440}, {[]int{}, 0}} {
			if c := got[i]; c.SoFar == nil || !slices.Equal(c.SoFar, want.soFar) || c.NextMinutes == nil || *c.NextMinutes != want.next {
				t.Errorf("%s: %+v, want %+v", c.Network, c, want)
			}
		}
	}
}
