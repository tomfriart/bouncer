package web

import (
	"fmt"
	"testing"

	"bouncer/detect"
	"bouncer/event"
	"bouncer/store"
)

func TestAddressPage(t *testing.T) {
	v := setup(t)
	var evs []event.Event
	for i := 0; i < 300; i++ {
		evs = append(evs, event.Event{Time: now() - int64(300-i), Kind: event.Probe, IP: "203.0.113.40", Detail: fmt.Sprintf("/p%d", i), Source: "traefik"})
	}
	if _, err := v.st.AddEvents("traefik", "", evs); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"203.0.113.40/32", "203.0.113.41/32"} {
		if err := v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Reason: "1 probe", Created: now(), Active: true}); err != nil {
			t.Fatal(err)
		}
	}
	var a struct {
		Network string
		Case    *store.Case
		History []store.CaseEvent
		Ban     *store.Ban
		Events  pageResp[detect.Stored]
		Range   struct {
			Network      string
			Banned, Need int
		}
		Never struct{ Listed bool }
	}
	v.get(t, "/api/v1/address?network=203.0.113.40&limit=25&offset=25", &a)
	if a.Network != "203.0.113.40/32" || a.Case == nil || a.Case.State != "banned" || len(a.History) == 0 || a.Ban == nil {
		t.Fatalf("address %+v", a)
	}
	if a.Events.Total != 300 || len(a.Events.Items) != 25 || a.Events.Items[0].Detail != "/p274" {
		t.Errorf("events %d %d %+v", a.Events.Total, len(a.Events.Items), a.Events.Items[0])
	}
	if a.Range.Network != "203.0.113.0/24" || a.Range.Banned != 2 || a.Range.Need != 5 {
		t.Errorf("range %+v", a.Range)
	}
	if w := v.do("GET", "/api/v1/address?network=nonsense", "", lan, nil); w.Code != 400 {
		t.Errorf("nonsense: %d", w.Code)
	}
}
