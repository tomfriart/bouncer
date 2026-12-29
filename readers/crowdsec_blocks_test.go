package readers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

var csAt = time.Date(2026, 12, 29, 22, 0, 0, 0, time.UTC)

func TestCrowdSecBlocks(t *testing.T) {
	c, _ := crowdsecDB(t)
	own, err := c.Blocks(context.Background(), csAt, false)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]CrowdSecBlock{}
	for _, b := range own {
		if _, ok := by[b.Network]; ok || b.List {
			t.Errorf("twice, or from a list: %+v", b)
		}
		by[b.Network] = b
	}
	if len(own) != 8 || own[0].Network != "198.51.100.0/24" || by["203.0.113.40"].Network != "" { // .40 is simulated
		t.Errorf("%+v", own)
	}
	if b := by["203.0.113.10"]; b.Type != "captcha" || len(b.ids) != 3 || b.Until != time.Date(2026, 12, 30, 1, 23, 7, 0, time.UTC).Unix() {
		t.Errorf("%+v", b)
	}
	all, err := c.Blocks(context.Background(), csAt, true)
	if err != nil || len(all) != 10 || !slices.ContainsFunc(all, func(b CrowdSecBlock) bool { return b.Network == "192.0.2.1" && b.List }) {
		t.Errorf("with the lists: %d %v", len(all), err)
	}
}

func TestCrowdSecLift(t *testing.T) {
	c, _ := crowdsecDB(t)
	ctx := context.Background()
	if _, err := c.Lift(ctx, "203.0.113.10", csAt); !errors.Is(err, ErrNoLogin) {
		t.Errorf("without a login: %v", err)
	}
	var gone []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/watchers/login" {
			var in struct{ MachineID, Password string }
			m := map[string]any{}
			json.NewDecoder(r.Body).Decode(&m)
			in.MachineID, in.Password = fmt.Sprint(m["machine_id"]), fmt.Sprint(m["password"])
			if in.MachineID != "bouncer" || in.Password != "right" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"code":200,"token":"tok"}`)
			return
		}
		if r.Method != "DELETE" || r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			return
		}
		gone = append(gone, r.URL.Path)
		if len(gone) == 2 {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"message":"decision with id '4' doesn't exist: unable to delete"}`)
			return
		}
		fmt.Fprint(w, `{"nbDeleted":"1"}`)
	}))
	defer srv.Close()
	c.API, c.Login, c.Password = srv.URL+"/", "bouncer", "wrong"
	if _, err := c.Lift(ctx, "203.0.113.10", csAt); err == nil || !strings.Contains(err.Error(), "refused bouncer's login") || strings.Contains(err.Error(), "wrong") {
		t.Errorf("wrong password: %v", err)
	}
	c.Password = "right"
	if ok, err := c.Lift(ctx, "203.0.113.10/32", csAt); !ok || err != nil || len(gone) != 3 {
		t.Errorf("lift: %v %v %v", ok, err, gone)
	}
	gone = nil
	if ok, err := c.Lift(ctx, "198.51.100.7", csAt); ok || err != nil || len(gone) != 0 { // only its range is: that takes strangers along
		t.Errorf("an address in a blocked range: %v %v %v", ok, err, gone)
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	defer other.Close()
	c.API = other.URL
	if _, err := c.Lift(ctx, "203.0.113.10", csAt); err == nil || !strings.Contains(err.Error(), "isn't CrowdSec's API") {
		t.Errorf("another program on that port: %v", err)
	}
	c.API = srv.URL
	srv.Close()
	if _, err := c.Lift(ctx, "203.0.113.10", csAt); err == nil || !strings.Contains(err.Error(), "can't reach CrowdSec's API") {
		t.Errorf("no API: %v", err)
	}
}

// Lifting ends a block somewhere in the current second: it is over at once.
func TestCrowdSecLiftedAtOnce(t *testing.T) {
	c, exec := crowdsecDB(t)
	exec(`UPDATE decisions SET until='2026-12-29 22:00:00.734+00:00' WHERE value='203.0.113.10'`)
	bs, err := c.Blocks(context.Background(), csAt, true)
	if err != nil || slices.ContainsFunc(bs, func(b CrowdSecBlock) bool { return b.Network == "203.0.113.10" }) {
		t.Errorf("still blocked: %v", err)
	}
	if n, err := c.Now(csAt); err != nil || slices.Contains(n.Blocked, "203.0.113.10") {
		t.Errorf("still counted: %v", err)
	}
}
