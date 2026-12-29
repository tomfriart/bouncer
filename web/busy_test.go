package web

import (
	"context"
	"testing"
	"time"

	"bouncer/engine"
	"bouncer/store"
)

// heldRunner is a firewall whose writes wait until go on.
type heldRunner struct {
	*fakeRunner
	writing, goOn chan struct{}
}

func (r *heldRunner) Apply(script string) error {
	r.writing <- struct{}{}
	<-r.goOn
	return r.fakeRunner.Apply(script)
}

// Writing the table takes seconds with big blocklists. Meanwhile every screen
// shows, a service can be changed, and the change is there at once.
func TestPageDuringTableWrite(t *testing.T) {
	v := setupX(t, func(*store.Store, *engine.Engine) Extras { return Extras{} })
	slow := &heldRunner{v.fw, make(chan struct{}, 9), make(chan struct{})}
	v.eng.Table.R = slow
	written := make(chan error)
	go func() { written <- v.eng.Reconcile(context.Background()) }()
	<-slow.writing
	do := func(method, path, body string, want int) string {
		t.Helper()
		out := make(chan string, 1)
		go func() {
			w := v.do(method, path, body, "10.20.30.4:5000", nil)
			if w.Code != want {
				t.Errorf("%s %s: %d %s", method, path, w.Code, w.Body)
			}
			out <- w.Body.String()
		}()
		select {
		case s := <-out:
			return s
		case <-time.After(2 * time.Second):
			t.Errorf("%s %s waited for the firewall", method, path)
			return ""
		}
	}
	do("POST", "/api/v1/services", `{"name":"Game","ports":"27015/udp","country":true,"lists":true}`, 201)
	for _, p := range []string{"services", "modes", "off", "settings", "summary", "health", "bans", "allow", "logs", "address?network=203.0.113.5", "activity", "stats"} {
		do("GET", "/api/v1/"+p, "", 200)
	}
	var l struct{ Services []struct{ ID, Name string } }
	v.get(t, "/api/v1/services", &l)
	if len(l.Services) != 1 || l.Services[0].Name != "Game" {
		t.Errorf("services %+v", l)
	}
	do("PUT", "/api/v1/modes", `{"scope":"port:27015/udp","mode":"off"}`, 200)
	do("DELETE", "/api/v1/services?id="+l.Services[0].ID, "", 200)
	close(slow.goOn)
	if err := <-written; err != nil {
		t.Fatal(err)
	}
}
