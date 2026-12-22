package triage

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"bouncer/readers"
)

var home5 = netip.MustParsePrefix("203.0.113.5/32")

// busy is a profile with something in every field.
func busy(p *Profiles) {
	for i, r := range []readers.Request{
		{Site: true, Answered: true, Status: 200, Host: "www.example.com", Path: "/", Proto: "HTTP/2.0", Scheme: "https", UA: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0"},
		{Site: true, Answered: true, Status: 200, Host: "www.example.com", Path: "/app.js", Proto: "HTTP/1.1", Scheme: "http", UA: "Mozilla/5.0"},
		{Site: true, Answered: true, Status: 200, Host: "media.example.com", Path: "/users/authenticatebyname", Login: "Jellyfin", UA: "jellyfin android"},
		{Site: true, Status: 404, Host: "www.example.com", Path: "/x", UA: "curl/8"},
		{Status: 404, Host: "192.0.2.1", Path: "/admin/index.html"},
	} {
		r.IP, r.Time = "203.0.113.5", 1000+int64(i)
		p.Saw(r)
	}
}

func flushed(t *testing.T, p *Profiles) []Saved {
	t.Helper()
	var out []Saved
	if err := p.Flush(func(s []Saved) error { out = s; return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

// A profile put back is the one that was saved, and goes on counting as if
// nothing happened.
func TestSavedProfileIsTheSame(t *testing.T) {
	p, q := New(), New()
	busy(p)
	saved := flushed(t, p)
	if len(saved) != 1 || saved[0].Network != home5 || saved[0].Last != 1004 {
		t.Fatalf("saved %+v", saved)
	}
	if err := q.Load(saved[0]); err != nil {
		t.Fatal(err)
	}
	same := func(when string) {
		t.Helper()
		a, b := p.Get(home5, 1100), q.Get(home5, 1100)
		a.stored, b.stored = nil, nil // only when to store a sign again
		if a.dirty, b.dirty = false, false; !reflect.DeepEqual(a, b) {
			t.Fatalf("%s:\n%+v\n%+v", when, a, b)
		}
	}
	same("put back")
	if g := q.Get(home5, 1100); g.Requests != 5 || g.Answered != 3 || g.Assets != 1 || g.Own != 4 || g.OwnH2 != 1 || g.OwnPlain != 1 || g.BrowserUA != 1 || g.FakeUA != 1 ||
		g.BotUA != 1 || g.NoUA != 1 || len(g.Logins) != 1 || len(g.Clients) != 1 || len(g.Strays) != 1 || g.First != 1000 || g.Last != 1004 {
		t.Fatalf("%+v", g)
	}
	busy(p)
	busy(q)
	same("after more requests")
	late := readers.Request{IP: "203.0.113.5", Site: true, Answered: true, Status: 200, Path: "/", Time: 1003 + Window} // counts start over, the login stays
	p.Saw(late)
	q.Saw(late)
	a, b := p.Get(home5, late.Time), q.Get(home5, late.Time)
	if a.Requests != 1 || b.Requests != 1 || len(a.Logins) != 0 || len(b.Logins) != 0 {
		t.Fatalf("a day later:\n%+v\n%+v", a, b)
	}
}

// Only what changed is saved again, and what couldn't be saved is tried again.
func TestFlushOnlyWhatChanged(t *testing.T) {
	p := New()
	busy(p)
	if err := p.Flush(func([]Saved) error { return errors.New("disk full") }); err == nil {
		t.Fatal("the error is lost")
	}
	if n := len(flushed(t, p)); n != 1 {
		t.Fatalf("%d saved after a failure", n)
	}
	if n := len(flushed(t, p)); n != 0 {
		t.Fatalf("%d saved again without a change", n)
	}
	p.Saw(readers.Request{IP: "203.0.113.6", Time: 1010})
	if s := flushed(t, p); len(s) != 1 || s[0].Network.String() != "203.0.113.6/32" {
		t.Fatalf("saved %+v", s)
	}
}

// A stored login put back after its profile changes nothing, not when the
// profile's day began either.
func TestRestoreAfterLoad(t *testing.T) {
	p, q := New(), New()
	busy(p)
	q.Load(flushed(t, p)[0])
	q.Restore(home5, "login:Jellyfin", 1002)
	q.Restore(home5, "client:Jellyfin app", 990)
	if a, b := p.Get(home5, 1100), q.Get(home5, 1100); a.First != b.First || a.Last != b.Last || !reflect.DeepEqual(a.Logins, b.Logins) || !reflect.DeepEqual(a.seen, b.seen) {
		t.Fatalf("\n%+v\n%+v", a, b)
	}
}

func TestLoadBrokenProfile(t *testing.T) {
	p := New()
	if err := p.Load(Saved{Network: home5, Last: 1000, Data: []byte("{")}); err == nil {
		t.Fatal("no error")
	}
	busy(p) // and nothing is broken by it
	if p.Get(home5, 1100).Requests != 5 {
		t.Fatal("not counted")
	}
}
