package blocklist

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bouncer/firewall"

	"bouncer/store"
)

func strs(ps []netip.Prefix) string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return strings.Join(s, " ")
}

func TestParse(t *testing.T) {
	in := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
{"type":"metadata","timestamp":1796916404,"size":107180,"records":1757}
# a comment 9.9.9.9
; another
203.0.113.7
198.51.100.0/24 ; SBL123
not an address
2001:db8::1
`
	got, err := Parse(strings.NewReader(in), 100)
	if err != nil || strs(got) != "1.10.16.0/20 2001:678:254::/48 203.0.113.7/32 198.51.100.0/24 2001:db8::1/128" {
		t.Fatalf("got %s %v", strs(got), err)
	}
	if _, err := Parse(strings.NewReader("1.1.1.1\n2.2.2.2\n3.3.3.3\n"), 2); err == nil {
		t.Fatal("no error past the limit")
	}
}

func TestCompact(t *testing.T) {
	ps := []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.1/32"), netip.MustParsePrefix("198.51.100.1/32")}
	if got := strs(Compact(ps)); got != "192.0.2.0/24 198.51.100.1/32" {
		t.Fatalf("got %s", got)
	}
}

func setup(t *testing.T, body *string) (*Manager, *store.Store, *int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *body == "" {
			http.Error(w, "down", 503)
			return
		}
		w.Write([]byte(*body))
	}))
	t.Cleanup(srv.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	for _, b := range mustLists(st) {
		st.SetBlocklistOn(b.ID, false) // the built-in lists would fetch the internet
	}
	st.AddBlocklist("test", srv.URL+"/list.txt")
	changed := 0
	m := &Manager{St: st, Client: srv.Client(), Now: func() int64 { return 1000 }, OnChange: func() { changed++ },
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return m, st, &changed
}

func mustLists(st *store.Store) []store.Blocklist {
	ls, _ := st.Blocklists()
	return ls
}

func TestRefreshStoresAndNotifies(t *testing.T) {
	body := "203.0.113.0/24\n192.0.2.9\n"
	m, st, changed := setup(t, &body)
	if err := m.Refresh(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if *changed != 1 {
		t.Fatalf("OnChange called %d times", *changed)
	}
	l := mustLists(st)[3]
	if l.Entries != 2 || l.Updated != 1000 || l.Error != "" {
		t.Fatalf("list %+v", l)
	}
	ls, total := m.Lists([]string{})
	if total != 2 || len(ls) != 1 || ls[0].ID != l.ID || strs(ls[0].V4) != "192.0.2.9/32 203.0.113.0/24" {
		t.Fatalf("lists %+v total %d", ls, total)
	}
}

func TestListsSkipProtected(t *testing.T) {
	body := "203.0.113.0/24\n10.0.0.0/8\n0.0.0.0/0\n198.51.100.7\n192.0.2.9\n"
	m, _, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	ls, _ := m.Lists([]string{"198.51.100.0/24"})
	got := strs(ls[0].V4)
	for _, never := range []string{"10.0.0.0/8", "0.0.0.0/0", "198.51.100.7"} {
		if strings.Contains(got, never) {
			t.Fatalf("%s is protected but in %s", never, got)
		}
	}
	if got != "192.0.2.9/32 203.0.113.0/24" {
		t.Fatalf("got %s", got)
	}
}

func TestListsOnlySwitchedOn(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	st.SetBlocklistOn(mustLists(st)[3].ID, false)
	if ls, total := m.Lists(nil); len(ls) != 0 || total != 0 {
		t.Fatalf("switched-off list used: %+v", ls)
	}
}

func TestFailedFetchKeepsLastCopy(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	body = ""
	m.Now = func() int64 { return 2000 }
	m.Refresh(context.Background(), true)
	l := mustLists(st)[3]
	if l.Error == "" || l.Updated != 1000 || l.Tried != 2000 || l.Entries != 1 {
		t.Fatalf("list %+v", l)
	}
	if ls, _ := m.Lists(nil); len(ls) != 1 || strs(ls[0].V4) != "203.0.113.0/24" {
		t.Fatalf("last good copy not used: %+v", ls)
	}
}

func TestRefreshSkipsFreshLists(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), false)
	body = "192.0.2.0/24\n"
	m.Now = func() int64 { return 1000 + 3600 }
	m.Refresh(context.Background(), false)
	if d, _ := st.BlocklistData(mustLists(st)[3].ID); !strings.Contains(d, "203.0.113.0/24") {
		t.Fatalf("fetched again within a day: %q", d)
	}
}

func TestOversizedListRefused(t *testing.T) {
	body := "203.0.113.0/24\n32.0.0.0/30\n"
	m, st, _ := setup(t, &body)
	m.MaxBytes = 20
	m.Refresh(context.Background(), true)
	if l := mustLists(st)[3]; l.Error == "" || l.Entries != 0 {
		t.Fatalf("list %+v", l)
	}
}

var _ = firewall.List{}
var _ = time.Second
var _ = netip.Prefix{}
