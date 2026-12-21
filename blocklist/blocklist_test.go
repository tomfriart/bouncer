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

	"bouncer/detect"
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
	l := mustLists(st)[6]
	if l.Entries != 2 || l.Updated != 1000 || l.Error != "" {
		t.Fatalf("list %+v", l)
	}
	ls, total, _ := m.Lists(nil)
	if total != 2 || len(ls) != 1 || ls[0].ID != l.ID || strs(ls[0].V4) != "192.0.2.9/32 203.0.113.0/24" {
		t.Fatalf("lists %+v total %d", ls, total)
	}
}

func TestListsSkipProtected(t *testing.T) {
	body := "203.0.113.0/24\n10.0.0.0/8\n0.0.0.0/0\n198.51.100.7\n192.0.2.9\n"
	m, _, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	ls, _, _ := m.Lists(pp("198.51.100.0/24"))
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
	st.SetBlocklistOn(mustLists(st)[6].ID, false)
	if ls, total, _ := m.Lists(nil); len(ls) != 0 || total != 0 {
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
	l := mustLists(st)[6]
	if l.Error == "" || l.Updated != 1000 || l.Tried != 2000 || l.Entries != 1 {
		t.Fatalf("list %+v", l)
	}
	if ls, _, _ := m.Lists(nil); len(ls) != 1 || strs(ls[0].V4) != "203.0.113.0/24" {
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
	if d, _ := st.BlocklistData(mustLists(st)[6].ID); !strings.Contains(d, "203.0.113.0/24") {
		t.Fatalf("fetched again within a day: %q", d)
	}
}

func TestOversizedListRefused(t *testing.T) {
	body := "203.0.113.0/24\n32.0.0.0/30\n"
	m, st, _ := setup(t, &body)
	m.MaxBytes = 20
	m.Refresh(context.Background(), true)
	if l := mustLists(st)[6]; l.Error == "" || l.Entries != 0 {
		t.Fatalf("list %+v", l)
	}
}

var _ = firewall.List{}
var _ = time.Second
var _ = netip.Prefix{}

// A store that can't be read is an error, not "no lists": the table would lose them.
func TestListsStoreError(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	st.Close()
	if _, _, err := m.Lists(nil); err == nil {
		t.Fatal("no error")
	}
}

// A list is parsed again only when a new copy came in or the allowlist changed.
func TestListsCached(t *testing.T) {
	body := "203.0.113.0/24\n"
	m, st, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	ls, _, _ := m.Lists(nil)
	if strs(ls[0].V4) != "203.0.113.0/24" {
		t.Fatalf("got %s", strs(ls[0].V4))
	}
	// the stored copy changes behind bouncer's back, same fetch time: cached
	st.DB().Exec(`UPDATE blocklists SET data='198.51.100.0/24' WHERE updated>0`)
	if ls, _, _ := m.Lists(nil); strs(ls[0].V4) != "203.0.113.0/24" {
		t.Fatalf("parsed again: %s", strs(ls[0].V4))
	}
	// another allowlist: parsed again
	if ls, _, _ := m.Lists(pp("192.0.2.1/32")); strs(ls[0].V4) != "198.51.100.0/24" {
		t.Fatalf("stale after an allowlist change: %s", strs(ls[0].V4))
	}
	// a new copy: parsed again
	body = "192.0.2.0/24\n"
	m.Now = func() int64 { return 5000 }
	m.Refresh(context.Background(), true)
	if ls, _, _ := m.Lists(pp("192.0.2.1/32")); strs(ls[0].V4) != "" {
		t.Fatalf("protected entry kept or stale copy: %s", strs(ls[0].V4))
	}
}

func pp(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestOverlapsAny(t *testing.T) {
	prot := detect.NewPrefixSet(pp("192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32", "203.0.113.128/25"))
	for s, want := range map[string]bool{
		"192.0.2.9/32": true, "192.0.0.0/16": true, "198.51.100.0/24": true, "198.51.100.8/32": false,
		"203.0.113.0/25": false, "203.0.113.0/24": true, "203.0.113.200/32": true, "2001:db8:1::/48": true,
		"2001:db9::/32": false, "0.0.0.0/0": true, "10.0.0.1/32": false,
	} {
		if got := prot.Overlaps(netip.MustParsePrefix(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

// PROTECT and the page's protected entries count without being passed in.
func TestListsSkipEnvProtect(t *testing.T) {
	body := "203.0.113.0/24\n192.0.2.0/24\n"
	m, _, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	detect.SetProtected([]string{"203.0.113.50"})
	t.Cleanup(func() { detect.SetProtected(nil) })
	if ls, _, _ := m.Lists(nil); strs(ls[0].V4) != "192.0.2.0/24" {
		t.Fatalf("got %s", strs(ls[0].V4))
	}
}

// A mapped IPv6 line must not stop bouncer: it is left out.
func TestListsMappedLine(t *testing.T) {
	body := "::ffff:0:0/96\n::ffff:1.2.3.0/120\n203.0.113.0/24\n"
	m, _, _ := setup(t, &body)
	m.Refresh(context.Background(), true)
	ls, _, err := m.Lists(nil)
	if err != nil || strs(ls[0].V4) != "203.0.113.0/24" || len(ls[0].V6) != 0 {
		t.Fatalf("%v %+v", err, ls)
	}
}

// A failed fetch doesn't show the list's address: it may carry a key.
func TestFetchErrorHidesURL(t *testing.T) {
	body := ""
	m, _, _ := setup(t, &body)
	_, err := m.fetch(context.Background(), "http://127.0.0.1:1/list.txt?key=s3cr3t")
	if err == nil || strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "list.txt") {
		t.Fatalf("err %v", err)
	}
}
