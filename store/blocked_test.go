package store

import (
	"path/filepath"
	"reflect"
	"testing"
)

func TestBlockedPerCountry(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "b.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const day = 86400
	at := int64(20000 * day)
	add := func(at int64, n map[string]uint64) {
		t.Helper()
		if err := st.AddBlocked(n, at); err != nil {
			t.Fatal(err)
		}
	}
	want := func(since int64, n map[string]uint64, first int64) {
		t.Helper()
		got, f, err := st.Blocked(since)
		if err != nil || !reflect.DeepEqual(got, n) || f != first {
			t.Fatalf("since %d: %v from %d %v, want %v from %d", since, got, f, err, n, first)
		}
	}
	want(0, map[string]uint64{}, 0)
	add(at+100, map[string]uint64{"US": 3, "CN": 1})
	add(at+200, map[string]uint64{"US": 2}) // the same hour
	add(at+5*3600, map[string]uint64{"US": 10})
	add(at+3*day, map[string]uint64{"??": 7})
	want(0, map[string]uint64{"US": 15, "CN": 1, "??": 7}, at)
	want(at+2*3600, map[string]uint64{"US": 10, "??": 7}, at)

	// hours of long ago become days; the numbers stay
	if err := st.FoldBlocked(at + 2*day); err != nil {
		t.Fatal(err)
	}
	want(0, map[string]uint64{"US": 15, "CN": 1, "??": 7}, at)
	var rows int
	if err := st.DB().QueryRow(`SELECT count(*) FROM blocked`).Scan(&rows); err != nil || rows != 3 {
		t.Fatalf("%d rows, want US, CN and ??: %v", rows, err)
	}
	if err := st.FoldBlocked(at + 2*day); err != nil { // again: nothing doubles
		t.Fatal(err)
	}
	want(0, map[string]uint64{"US": 15, "CN": 1, "??": 7}, at)
}
