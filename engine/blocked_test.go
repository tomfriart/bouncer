package engine

import (
	"reflect"
	"strings"
	"testing"
)

// What country blocking stopped is kept per country when the table is written
// again, and counted live until then: never twice.
func TestBlockedTriesPerCountry(t *testing.T) {
	v := setup(t, false)
	v.e.Country = func(ip string) string {
		switch {
		case strings.HasPrefix(ip, "192.0.2."):
			return "US"
		case strings.HasPrefix(ip, "2001:db8:"):
			return "CN"
		}
		return "??"
	}
	v.e.Table.OnResetTries = v.e.SaveTries
	v.fw.json = `{"nftables": [{"set": {"name": "tried4", "elem": [{"elem": {"val": "192.0.2.7", "counter": {"packets": 3}}},
 {"elem": {"val": "192.0.2.8", "counter": {"packets": 2}}}, {"elem": {"val": "203.0.113.1", "counter": {"packets": 1}}}]}},
 {"set": {"name": "tried6", "elem": [{"elem": {"val": "2001:db8:5::", "counter": {"packets": 4}}}]}}]}`
	want := map[string]uint64{"US": 5, "CN": 4, "??": 1}
	if got, _, err := v.e.BlockedTries(0); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("live: %v %v", got, err)
	}
	v.round(t) // writes the table: the counts are kept, the new table starts at 0
	v.fw.json = ""
	if got, first, err := v.e.BlockedTries(0); err != nil || !reflect.DeepEqual(got, want) || first == 0 || first > v.now {
		t.Fatalf("after a write: %v from %d %v", got, first, err)
	}
	if got, _, _ := v.e.BlockedTries(v.now + 3600); len(got) != 0 {
		t.Fatalf("later than now: %v", got)
	}
}
