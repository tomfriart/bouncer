package engine

import (
	"fmt"
	"testing"

	"bouncer/firewall"
	"bouncer/store"
)

func banSetJSON(packets int) string {
	return fmt.Sprintf(`{"nftables": [{"set": {"family": "inet", "name": "ban4", "table": "bouncer", "elem": [{"elem": {"val": {"range": ["203.0.113.5", "203.0.113.6"]}, "counter": {"packets": %d}}}]}}]}`, packets)
}

// Each ban keeps what it blocked: the packets and when last, across table
// rewrites (which restart the kernel's counters) and restarts.
func TestBanHits(t *testing.T) {
	v := setup(t, false)
	for _, n := range []string{"203.0.113.5/32", "203.0.113.6/32"} {
		v.st.PutBan(&store.Ban{Network: n, Source: "rule", Rule: "probe", Created: v.now, Active: true, Strikes: 1})
	}
	v.fw.json = banSetJSON(4)
	v.e.ReadBanHits()
	if h := v.e.BanHit("203.0.113.5/32"); h.Packets != 4 || h.Last != v.now {
		t.Fatalf("hit %+v", h)
	}
	v.now += 60
	v.e.ReadBanHits() // nothing new
	if h := v.e.BanHit("203.0.113.6/32"); h.Packets != 4 || h.Last != v.now-60 {
		t.Fatalf("no change: %+v", h)
	}
	v.fw.json = banSetJSON(10)
	v.e.ReadBanHits()
	hits, _ := firewall.ParseBanHits([]byte(banSetJSON(12)))
	v.e.SaveBanHits(hits) // the table is about to be rewritten: its counters restart
	v.fw.json = banSetJSON(1)
	v.e.ReadBanHits()
	if h := v.e.BanHit("203.0.113.5/32"); h.Packets != 13 || h.Last != v.now {
		t.Fatalf("after a rewrite %+v", h)
	}
	if n := v.e.BlockingSince(v.now - 10); n != 2 {
		t.Fatalf("blocking %d", n)
	}
	v.e.FlushBanHits()
	e2 := &Engine{St: v.st, Now: v.e.Now}
	if h := e2.BanHit("203.0.113.5/32"); h.Packets != 13 {
		t.Fatalf("after a restart %+v", h)
	}
	if h := e2.BanHit("192.0.2.1/32"); h.Packets != 0 {
		t.Fatalf("unknown %+v", h)
	}
}
