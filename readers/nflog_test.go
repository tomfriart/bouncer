package readers

import (
	"testing"
	"time"

	"bouncer/event"
)

// A packet logged for a port with bouncer off is a "would have been blocked"
// event naming what would have dropped it; others stay scans.
func TestNFLogPrefixes(t *testing.T) {
	n := &NFLog{}
	var w int64
	var c int
	at := time.Unix(1_800_000_000, 0)
	pkt := ipv4(6, 5, [4]byte{203, 0, 113, 5}, ports(40000, 443))
	n.add(pkt, "bouncer-wb ban", at, &w, &c)
	n.add(pkt, "bouncer-wb l3", at, &w, &c)
	n.add(pkt, "", at, &w, &c)
	got := n.Drain()
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if got[0].Kind != event.WouldBlock || got[0].Detail != "ban tcp/443" || got[0].IP != "203.0.113.5" {
		t.Fatalf("%+v", got[0])
	}
	if got[1].Detail != "l3 tcp/443" {
		t.Fatalf("%+v", got[1])
	}
	if got[2].Kind != event.Scan || got[2].Detail != "tcp/443" {
		t.Fatalf("%+v", got[2])
	}
}
