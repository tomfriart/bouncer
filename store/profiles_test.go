package store

import (
	"fmt"
	"net/netip"
	"testing"

	"bouncer/triage"
)

func TestSaveProfiles(t *testing.T) {
	s := open(t)
	var many []triage.Saved
	for i := 0; i < 4500; i++ { // more than one part
		many = append(many, triage.Saved{Network: netip.MustParsePrefix(fmt.Sprintf("10.0.%d.%d/32", i/256, i%256)), Last: int64(1000 + i), Data: []byte(`{"requests":1}`)})
	}
	if err := s.SaveProfiles(many, 0); err != nil {
		t.Fatal(err)
	}
	many[7].Last, many[7].Data = 9000, []byte(`{"requests":2}`)
	if err := s.SaveProfiles(many[7:8], 5000); err != nil { // the newer one wins, older ones go
		t.Fatal(err)
	}
	ps, err := s.Profiles(0)
	if err != nil || len(ps) != 501 {
		t.Fatalf("%d kept, %v", len(ps), err)
	}
	if p := ps[0]; p.Network != many[7].Network || p.Last != 9000 || string(p.Data) != `{"requests":2}` { // newest first
		t.Fatalf("%+v", p)
	}
	if ps, _ := s.Profiles(8000); len(ps) != 1 {
		t.Fatalf("since: %d", len(ps))
	}
	if err := s.SaveProfiles(nil, 9001); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.Profiles(0); len(ps) != 0 {
		t.Fatalf("%d left", len(ps))
	}
}
