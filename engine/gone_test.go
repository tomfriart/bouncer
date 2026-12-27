package engine

import (
	"errors"
	"strings"
	"testing"

	"bouncer/firewall"
)

// goneRunner is a firewall whose table another program can delete.
type goneRunner struct {
	*fakeRunner
	gone bool
}

func (g *goneRunner) Apply(s string) error {
	if strings.Contains(s, "table inet bouncer {") {
		g.gone = false
	}
	return g.fakeRunner.Apply(s)
}

func (g *goneRunner) ListJSON() ([]byte, error) {
	if g.gone {
		return nil, errors.New("exit status 1: Error: No such file or directory")
	}
	return g.fakeRunner.ListJSON()
}

// A restart of the nftables service deletes every table: bouncer's is back,
// with its bans, within ten seconds.
func TestTableDeletedByAnother(t *testing.T) {
	v := setup(t, false)
	fw := &goneRunner{fakeRunner: v.fw}
	v.e.Table = &firewall.Table{R: fw}
	v.ssh("203.0.113.9", 20)
	v.e.step(v.ctx, 0)
	fw.gone = true
	for i := 1; i <= 10; i++ {
		v.now++
		v.e.step(v.ctx, i)
	}
	if fw.gone {
		t.Fatal("ten seconds later the table is still missing")
	}
	if !strings.Contains(v.fw.applied[len(v.fw.applied)-1], "203.0.113.9") {
		t.Error("it came back without the ban")
	}
	n := len(v.fw.applied)
	for i := 11; i <= 25; i++ {
		v.now++
		v.e.step(v.ctx, i)
	}
	if len(v.fw.applied) != n {
		t.Errorf("written %d times more with nothing wrong", len(v.fw.applied)-n)
	}
}
