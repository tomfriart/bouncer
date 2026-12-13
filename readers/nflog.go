package readers

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"bouncer/event"

	nflog "github.com/florianl/go-nflog/v2"
	"github.com/mdlayher/netlink"
)

// NFLog receives the packets bouncer's firewall table logs to an NFLOG group:
// new connections to closed ports. Each becomes a scan event.
type NFLog struct {
	Group     uint16
	Log       *slog.Logger
	MaxPerSec int // default 200; packets over it are counted and dropped

	mu      sync.Mutex
	buf     []event.Event
	dropped atomic.Uint64
	running atomic.Bool
}

// maxBuffered caps events waiting for Drain.
const maxBuffered = 10000

// Running reports whether the netlink socket is open.
func (n *NFLog) Running() bool { return n.running.Load() }

// Dropped returns how many packets were not turned into events (rate or buffer limit).
func (n *NFLog) Dropped() uint64 { return n.dropped.Load() }

// Drain returns the events received since the last call.
func (n *NFLog) Drain() []event.Event {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := n.buf
	n.buf = nil
	return out
}

func (n *NFLog) add(b []byte, at time.Time, window *int64, count *int) {
	src, proto, port, ok := ParsePacket(b)
	if !ok {
		return
	}
	max := n.MaxPerSec
	if max <= 0 {
		max = 200
	}
	if sec := at.Unix(); sec != *window {
		*window, *count = sec, 0
	}
	*count++
	if *count > max {
		n.dropped.Add(1)
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.buf) >= maxBuffered {
		n.dropped.Add(1)
		return
	}
	n.buf = append(n.buf, event.Event{Time: at.Unix(), Kind: event.Scan, IP: src.String(),
		Detail: fmt.Sprintf("%s/%d", proto, port), Source: "nflog", Raw: fmt.Sprintf("%s %s → port %d", proto, src, port)})
}

// Run reads the group until ctx ends. It needs CAP_NET_ADMIN.
func (n *NFLog) Run(ctx context.Context) error {
	nf, err := nflog.Open(&nflog.Config{Group: n.Group, Copymode: nflog.CopyPacket, Bufsize: 128})
	if err != nil {
		return fmt.Errorf("nflog group %d: %w", n.Group, err)
	}
	defer nf.Close()
	// a flood must not stop the reader: drop what the socket can't hold
	if err := nf.SetOption(netlink.NoENOBUFS, true); err != nil {
		n.Log.Warn("nflog: can't ignore ENOBUFS", "err", err)
	}
	var window int64
	var count int
	hook := func(a nflog.Attribute) int {
		if a.Payload == nil {
			return 0
		}
		at := time.Now()
		if a.Timestamp != nil {
			at = *a.Timestamp
		}
		n.add(*a.Payload, at, &window, &count)
		return 0
	}
	errFn := func(e error) int {
		n.Log.Warn("nflog", "err", e)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, hook, errFn); err != nil {
		return fmt.Errorf("nflog group %d: %w", n.Group, err)
	}
	n.running.Store(true)
	defer n.running.Store(false)
	<-ctx.Done()
	return nil
}
