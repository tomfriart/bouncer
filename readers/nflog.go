package readers

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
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

// WouldBlockPrefix starts the log prefix of connections to a service with
// bouncer off that a ban, a blocklist or country blocking would have dropped.
const WouldBlockPrefix = "bouncer-wb "

func (n *NFLog) add(b []byte, prefix string, at time.Time, window *int64, count *int) {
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
	ev := event.Event{Time: at.Unix(), Kind: event.Scan, IP: src.String(),
		Detail: fmt.Sprintf("%s/%d", proto, port), Source: "nflog", Raw: fmt.Sprintf("%s %s → port %d", proto, src, port)}
	if what, ok := strings.CutPrefix(prefix, WouldBlockPrefix); ok {
		ev.Kind, ev.Detail = event.WouldBlock, what+" "+ev.Detail
		ev.Raw = fmt.Sprintf("%s %s → port %d, let through (bouncer is off for it; %s would have dropped it)", proto, src, port, what)
	}
	n.buf = append(n.buf, ev)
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
		prefix := ""
		if a.Prefix != nil {
			prefix = *a.Prefix
		}
		n.add(*a.Payload, prefix, at, &window, &count)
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

// Push adds an event as if it was received (tests).
func (n *NFLog) Push(ev event.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.buf = append(n.buf, ev)
}

// Requeue puts events back in front of what arrived since, when storing them
// failed: they have no cursor to be read again by. The cap still holds.
func (n *NFLog) Requeue(evs []event.Event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.buf = append(append([]event.Event{}, evs...), n.buf...)
	if len(n.buf) > maxBuffered {
		n.buf = n.buf[len(n.buf)-maxBuffered:]
	}
}
