package alerts

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type syncKV struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *syncKV) Get(k string) (string, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.m[k], nil }
func (s *syncKV) Put(k, v string) error        { s.mu.Lock(); defer s.mu.Unlock(); s.m[k] = v; return nil }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// A channel that hangs must not hold up the caller: the 1 s loop calls Problem.
func TestQueuedProblemDoesNotWait(t *testing.T) {
	release := make(chan struct{})
	var sends atomic.Int32
	kv := &syncKV{m: map[string]string{}}
	al := &Alerter{KV: kv, Now: func() int64 { return 1000 },
		Channels: func() []Channel {
			return []Channel{{"discord", func(ctx context.Context, title, text string, urgent bool) error {
				<-release
				sends.Add(1)
				return nil
			}}}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	al.Start(ctx)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5; i++ {
			al.Problem(ctx, "nft", "t", "x") // called every second while the problem lasts
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Problem waited on the channel")
	}
	close(release)
	waitFor(t, "the flag", func() bool { v, _ := kv.Get("alert:discord:nft"); return v == "1" })
	if n := sends.Load(); n != 1 {
		t.Fatalf("sent %d times, want 1 (one in flight at a time)", n)
	}
}

// A failed send is tried again after a pause, not at every call.
func TestQueuedRetryWaits(t *testing.T) {
	var now atomic.Int64
	now.Store(1000)
	var tries atomic.Int32
	kv := &syncKV{m: map[string]string{}}
	al := &Alerter{KV: kv, Now: now.Load,
		Channels: func() []Channel {
			return []Channel{{"discord", func(ctx context.Context, title, text string, urgent bool) error {
				tries.Add(1)
				return errors.New("down")
			}}}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	al.Start(ctx)
	al.Problem(ctx, "nft", "t", "x")
	waitFor(t, "the first try", func() bool { return tries.Load() == 1 && !al.busyKey("alert:discord:nft") })
	for i := 0; i < 10; i++ {
		al.Problem(ctx, "nft", "t", "x")
	}
	time.Sleep(50 * time.Millisecond)
	if n := tries.Load(); n != 1 {
		t.Fatalf("tried %d times within the pause, want 1", n)
	}
	now.Add(retryAfter)
	al.Problem(ctx, "nft", "t", "x")
	waitFor(t, "the second try", func() bool { return tries.Load() == 2 })
}

// A send that hangs is given up after Limit.
func TestSendLimit(t *testing.T) {
	kv := &syncKV{m: map[string]string{}}
	al := &Alerter{KV: kv, Now: func() int64 { return 1000 }, Limit: 50 * time.Millisecond,
		Channels: func() []Channel {
			return []Channel{{"discord", func(ctx context.Context, title, text string, urgent bool) error {
				<-ctx.Done()
				return ctx.Err()
			}}}
		}}
	start := time.Now()
	al.Notify(context.Background(), "t", "x") // not started: sends in place
	if d := time.Since(start); d > time.Second {
		t.Fatalf("send took %v", d)
	}
}
