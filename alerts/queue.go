package alerts

import (
	"context"
	"time"
)

// retryAfter is how long a failed send waits before it is tried again.
const retryAfter = 60

// job is one queued send; ok reports whether it went out.
type job struct {
	key string
	f   func(ctx context.Context) (ok bool)
}

// Start sends alerts from one background goroutine from now on, so a slow or
// unreachable channel never holds up the caller (the 1 s loop, a table write).
// Without Start, alerts are sent in place (the tests).
func (a *Alerter) Start(ctx context.Context) {
	a.qmu.Lock()
	a.queue = make(chan job, 64)
	q := a.queue
	a.qmu.Unlock()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case j := <-q:
				ok := j.f(ctx)
				a.qmu.Lock()
				delete(a.busy, j.key)
				if !ok && j.key != "" {
					a.retryAt[j.key] = a.Now() + retryAfter
				}
				a.qmu.Unlock()
			}
		}
	}()
}

// do runs f: queued once started, else in place. A key is in flight once at a
// time, and after a failure it waits retryAfter seconds.
func (a *Alerter) do(ctx context.Context, key string, f func(ctx context.Context) bool) {
	a.qmu.Lock()
	q := a.queue
	if q == nil {
		a.qmu.Unlock()
		f(ctx)
		return
	}
	if key != "" {
		if a.busy == nil {
			a.busy, a.retryAt = map[string]bool{}, map[string]int64{}
		}
		if a.busy[key] || a.Now() < a.retryAt[key] {
			a.qmu.Unlock()
			return
		}
		a.busy[key] = true
		delete(a.retryAt, key)
	}
	a.qmu.Unlock()
	select {
	case q <- job{key, f}:
	default:
		a.warn("alert queue full, message dropped", "key", key)
		a.qmu.Lock()
		delete(a.busy, key)
		a.qmu.Unlock()
	}
}

func (a *Alerter) busyKey(key string) bool {
	a.qmu.Lock()
	defer a.qmu.Unlock()
	return a.busy[key]
}

// send is ch.Send with a time limit.
func (a *Alerter) send(ctx context.Context, ch Channel, title, text string, urgent bool) error {
	limit := a.Limit
	if limit <= 0 {
		limit = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	return ch.Send(ctx, title, text, urgent)
}
