package engine

import (
	"context"
	"fmt"
)

// SourceHealth is one reader's state, for the page and the alerts.
type SourceHealth struct {
	Name         string `json:"name"`
	Polled       bool   `json:"polled"`       // read at least once
	LastActivity int64  `json:"lastActivity"` // new lines or events
	Reads        int64  `json:"reads"`        // reads that brought new lines, since start
	LastEvent    int64  `json:"lastEvent"`
	Events       int    `json:"events"` // since start
	Error        string `json:"error"`  // reading the log fails
	ErrorSince   int64  `json:"errorSince"`
	// Check: "ok", "down", "none" (nothing to check) or "" (not checked yet)
	Check      string `json:"check"`
	CheckText  string `json:"checkText"` // what was checked, or why it failed
	CheckSince int64  `json:"checkSince"`
}

// Check tells whether the program that writes a log runs. Run nil: nothing can
// be checked beyond reading the log, and What says so.
type Check struct {
	What string
	Run  func(ctx context.Context) error
}

const (
	errorAfter = 5 * 60 // a reader failing this long is reported
	checkAfter = 5 * 60 // a check failing this long is reported
)

func (e *Engine) healthOf(name string) *SourceHealth {
	if e.health == nil {
		e.health = map[string]*SourceHealth{}
	}
	h := e.health[name]
	if h == nil {
		h = &SourceHealth{Name: name}
		e.health[name] = h
	}
	return h
}

// Collect reads every source into the store, each with its cursor.
func (e *Engine) Collect(ctx context.Context) error {
	_, err := e.collect(ctx)
	return err
}

// collect is Collect, also returning how many events were stored. A quiet log
// is no problem (some logs go hours without a line); one that can't be read is.
func (e *Engine) collect(ctx context.Context) (int, error) {
	now := e.now()
	var firstErr error
	var total int
	for _, src := range e.Sources {
		name := src.Name()
		cur, err := e.St.Cursor(name)
		if err != nil {
			return total, err
		}
		evs, next, perr := src.Poll(ctx, cur)
		if len(evs) > 0 || next != cur {
			if _, err := e.St.AddEvents(name, next, evs); err != nil {
				firstErr = err
				continue
			}
			total += len(evs)
		}
		e.hmu.Lock()
		h := e.healthOf(name)
		h.Polled = true
		if len(evs) > 0 || (next != cur && cur != "") {
			h.LastActivity = now
			h.Reads++
		}
		if len(evs) > 0 {
			h.LastEvent, h.Events = evs[len(evs)-1].Time, h.Events+len(evs)
		}
		if perr != nil {
			if h.ErrorSince == 0 {
				h.ErrorSince = now
			}
			h.Error = perr.Error()
		} else {
			h.Error, h.ErrorSince = "", 0
		}
		snap := *h
		e.hmu.Unlock()

		key := "reader:" + name
		switch {
		case snap.Error != "" && now-snap.ErrorSince >= errorAfter:
			e.problem(ctx, key, "bouncer can't read "+name, snap.Error)
		case snap.Error == "":
			e.clear(ctx, key, name+" is read again.")
		}
	}
	return total, firstErr
}

// RunChecks checks the programs behind the logs. It may wait on the network:
// run it apart from the 1 s loop.
func (e *Engine) RunChecks(ctx context.Context) {
	for _, src := range e.Sources {
		name := src.Name()
		c, ok := e.Checks[name]
		if !ok {
			continue
		}
		var err error
		if c.Run != nil {
			err = c.Run(ctx)
		}
		now := e.now()
		e.hmu.Lock()
		h := e.healthOf(name)
		switch {
		case c.Run == nil:
			h.Check, h.CheckText, h.CheckSince = "none", c.What, 0
		case err != nil:
			if h.Check != "down" {
				h.CheckSince = now
			}
			h.Check, h.CheckText = "down", err.Error()
		default:
			h.Check, h.CheckText, h.CheckSince = "ok", c.What, 0
		}
		snap := *h
		e.hmu.Unlock()

		key := "check:" + name
		switch {
		case snap.Check == "down" && now-snap.CheckSince >= checkAfter:
			e.problem(ctx, key, "bouncer: "+name+" seems down",
				fmt.Sprintf("%s (for %d minutes). bouncer can't see new %s lines while it is down.", snap.CheckText, (now-snap.CheckSince)/60, name))
		case snap.Check != "down":
			e.clear(ctx, key, name+" is running again.")
		}
	}
}

// Health returns every reader's state.
func (e *Engine) Health() []SourceHealth {
	e.hmu.Lock()
	defer e.hmu.Unlock()
	out := []SourceHealth{}
	for _, src := range e.Sources {
		if h := e.health[src.Name()]; h != nil {
			out = append(out, *h)
		} else {
			out = append(out, SourceHealth{Name: src.Name()})
		}
	}
	return out
}

// LoopAt is when the 1 s loop last finished a step (0 before the first).
func (e *Engine) LoopAt() int64 { return e.loopAt.Load() }
