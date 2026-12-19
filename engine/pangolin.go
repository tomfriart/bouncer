package engine

import (
	"context"
	"sync"

	"bouncer/pangolin"
)

// pangolinEvery: seconds between reads of Pangolin's resources
const pangolinEvery = 300

// PangolinState is the last read of Pangolin, for the page and the summary.
type PangolinState struct {
	Configured bool              `json:"configured"`
	Snapshot   pangolin.Snapshot `json:"snapshot"` // the last good read
	Error      string            `json:"error"`
	ErrorSince int64             `json:"errorSince"`
	Checked    int64             `json:"checked"` // when the last read ended
}

type pangolinWatch struct {
	mu      sync.Mutex
	state   PangolinState
	running bool
}

// ReadPangolin reads Pangolin now, when it is set up, and returns the state.
// A failed read keeps the last good one.
func (e *Engine) ReadPangolin(ctx context.Context) PangolinState {
	cfg := pangolin.Load(e.St)
	w := &e.pangolin
	if cfg.Key == "" {
		w.mu.Lock()
		w.state = PangolinState{}
		w.mu.Unlock()
		e.clear(ctx, "pangolin", "Pangolin is no longer read.")
		return PangolinState{}
	}
	snap, err := (&pangolin.Client{Config: cfg, HTTP: e.Client}).Fetch(ctx)
	now := e.now()
	w.mu.Lock()
	st := w.state
	st.Configured, st.Checked = true, now
	if err != nil {
		if st.Error == "" {
			st.ErrorSince = now
		}
		st.Error = err.Error()
	} else {
		snap.At = now
		st.Snapshot, st.Error, st.ErrorSince = snap, "", 0
	}
	w.state = st
	w.mu.Unlock()
	if err != nil {
		e.problem(ctx, "pangolin", "bouncer can't read Pangolin", err.Error()+".")
		return st
	}
	e.clear(ctx, "pangolin", "bouncer reads Pangolin again.")
	if e.Sites != nil {
		for _, d := range snap.Domains() {
			e.Sites.Saw(d, now)
		}
	}
	return st
}

// Pangolin returns the last read without reading.
func (e *Engine) Pangolin() PangolinState {
	e.pangolin.mu.Lock()
	defer e.pangolin.mu.Unlock()
	st := e.pangolin.state
	st.Configured = pangolin.Load(e.St).Key != ""
	return st
}

// readPangolinSoon reads Pangolin in the background, one read at a time, so
// the rules never wait on it.
func (e *Engine) readPangolinSoon(ctx context.Context) {
	w := &e.pangolin
	w.mu.Lock()
	if w.running {
		w.mu.Unlock()
		return
	}
	w.running = true
	w.mu.Unlock()
	go func() {
		defer func() {
			w.mu.Lock()
			w.running = false
			w.mu.Unlock()
		}()
		e.ReadPangolin(ctx)
	}()
}

// pangolinProblems are what Pangolin's last read says is wrong.
func (e *Engine) pangolinProblems() []string {
	st := e.Pangolin()
	if !st.Configured {
		return nil
	}
	var out []string
	if st.Error != "" {
		out = append(out, "Pangolin can't be read: "+st.Error+".")
	}
	return append(out, st.Snapshot.Problems()...)
}
