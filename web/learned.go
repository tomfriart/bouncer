package web

import (
	"errors"
	"net/http"
	"slices"

	"bouncer/engine"
	"bouncer/store"
)

const changesShown = 30 * 86400 // how far back Settings › Learned lists the changes

// learned is what the engine learned from people: the limits, the requests that
// are normal here, the probe patterns it dropped and the last changes.
func (s *Server) learned(w http.ResponseWriter, r *http.Request) {
	limits, err := s.eng.LimitsNow()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	normal, err := s.st.Normals()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	patterns, err := s.st.WrongPatterns()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	changes, err := s.st.LimitChanges(now() - changesShown)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	patterns = slices.DeleteFunc(patterns, func(p store.WrongPattern) bool { return p.Back })
	writeJSON(w, 200, map[string]any{"limits": limits, "normal": normal, "patterns": patterns, "changes": changes})
}

// undoLearned is the owner's word on something learned; it answers what is left.
func (s *Server) undoLearned(w http.ResponseWriter, r *http.Request) {
	var in struct{ Action, Rule, Host, Page, Pattern string }
	if !decode(w, r, &in) {
		return
	}
	s.setMu.Lock()
	defer s.setMu.Unlock()
	var err error
	switch in.Action {
	case "undo":
		err = s.eng.UndoLimit(in.Rule)
	case "learn":
		err = s.eng.LetLearn(in.Rule)
	case "forget":
		err = s.eng.ForgetNormal(in.Host, in.Page)
	case "back":
		err = s.eng.PutBackPattern(in.Pattern)
	default:
		writeErr(w, 400, "action: undo, learn, forget or back")
		return
	}
	if errors.Is(err, engine.ErrNotLearned) {
		writeErr(w, 404, err.Error())
		return
	} else if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.learned(w, r)
}
