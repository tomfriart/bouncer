package engine

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bouncer/pangolin"
)

func fakePangolin(t *testing.T, fail *bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if *fail {
			w.WriteHeader(401)
			return
		}
		var data any
		switch r.URL.Path {
		case "/v1/org/home/public-resources":
			data = map[string]any{"resources": []map[string]any{
				{"resourceId": 1, "name": "Docs", "fullDomain": "docs.example.com", "enabled": true, "health": "healthy"},
				{"resourceId": 2, "name": "Media", "fullDomain": "media.example.com", "enabled": false},
				{"resourceId": 3, "name": "Photos", "fullDomain": "photos.example.com", "enabled": true, "health": "offline"},
			}, "pagination": map[string]any{"total": 3}}
		case "/v1/org/home/sites":
			data = map[string]any{"sites": []map[string]any{{"siteId": 1, "name": "home", "online": true}}, "pagination": map[string]any{"total": 1}}
		default:
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"data": data, "success": true})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Pangolin's resources count as the owner's sites, also those switched off;
// what is wrong there reaches the summary; a failed read is a problem.
func TestReadPangolin(t *testing.T) {
	v := setup(t, false)
	v.e.Sites = &Sites{Now: func() int64 { return v.now }}
	if st := v.e.ReadPangolin(v.ctx); st.Configured {
		t.Fatalf("not set up: %+v", st)
	}
	// optional: without a key nothing is read, reported or sent
	if p := v.e.SummaryNow().Problems; len(p) != 0 || len(*v.sent) != 0 || v.e.Pangolin().Configured {
		t.Fatalf("without Pangolin: problems %q, sent %+v", p, *v.sent)
	}
	fail := false
	srv := fakePangolin(t, &fail)
	pangolin.Save(v.st, pangolin.Config{URL: srv.URL + "/v1", Key: "k", Org: "home"})
	st := v.e.ReadPangolin(v.ctx)
	if !st.Configured || st.Error != "" || len(st.Snapshot.Resources) != 3 {
		t.Fatalf("state %+v", st)
	}
	if !v.e.Sites.Known("media.example.com") || !v.e.Sites.Known("docs.example.com") || v.e.Sites.Known("other.example.com") {
		t.Fatalf("sites %q", v.e.Sites.Names())
	}
	if p := strings.Join(v.e.SummaryNow().Problems, "\n"); !strings.Contains(p, "Photos (photos.example.com) is offline") {
		t.Fatalf("problems %q", p)
	}
	fail = true
	st = v.e.ReadPangolin(v.ctx)
	if st.Error == "" || len(st.Snapshot.Resources) != 3 || st.ErrorSince == 0 {
		t.Fatalf("after a failure the last good read stays: %+v", st)
	}
	if p := strings.Join(v.e.SummaryNow().Problems, "\n"); !strings.Contains(p, "Pangolin can't be read") {
		t.Fatalf("problems %q", p)
	}
	if len(*v.sent) == 0 || !strings.Contains((*v.sent)[len(*v.sent)-1].title, "Pangolin") {
		t.Fatalf("alerts %+v", *v.sent)
	}
}
