package geo

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A server that accepts and then stalls doesn't hold the download forever.
func TestDownloadTimesOut(t *testing.T) {
	stall := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-stall
	}))
	defer s.Close()
	defer close(stall)
	oldURL, oldClient := downloadURL, client
	downloadURL, client = s.URL+"/%s.mmdb.gz", &http.Client{Timeout: 200 * time.Millisecond}
	defer func() { downloadURL, client = oldURL, oldClient }()
	d := &DB{dir: t.TempDir(), file: file}
	done := make(chan error, 1)
	go func() { done <- d.download() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("download still waiting")
	}
	if _, err := os.Stat(filepath.Join(d.dir, file+".tmp")); err == nil {
		t.Fatal("left its temporary file")
	}
}
