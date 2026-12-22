package engine

import (
	"slices"
	"testing"

	"bouncer/detect"
	"bouncer/readers"
	"bouncer/triage"
	"bouncer/verdict"
)

const (
	iPhone  = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1"
	preview = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_11_1) AppleWebKit/601.2.4 (KHTML, like Gecko) Version/9.0.1 Safari/601.2.4 facebookexternalhit/1.1 Facebot Twitterbot/1.0"
)

// botSigns is what speaks for a bot about 203.0.113.5.
func (v *env) botSigns(t *testing.T) []string {
	t.Helper()
	st, err := v.st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	return v.e.verdictInput(st, "203.0.113.5/32", []verdict.Evidence{{Rule: "web", Count: 1, Need: 1}}, v.now).Bot
}

// saw feeds n requests of 203.0.113.5, alike but for the time.
func (v *env) saw(n int, r readers.Request) {
	r.IP = "203.0.113.5"
	for i := 0; i < n; i++ {
		r.Time = v.now - int64(n-i)
		v.e.Triage.Saw(r)
	}
}

// The bare address speaks nothing but plain http over HTTP/1.1, and Traefik's
// own redirect to https too: refreshing it says nothing about who does.
func TestRefreshGivesNoProtocolSign(t *testing.T) {
	v := triageSetup(t, triage.On)
	v.saw(10, readers.Request{Host: "192.0.2.1", Path: "/", Status: 404, Scheme: "http", Proto: "HTTP/1.1", UA: iPhone})
	v.saw(5, readers.Request{Host: "192.0.2.1", Path: "/", Status: 308, Scheme: "http", Proto: "HTTP/1.1", UA: iPhone, Site: true, Internal: true})
	if got := v.botSigns(t); len(got) != 0 {
		t.Fatalf("signs %q", got)
	}
}

// On the owner's own sites it does, from the third request.
func TestScannerOnOwnSitesKeepsIt(t *testing.T) {
	v := triageSetup(t, triage.On)
	r := readers.Request{Host: "app.example.com", Path: "/", Status: 404, Scheme: "http", Proto: "HTTP/1.1", UA: iPhone, Site: true}
	v.saw(2, r)
	if got := v.botSigns(t); len(got) != 0 {
		t.Fatalf("after two: %q", got)
	}
	v.saw(1, r)
	if got := v.botSigns(t); !slices.Equal(got, []string{"never HTTP/2, plain http only"}) {
		t.Fatalf("after three: %q", got)
	}
	r.Scheme = "https"
	v.saw(1, r)
	if got := v.botSigns(t); !slices.Equal(got, []string{"never HTTP/2"}) {
		t.Fatalf("one over https: %q", got)
	}
}

// An iPhone fetches link previews under a crawler's name.
func TestLinkPreviewIsNoCrawler(t *testing.T) {
	v := triageSetup(t, triage.On)
	r := readers.Request{Host: "app.example.com", Path: "/", Status: 200, Scheme: "https", Proto: "HTTP/2.0", UA: preview, Site: true, Answered: true}
	v.saw(2, r)
	if got := v.botSigns(t); !slices.Equal(got, []string{"a crawler or tool User-Agent"}) {
		t.Fatalf("a crawler alone: %q", got)
	}
	r.UA = iPhone
	v.saw(1, r)
	if got := v.botSigns(t); len(got) != 0 {
		t.Fatalf("with a browser: %q", got)
	}
}

// A browser name without an engine is a sign when the address sends nothing else.
func TestFakeBrowserSign(t *testing.T) {
	v := triageSetup(t, triage.On)
	r := readers.Request{Host: "app.example.com", Path: "/x", Status: 404, Scheme: "https", Proto: "HTTP/2.0", UA: "Mozilla/5.0", Site: true}
	v.saw(2, r)
	r.UA = "" // no name at all doesn't make the others real
	v.saw(1, r)
	if got := v.botSigns(t); !slices.Equal(got, []string{"a fake browser name"}) {
		t.Fatalf("only fake names: %q", got)
	}
	r.UA = iPhone
	v.saw(1, r)
	if got := v.botSigns(t); len(got) != 0 {
		t.Fatalf("one real browser: %q", got)
	}
}

// Old names under the owner's domains are counted by their own rule. As a sign
// too they would count twice: that banned the owner's phone at 4 of 5.
func TestOldNamesAreNoSign(t *testing.T) {
	v := triageSetup(t, triage.On)
	st, _ := v.st.Settings()
	st.OwnDomains, st.NoHostOwn = []string{"example.com"}, detect.Threshold{Count: 5, Minutes: 10}
	v.st.SaveSettings(st)
	v.oldNames(tripIP, "a", "b", "c", "d")
	v.round(t)
	if w := v.e.Judgement(tripNet, nil); w == nil || len(w.Bot) != 0 || w.Score != 80 || v.banned(t, tripIP) {
		t.Fatalf("four of five: %+v", w)
	}
	v.oldNames(tripIP, "e")
	v.round(t)
	if !v.banned(t, tripIP) {
		t.Fatal("five of five: not banned")
	}
}
