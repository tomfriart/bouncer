package engine

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"bouncer/detect"
	"bouncer/readers"
	"bouncer/store"
)

// Suggested probe patterns: paths that banned scanners asked for and nobody
// else did. bouncer only suggests them; the owner adds them (or turns on
// adding them by themselves).

const (
	learnMinAddresses = 3 // scanners that asked for it
	learnMinNetworks  = 3 // from this many networks (/24, or /48 for IPv6)
	learnMinFolder    = 3 // files in one folder that make the folder a suggestion
	learnMaxPattern   = 100
	learnMaxShown     = 50
	learnDays         = 30 // how far back events count
)

// strongRules are the rules whose bans mark an address as a scanner. Rules on
// errors, unknown names, bursts and ranges are left out: a learned pattern must
// rest on clear attacks, never on what it bans itself.
var strongRules = map[string]bool{"probe": true, "exploit": true, "agent": true, "trap": true, "trapname": true,
	"ssh": true, "sshuser": true, "scan": true}

// Suggestion is a probe pattern bouncer proposes, with its evidence.
type Suggestion struct {
	Pattern   string   `json:"pattern"`
	Addresses int      `json:"addresses"` // banned scanners that asked for it
	Networks  int      `json:"networks"`  // their networks
	Examples  []string `json:"examples"`  // paths asked for (a folder's files)
	Last      int64    `json:"last"`      // last time one was asked for
}

// LearnInput is what Suggest reads.
type LearnInput struct {
	Events []detect.Stored // web events ("404 /path")
	Bans   []store.Ban     // every ban, active or not
	Probe  []string        // the probe list: what it matches needs no suggestion
	Ignore []string        // the web ignore list
	Never  []string        // patterns the owner said never to suggest
	Normal []string        // pages on the "Normal here" list
	// Answered says whether a site answered a path that starts with p, or
	// one in a folder p lies in (PathIndex.Covers)
	Answered func(p string) bool
	// Learned are the patterns learning added; a probe ban whose evidence
	// they alone explain doesn't count (Evidence: event id → its path)
	Learned  []string
	Evidence map[int64]string
}

type pathSeen struct {
	bad  map[string]bool // scanner addresses
	nets map[string]bool // their networks
	good bool            // an address never banned asked for it too
	last int64
}

func network(a netip.Addr) string {
	bits := 24
	if a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// fileLike: the last part has a dot (not just a leading one), and the whole
// is long enough not to match much by its start.
func fileLike(p string) bool {
	last := p[strings.LastIndex(p, "/")+1:]
	return len(p) >= 5 && strings.Contains(strings.TrimPrefix(last, "."), ".") || hidden(p) && len(p) >= 5
}

// hidden: one of the parts starts with a dot (/.env, /.git/, /.config/x/).
func hidden(p string) bool { return strings.Contains(p, "/.") }

// folderLike: a hidden folder, or one at least two deep (/app/x/, never /app/).
func folderLike(f string) bool { return hidden(f) || strings.Count(f, "/") >= 3 }

// scannerTargets are endings no site serves on purpose: secrets, dumps,
// archives, scripts. Only patterns like these are added by themselves.
var scannerTargets = []string{".env", ".sql", ".bak", ".old", ".orig", ".swp", ".save", ".zip", ".tar", ".gz", ".tgz",
	".7z", ".rar", ".pem", ".key", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3", ".ini", ".conf", ".cfg", ".log", ".yml",
	".yaml", ".toml", ".php", ".asp", ".aspx", ".jsp", ".cgi", ".sh", ".py", ".dump"}

// scannerLike: a hidden file or folder, or a scanner target.
func scannerLike(p string) bool {
	if hidden(p) {
		return true
	}
	for _, t := range scannerTargets {
		if strings.HasSuffix(p, t) {
			return true
		}
	}
	return false
}

// commonFiles are files that browsers and search engines ask any site for,
// besides the harmless pages.
var commonFiles = []string{"/manifest.json", "/asset-manifest.json", "/manifest.webmanifest", "/site.webmanifest", "/browserconfig.xml",
	"/opensearch.xml", "/crossdomain.xml", "/humans.txt", "/app-ads.txt", "/llms.txt"}

// everyones: a page everyone asks for. That scanners do too says nothing: it is
// never a probe pattern.
func everyones(p string) bool {
	return detect.Harmless(p) || slices.Contains(commonFiles, p) || strings.HasPrefix(p, "/sitemap") && strings.HasSuffix(p, ".xml")
}

// Suggest returns the suggested probe patterns, most asked for first. A probe
// pattern "/x" matches every path that starts with it, at any answer, so a
// suggestion must not start any path a site answered or a user asked for.
func Suggest(in LearnInput) []Suggestion {
	base := slices.DeleteFunc(slices.Clone(in.Probe), func(x string) bool { return slices.Contains(in.Learned, x) })
	learnedOnly := func(b store.Ban) bool { // a probe ban only learned patterns explain
		if b.Rule != "probe" || len(in.Learned) == 0 || len(b.EvidenceIDs) == 0 {
			return false
		}
		for _, id := range b.EvidenceIDs {
			p, ok := in.Evidence[id]
			if !ok || !readers.IsProbe(p, in.Learned) {
				return false
			}
			if readers.IsProbe(p, base) {
				return false
			}
		}
		return true
	}
	bad := map[string]bool{} // ban networks of strong rules (an address or /64)
	banned := map[netip.Prefix]bool{}
	sizes := map[int]bool{} // the prefix lengths among them
	for _, b := range in.Bans {
		p, err := netip.ParsePrefix(b.Network)
		if err != nil {
			continue
		}
		banned[p.Masked()], sizes[p.Bits()] = true, true
		if b.Source == "rule" && strongRules[b.Rule] && !learnedOnly(b) {
			bad[p.String()] = true
		}
	}
	isBanned := func(a netip.Addr) bool {
		for n := range sizes {
			if p, err := a.Prefix(n); err == nil && banned[p] {
				return true
			}
		}
		return false
	}
	answered := func(p string) bool { return in.Answered != nil && in.Answered(p) }
	never := func(p string) bool {
		for _, n := range in.Never {
			n = strings.ToLower(strings.TrimSpace(n))
			if n == p || strings.HasSuffix(n, "/") && strings.HasPrefix(p, n) {
				return true
			}
		}
		return false
	}
	ignored := func(p string) bool {
		for _, ig := range in.Ignore {
			if ig = strings.ToLower(strings.TrimSpace(ig)); ig != "" && strings.HasPrefix(p, ig) {
				return true
			}
		}
		return false
	}

	paths := map[string]*pathSeen{}
	for _, ev := range in.Events {
		code, path, ok := strings.Cut(ev.Detail, " ")
		if !ok || code != "404" {
			continue
		}
		path, _, _ = strings.Cut(strings.ToLower(path), "?")
		if len(path) < 2 || len(path) > learnMaxPattern || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \t*") {
			continue
		}
		a, err := netip.ParseAddr(ev.IP)
		if err != nil {
			continue
		}
		a = a.Unmap()
		s := paths[path]
		if s == nil {
			s = &pathSeen{bad: map[string]bool{}, nets: map[string]bool{}}
			paths[path] = s
		}
		s.last = max(s.last, ev.Time)
		switch {
		case bad[detect.Key(a).String()]:
			s.bad[a.String()] = true
			s.nets[network(a)] = true
		case !isBanned(a):
			s.good = true
		}
	}
	goodPaths := slices.Clone(in.Normal) // sorted, to find those starting with a pattern
	for p, s := range paths {
		if s.good {
			goodPaths = append(goodPaths, p)
		}
	}
	slices.Sort(goodPaths)
	userStarts := func(p string) bool {
		i, _ := slices.BinarySearch(goodPaths, p)
		return i < len(goodPaths) && strings.HasPrefix(goodPaths[i], p)
	}
	ok := func(p string) bool { // safe as a pattern, and not covered already
		return !everyones(p) && !userStarts(p) && !answered(p) && !never(p) && !ignored(p) && !readers.IsProbe(p, in.Probe)
	}

	// files that would do as suggestions, by folder
	var out []Suggestion
	folders := map[string][]string{}
	for p, s := range paths {
		if len(s.bad) == 0 || !ok(p) {
			continue
		}
		if i := strings.LastIndex(p, "/"); i > 0 {
			folders[p[:i+1]] = append(folders[p[:i+1]], p)
		}
	}
	taken := map[string]bool{}
	for f, files := range folders {
		if len(files) < learnMinFolder || !folderLike(f) || !ok(f) {
			continue
		}
		sum := &pathSeen{bad: map[string]bool{}, nets: map[string]bool{}}
		for _, p := range files {
			s := paths[p]
			for a := range s.bad {
				sum.bad[a] = true
			}
			for n := range s.nets {
				sum.nets[n] = true
			}
			sum.last = max(sum.last, s.last)
		}
		if len(sum.bad) < learnMinAddresses || len(sum.nets) < learnMinNetworks {
			continue
		}
		sort.Strings(files)
		for _, p := range files {
			taken[p] = true
		}
		out = append(out, Suggestion{Pattern: f, Addresses: len(sum.bad), Networks: len(sum.nets), Examples: files[:min(3, len(files))], Last: sum.last})
	}
	for p, s := range paths {
		if taken[p] || len(s.bad) < learnMinAddresses || len(s.nets) < learnMinNetworks || !fileLike(p) || !ok(p) {
			continue
		}
		out = append(out, Suggestion{Pattern: p, Addresses: len(s.bad), Networks: len(s.nets), Examples: []string{p}, Last: s.last})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addresses != out[j].Addresses {
			return out[i].Addresses > out[j].Addresses
		}
		return out[i].Pattern < out[j].Pattern
	})
	if len(out) > learnMaxShown {
		out = out[:learnMaxShown]
	}
	return slices.Clip(out)
}
