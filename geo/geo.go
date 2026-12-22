// Package geo looks up countries in the DB-IP Lite country database
// (CC-BY 4.0, https://db-ip.com), downloaded into the data folder.
package geo

import (
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// downloadURL: db-ip's free country database of a month (yyyy-mm)
var downloadURL = "https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz"

// client: a download that stalls ends, and is tried again on the next refresh
var client = &http.Client{Timeout: 10 * time.Minute}

type DB struct {
	file string // the database file in dir: country.mmdb or asn.mmdb
	url  string // its monthly download (yyyy-mm); "": the country database's
	mu   sync.RWMutex
	r    *maxminddb.Reader
	gen  int // counts database loads, for the caches
	dir  string
	log  *slog.Logger

	cmu       sync.Mutex
	countries []Country
	cGen      int
	netKey    string
	netGen    int
	v4, v6    []netip.Prefix
}

const file = "country.mmdb"

// Open loads the database and refreshes it in the background when it is
// missing or older than 35 days. It never fails: lookups return "??" until a
// database is available.
func Open(dir string, log *slog.Logger) *DB {
	d := &DB{dir: dir, log: log, file: file}
	d.load()
	go d.refreshLoop()
	return d
}

func (d *DB) load() {
	r, err := maxminddb.Open(filepath.Join(d.dir, d.file))
	if err != nil {
		return
	}
	d.mu.Lock()
	old := d.r
	d.r = r
	d.gen++
	d.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

func (d *DB) refreshLoop() {
	for {
		fi, err := os.Stat(filepath.Join(d.dir, d.file))
		var failed error
		if err != nil || time.Since(fi.ModTime()) > 35*24*time.Hour {
			if failed = d.download(); failed != nil {
				d.log.Warn(d.what()+" download failed", "err", failed)
			} else {
				d.load()
				d.log.Info(d.what() + " updated")
			}
		}
		time.Sleep(nextTry(failed))
	}
}

// nextTry is how long to wait after a look at the database's age, and a
// download that worked or failed.
func nextTry(failed error) time.Duration {
	if failed != nil {
		return time.Hour
	}
	return 24 * time.Hour
}

func (d *DB) download() error {
	now := time.Now().UTC()
	var last error
	pattern := d.url
	if pattern == "" {
		pattern = downloadURL
	}
	for _, m := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf(pattern, m.Format("2006-01"))
		resp, err := client.Get(url)
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			last = fmt.Errorf("%s: %s", url, resp.Status)
			continue
		}
		err = d.save(resp.Body)
		resp.Body.Close()
		return err
	}
	return last
}

func (d *DB) save(body io.Reader) error {
	gz, err := gzip.NewReader(body)
	if err != nil {
		return err
	}
	tmp := filepath.Join(d.dir, d.file+".tmp")
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(gz, 200<<20)); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if r, err := maxminddb.Open(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a database: %w", err)
	} else {
		r.Close()
	}
	return os.Rename(tmp, filepath.Join(d.dir, d.file))
}

// Country returns the ISO code for an IP or CIDR, or "??".
func (d *DB) Country(ip string) string {
	if d == nil {
		return "??"
	}
	a, err := netip.ParseAddr(strings.SplitN(ip, "/", 2)[0])
	if err != nil {
		return "??"
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return "??"
	}
	var rec struct {
		Country struct {
			ISO string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	if err := d.r.Lookup(a.Unmap()).Decode(&rec); err != nil || rec.Country.ISO == "" {
		return "??"
	}
	return rec.Country.ISO
}

// Country is a country of the database.
type Country struct {
	Code string `json:"code"` // ISO 3166 alpha-2
	Name string `json:"name"` // in English
}

// walk calls f for every network of the database with data, with its record's
// offset (networks of one country share a record).
func (d *DB) walk(f func(p netip.Prefix, r maxminddb.Result) bool) error {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return fmt.Errorf("the country database isn't downloaded yet")
	}
	for res := range d.r.Networks() {
		if res.Err() != nil {
			return res.Err()
		}
		if !f(res.Prefix(), res) {
			break
		}
	}
	return nil
}

// Countries lists the countries of the database by name; empty without one.
func (d *DB) Countries() []Country {
	d.cmu.Lock()
	defer d.cmu.Unlock()
	d.mu.RLock()
	gen, ok := d.gen, d.r != nil
	d.mu.RUnlock()
	if !ok {
		return nil
	}
	if d.countries != nil && d.cGen == gen {
		return d.countries
	}
	seen := map[uintptr]bool{}
	byCode := map[string]string{}
	d.walk(func(_ netip.Prefix, r maxminddb.Result) bool {
		if seen[r.Offset()] {
			return true
		}
		seen[r.Offset()] = true
		var rec struct {
			Country struct {
				ISO   string            `maxminddb:"iso_code"`
				Names map[string]string `maxminddb:"names"`
			} `maxminddb:"country"`
		}
		if r.Decode(&rec) == nil && rec.Country.ISO != "" {
			name := rec.Country.Names["en"]
			if name == "" {
				name = rec.Country.ISO
			}
			byCode[rec.Country.ISO] = name
		}
		return true
	})
	out := make([]Country, 0, len(byCode))
	for c, n := range byCode {
		out = append(out, Country{c, n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	d.countries, d.cGen = out, gen
	return out
}

// Networks returns the networks of the given countries (ISO codes). The result
// is kept until the codes or the database change.
func (d *DB) Networks(codes []string) (v4, v6 []netip.Prefix, err error) {
	want := map[string]bool{}
	for _, c := range codes {
		want[strings.ToUpper(strings.TrimSpace(c))] = true
	}
	keys := make([]string, 0, len(want))
	for c := range want {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	key := strings.Join(keys, ",")
	d.cmu.Lock()
	defer d.cmu.Unlock()
	d.mu.RLock()
	gen, ok := d.gen, d.r != nil
	d.mu.RUnlock()
	if !ok {
		return nil, nil, fmt.Errorf("the country database isn't downloaded yet")
	}
	if key == d.netKey && gen == d.netGen {
		return d.v4, d.v6, nil
	}
	codeAt := map[uintptr]string{}
	var werr error
	nets := func(yield func(netip.Prefix, string) bool) {
		werr = d.walk(func(p netip.Prefix, r maxminddb.Result) bool {
			code, ok := codeAt[r.Offset()]
			if !ok {
				r.DecodePath(&code, "country", "iso_code")
				codeAt[r.Offset()] = code
			}
			return yield(p, code)
		})
	}
	v4, v6 = pick(nets, want)
	if werr != nil {
		return nil, nil, werr
	}
	d.netKey, d.netGen, d.v4, d.v6 = key, gen, v4, v6
	return v4, v6, nil
}

// pick returns the networks whose country is wanted; IPv4-mapped IPv6 networks
// become IPv4 ones.
func pick(nets func(yield func(netip.Prefix, string) bool), want map[string]bool) (v4, v6 []netip.Prefix) {
	nets(func(p netip.Prefix, code string) bool {
		if !want[code] {
			return true
		}
		if a := p.Addr(); a.Is4In6() {
			bits := p.Bits() - 96
			if bits < 0 {
				return true
			}
			p = netip.PrefixFrom(a.Unmap(), bits)
		}
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked())
		} else {
			v6 = append(v6, p.Masked())
		}
		return true
	})
	return v4, v6
}
