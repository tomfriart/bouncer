package geo

import (
	"os"
	"path/filepath"
	"testing"
)

// The network owner of an address or network, from DB-IP's ASN database.
func TestOwner(t *testing.T) {
	dir := t.TempDir()
	b, err := os.ReadFile("testdata/asn.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, asnFile), b, 0o600)
	d := &DB{dir: dir, file: asnFile}
	d.load()
	for ip, want := range map[string]string{
		"192.0.2.7":        "Example Cloud",
		"198.51.100.0/24":  "Example Hosting",
		"::ffff:192.0.2.9": "Example Cloud",
		"2001:db8::1":      "Example Net",
		"2001:db8:5::/64":  "Example Net",
		"203.0.113.5":      "",
		"not an address":   "",
	} {
		if got := d.Owner(ip); got != want {
			t.Errorf("%s: %q, want %q", ip, got, want)
		}
	}
	if got := (*DB)(nil).Owner("192.0.2.7"); got != "" {
		t.Errorf("no database: %q", got)
	}
}

func TestShortOwner(t *testing.T) {
	for in, want := range map[string]string{
		"Google LLC":            "Google",
		"DigitalOcean, LLC":     "DigitalOcean",
		"Microsoft Corporation": "Microsoft",
		"Amazon.com, Inc.":      "Amazon.com",
		"Hetzner Online GmbH":   "Hetzner Online",
		"OVH SAS":               "OVH",
		"Proximus NV":           "Proximus",
		"Telenet BV":            "Telenet",
		"Contabo GmbH":          "Contabo",
		"Example":               "Example",
		"  Tencent Building, Kejizhongyi Avenue ": "Tencent Building, Kejizhongyi Avenue",
	} {
		if got := shortOwner(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Hosting providers by name; everything else (home and mobile ISPs, unknown)
// is not hosting, so its bans stay short.
func TestIsHosting(t *testing.T) {
	for _, o := range []string{"Google", "Amazon.com", "Amazon Technologies", "Microsoft", "DigitalOcean", "OVH", "Hetzner Online",
		"Akamai Connected Cloud", "The Constant Company", "Contabo", "Alibaba (US) Technology", "Tencent Cloud Computing (Beijing)",
		"Oracle", "Scaleway", "Leaseweb Netherlands", "M247 Europe", "Censys", "Some Hosting", "Example Cloud", "Datacenter X",
		"Strato", "firstcolo", "Priority Colo", "Colocation America", "ColoCrossing", "Cologix", "Amazon Data Services Ireland", "AMAZON-02", "IONOS",
		"TechTies", "TECHOFF SRV", "HOSTGLOBAL.PLUS", "Hydra Communications", "IP Volume", "WIIT", "MAXKO d.o.o.", "MEVSPACE sp. z o.o.", "1337 Services", "GSL Networks"} {
		if !IsHosting(o) {
			t.Errorf("%q: not hosting", o)
		}
	}
	for _, o := range []string{"", "Telenet", "Proximus", "Orange Belgium", "Deutsche Telekom", "Vodafone Libertel", "Comcast Cable Communications",
		"KPN", "Free SAS", "Reliance Jio Infocomm", "China Mobile communications corporation",
		// internet providers for people whose name has such a word in it
		"COLOMBIA TELECOMUNICACIONES S.A. ESP BIC", "Telmex Colombia", "ETB - Colombia", "NetCologne Gesellschaft fur Telekommunikation mbH", "University of Colorado",
		"CABLECOLOR", "Stowarzyszenie Olawska Telewizja Kablowa", "Pulawska Spoldzielnia Mieszkaniowa", "AMAZONIA TELECOMUNICACOES", "AMAZONET TELECOMUNICACOES",
		"Administrator Systems", "Google Fiber", "1&1 Versatel", "1&1 Versatel Deutschland", "Hurricane Electric"} {
		if IsHosting(o) {
			t.Errorf("%q: hosting", o)
		}
	}
}
