package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The uninstall script runs on the owner's server. Here it runs against copies
// of sample files, with fake docker, nft and ufw commands that only record
// what they are asked and keep a little state in files.

const fakeDocker = `#!/bin/sh
echo "docker $*" >> "$CALLS"
case "$*" in
ps*) [ -f "$STATE/container" ] && echo abc123 ;;
"image ls"*) [ -f "$STATE/image" ] && echo img1 ;;
compose*down*|"rm -f"*) rm -f "$STATE/container" ;;
"image rm"*) rm -f "$STATE/image" ;;
esac
exit 0
`

const fakeNft = `#!/bin/sh
echo "nft $*" >> "$CALLS"
case "$*" in
"list table inet bouncer") [ -f "$STATE/table" ] && exit 0; echo "Error: No such file or directory" >&2; exit 1 ;;
"delete table inet bouncer") rm -f "$STATE/table" ;;
esac
exit 0
`

const fakeUfw = `#!/bin/sh
echo "ufw $*" >> "$CALLS"
case "$1" in
status)
	echo "Status: active"; echo
	n=0
	while IFS= read -r l; do n=$((n+1)); printf '[%2d] %s\n' "$n" "$l"; done < "$STATE/ufw" ;;
--force)
	[ "$2" = delete ] && sed -i "${3}d" "$STATE/ufw" ;;
esac
exit 0
`

const ufwRules = `22/tcp                     ALLOW IN    Anywhere
47233/tcp on wg0           ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
47233/tcp (v6) on wg0      ALLOW IN    Anywhere (v6)
`

type uninstallEnv struct {
	dir, state, calls, bin string
}

func setupUninstall(t *testing.T) uninstallEnv {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	root := t.TempDir()
	v := uninstallEnv{dir: filepath.Join(root, "pangolin"), state: filepath.Join(root, "state"),
		calls: filepath.Join(root, "calls.log"), bin: filepath.Join(root, "bin")}
	if err := exec.Command("cp", "-r", "testdata/uninstall", v.dir).Run(); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(v.dir, "bouncer-data"), 0o755)
	os.WriteFile(filepath.Join(v.dir, "bouncer-data", "bouncer.db"), []byte("db"), 0o644)
	os.MkdirAll(v.state, 0o755)
	for _, f := range []string{"container", "image", "table"} {
		os.WriteFile(filepath.Join(v.state, f), nil, 0o644)
	}
	os.WriteFile(filepath.Join(v.state, "ufw"), []byte(ufwRules), 0o644)
	os.MkdirAll(v.bin, 0o755)
	for name, body := range map[string]string{"docker": fakeDocker, "nft": fakeNft, "ufw": fakeUfw, "id": "#!/bin/sh\necho 0\n"} {
		os.WriteFile(filepath.Join(v.bin, name), []byte(body), 0o755)
	}
	return v
}

func (v uninstallEnv) run(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{"uninstall.sh", "--dir", v.dir}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+v.bin+":"+os.Getenv("PATH"), "STATE="+v.state, "CALLS="+v.calls)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("uninstall.sh %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func backups(t *testing.T, dir string) []string {
	var out []string
	filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		if strings.Contains(filepath.Base(p), ".bouncer-backup-") {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func TestUninstallReverts(t *testing.T) {
	v := setupUninstall(t)
	out := v.run(t, "", "--yes")

	tc := read(t, filepath.Join(v.dir, "config/traefik/traefik_config.yml"))
	if strings.Contains(tc, "accessLog") || strings.Contains(tc, "User-Agent") {
		t.Errorf("traefik config still has the access log:\n%s", tc)
	}
	if !strings.Contains(tc, "dashboard: true") || !strings.Contains(tc, `address: ":80"`) {
		t.Errorf("traefik config lost other settings:\n%s", tc)
	}
	dc := read(t, filepath.Join(v.dir, "docker-compose.yml"))
	if strings.Contains(dc, "/var/log/traefik") || !strings.Contains(dc, "./config/letsencrypt:/letsencrypt") {
		t.Errorf("compose file:\n%s", dc)
	}
	pc := read(t, filepath.Join(v.dir, "config/config.yml"))
	if strings.Contains(pc, "log_failed_attempts") || strings.Contains(pc, "save_logs") || !strings.Contains(pc, "log_level: info") || !strings.Contains(pc, "base_domain") {
		t.Errorf("pangolin config:\n%s", pc)
	}
	// every edited file has a backup holding the original
	bs := backups(t, v.dir)
	if len(bs) != 3 {
		t.Fatalf("backups %v", bs)
	}
	for _, b := range bs {
		orig := strings.SplitN(b, ".bouncer-backup-", 2)[0]
		rel, _ := filepath.Rel(v.dir, orig)
		if read(t, b) != read(t, filepath.Join("testdata/uninstall", rel)) {
			t.Errorf("%s doesn't hold the original", b)
		}
	}
	for _, gone := range []string{"bouncer-data", "bouncer.yml"} {
		if exists(filepath.Join(v.dir, gone)) {
			t.Errorf("%s still there", gone)
		}
	}
	for _, f := range []string{"container", "image", "table"} {
		if exists(filepath.Join(v.state, f)) {
			t.Errorf("%s not removed", f)
		}
	}
	if u := read(t, filepath.Join(v.state, "ufw")); strings.Contains(u, "47233") || !strings.Contains(u, "22/tcp") || !strings.Contains(u, "443/tcp") {
		t.Errorf("ufw rules left:\n%s", u)
	}
	if !strings.Contains(out, "rsyslog") {
		t.Errorf("no word on rsyslog:\n%s", out)
	}
}

func TestUninstallTwice(t *testing.T) {
	v := setupUninstall(t)
	v.run(t, "", "--yes")
	n := len(backups(t, v.dir))
	os.Remove(v.calls)
	v.run(t, "", "--yes")
	if got := len(backups(t, v.dir)); got != n {
		t.Fatalf("second run made %d more backups", got-n)
	}
	calls := read(t, v.calls)
	for _, change := range []string{"delete table", "--force delete", " down", "rm -f", "image rm"} {
		if strings.Contains(calls, change) {
			t.Errorf("second run still changed something (%q):\n%s", change, calls)
		}
	}
}

func TestUninstallAnswersNo(t *testing.T) {
	v := setupUninstall(t)
	v.run(t, strings.Repeat("n\n", 30))
	if len(backups(t, v.dir)) != 0 {
		t.Fatal("backups made though every answer was no")
	}
	for _, rel := range []string{"bouncer.yml", "docker-compose.yml", "config/config.yml", "config/traefik/traefik_config.yml"} {
		if read(t, filepath.Join(v.dir, rel)) != read(t, filepath.Join("testdata/uninstall", rel)) {
			t.Errorf("%s changed", rel)
		}
	}
	for _, f := range []string{"container", "image", "table"} {
		if !exists(filepath.Join(v.state, f)) {
			t.Errorf("%s removed", f)
		}
	}
	if read(t, filepath.Join(v.state, "ufw")) != ufwRules {
		t.Error("ufw rules changed")
	}
}

func TestUninstallDryRun(t *testing.T) {
	v := setupUninstall(t)
	out := v.run(t, "", "--dry-run")
	if len(backups(t, v.dir)) != 0 || !exists(filepath.Join(v.dir, "bouncer-data")) || !exists(filepath.Join(v.state, "table")) {
		t.Fatal("dry run changed something")
	}
	calls := read(t, v.calls)
	for _, change := range []string{"delete table", "--force delete", " down", "rm -f", "image rm"} {
		if strings.Contains(calls, change) {
			t.Errorf("dry run ran %q", change)
		}
	}
	if !strings.Contains(out, "accessLog") || !strings.Contains(out, "47233") {
		t.Errorf("dry run doesn't say what it would do:\n%s", out)
	}
}

// Settings changed in Pangolin or Traefik after bouncer was set up stay: only
// bouncer's lines are removed from the files as they are now.
func TestUninstallKeepsLaterChanges(t *testing.T) {
	v := setupUninstall(t)
	pc := filepath.Join(v.dir, "config/config.yml")
	os.WriteFile(pc, []byte(read(t, pc)+"flags:\n  require_email_verification: true\n"), 0o644)
	dc := filepath.Join(v.dir, "docker-compose.yml")
	os.WriteFile(dc, []byte(read(t, dc)+"  gerbil:\n    image: fosrl/gerbil:1.0.0\n"), 0o644)
	v.run(t, "", "--yes")
	if !strings.Contains(read(t, pc), "require_email_verification: true") {
		t.Error("a later Pangolin setting was lost")
	}
	if !strings.Contains(read(t, dc), "fosrl/gerbil") {
		t.Error("a later compose change was lost")
	}
}

// runErr is run for a run that may fail.
func (v uninstallEnv) runErr(stdin string, args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{"uninstall.sh", "--dir", v.dir}, args...)...)
	cmd.Env = append(os.Environ(), "PATH="+v.bin+":"+os.Getenv("PATH"), "STATE="+v.state, "CALLS="+v.calls)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (v uninstallEnv) unchanged(t *testing.T) {
	t.Helper()
	if len(backups(t, v.dir)) != 0 {
		t.Error("backups made")
	}
	for _, f := range []string{"container", "image", "table"} {
		if !exists(filepath.Join(v.state, f)) {
			t.Errorf("%s removed", f)
		}
	}
	if !exists(filepath.Join(v.dir, "bouncer-data")) {
		t.Error("bouncer-data deleted")
	}
}

// Pangolin's CrowdSec setup uses the same access log and log folder: they stay.
func TestUninstallKeepsCrowdSec(t *testing.T) {
	v := setupUninstall(t)
	dc := filepath.Join(v.dir, "docker-compose.yml")
	os.WriteFile(dc, []byte(read(t, dc)+"  crowdsec:\n    image: crowdsecurity/crowdsec:latest\n    volumes:\n      - ./config/crowdsec:/etc/crowdsec\n      - ./config/traefik/logs:/var/log/traefik\n"), 0o644)
	before := read(t, dc)
	out := v.run(t, "", "--yes")
	if read(t, dc) != before {
		t.Errorf("compose file changed though CrowdSec reads the log:\n%s", read(t, dc))
	}
	if !strings.Contains(read(t, filepath.Join(v.dir, "config/traefik/traefik_config.yml")), "accessLog:") {
		t.Error("access log removed though CrowdSec reads it")
	}
	if !strings.Contains(out, "CrowdSec") {
		t.Errorf("doesn't say why:\n%s", out)
	}
}

// bouncer defined in Pangolin's compose file would be started again by the
// restart step: the script stops before changing anything.
func TestUninstallBouncerInPangolinCompose(t *testing.T) {
	v := setupUninstall(t)
	dc := filepath.Join(v.dir, "docker-compose.yml")
	os.WriteFile(dc, []byte(read(t, dc)+"  bouncer:\n    image: ghcr.io/tomfriart/bouncer:0.3\n    container_name: bouncer\n"), 0o644)
	out, err := v.runErr("", "--yes")
	if err == nil {
		t.Fatalf("went ahead:\n%s", out)
	}
	if !strings.Contains(out, "docker-compose.yml") {
		t.Errorf("doesn't say what to do:\n%s", out)
	}
	v.unchanged(t)
}

// Without root the table and UFW can't be checked: no "Not there", no changes.
func TestUninstallNeedsRoot(t *testing.T) {
	v := setupUninstall(t)
	os.WriteFile(filepath.Join(v.bin, "id"), []byte("#!/bin/sh\necho 1000\n"), 0o755)
	out, err := v.runErr("", "--yes")
	if err == nil {
		t.Fatalf("ran without root:\n%s", out)
	}
	if !strings.Contains(out, "sudo") {
		t.Errorf("doesn't say to use sudo:\n%s", out)
	}
	v.unchanged(t)
}

// Only rules for the page's port as destination go; others stay.
func TestUninstallUfwOnlyThePage(t *testing.T) {
	v := setupUninstall(t)
	extra := "Anywhere                   DENY IN     203.0.113.4 47233/tcp\n"
	os.WriteFile(filepath.Join(v.state, "ufw"), []byte(ufwRules+extra), 0o644)
	v.run(t, "", "--yes")
	if u := read(t, filepath.Join(v.state, "ufw")); !strings.Contains(u, "203.0.113.4 47233/tcp") || strings.Contains(u, "47233/tcp on wg0") {
		t.Errorf("ufw rules:\n%s", u)
	}
}
