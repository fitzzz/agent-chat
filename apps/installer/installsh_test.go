//go:build unix

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// packaging/install.sh is the curl | sh bootstrap. These tests run the real
// script with a throwaway HOME, a stub systemctl and made-up binaries, so
// nothing on the machine running the tests is installed, started or changed.

const installScript = "../../packaging/install.sh"

var installBins = []string{"agentchat", "agentchatd", "agentchat-mcp", "agentchat-tray", "agentchat-install"}

type shEnv struct {
	t                         *testing.T
	home, bin, stubs, release string
}

func newShEnv(t *testing.T) *shEnv {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh on this machine")
	}
	root := t.TempDir()
	e := &shEnv{t: t, home: filepath.Join(root, "home"), bin: filepath.Join(root, "home", "bin"),
		stubs: filepath.Join(root, "stubs"), release: filepath.Join(root, "release")}
	for _, d := range []string{e.home, e.stubs, e.release} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A stub systemctl and xdg-mime: they only write down what was asked.
	log := filepath.Join(root, "systemctl.log")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + log + "'\nexit 0\n"
	for _, name := range []string{"systemctl", "xdg-mime"} {
		if err := os.WriteFile(filepath.Join(e.stubs, name), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {})
	return e
}

func (e *shEnv) systemctlLog() string {
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(e.stubs), "systemctl.log"))
	return string(raw)
}

// fakeBins writes stand-in binaries into dir.
func (e *shEnv) fakeBins(dir string) {
	e.t.Helper()
	for _, b := range installBins {
		body := "#!/bin/sh\necho " + b + " ran with \"$@\"\n"
		if err := os.WriteFile(filepath.Join(dir, b), []byte(body), 0o755); err != nil {
			e.t.Fatal(err)
		}
	}
}

// archive builds the release tarball for this machine plus its SHA256SUMS,
// and returns the archive path. extra names more entries to add (for the
// unsafe-path test).
func (e *shEnv) archive(extra ...string) string {
	e.t.Helper()
	src := filepath.Join(e.release, "src")
	_ = os.MkdirAll(src, 0o755)
	e.fakeBins(src)
	osName := map[string]string{"linux": "linux", "darwin": "darwin"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if osName == "" || arch == "" {
		e.t.Skip("the installer does not target this system")
	}
	name := fmt.Sprintf("agentchat-%s-%s.tar.gz", osName, arch)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(entry string, body []byte) {
		_ = tw.WriteHeader(&tar.Header{Name: entry, Mode: 0o755, Size: int64(len(body))})
		_, _ = tw.Write(body)
	}
	for _, b := range installBins {
		body, _ := os.ReadFile(filepath.Join(src, b))
		add("agentchat/"+b, body)
	}
	add("agentchat/README.txt", []byte("not a binary, must not be installed\n"))
	for _, x := range extra {
		add(x, []byte("#!/bin/sh\n"))
	}
	_ = tw.Close()
	_ = gz.Close()
	path := filepath.Join(e.release, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		e.t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	sums := fmt.Sprintf("%x  %s\n", sum, name)
	if err := os.WriteFile(filepath.Join(e.release, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return path
}

// run executes install.sh with no terminal, the way CI or a pipe would.
func (e *shEnv) run(args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{installScript, "--bin-dir", e.bin}, args...)...)
	cmd.Env = []string{
		"HOME=" + e.home,
		"XDG_CONFIG_HOME=" + filepath.Join(e.home, ".config"),
		"XDG_DATA_HOME=" + filepath.Join(e.home, ".local", "share"),
		"XDG_STATE_HOME=" + filepath.Join(e.home, ".local", "state"),
		"PATH=" + e.stubs + ":/usr/bin:/bin",
		"NO_COLOR=1",
	}
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (e *shEnv) installed() []string {
	var out []string
	entries, _ := os.ReadDir(e.bin)
	for _, en := range entries {
		out = append(out, en.Name())
	}
	return out
}

func TestInstallScriptFromALocalFolder(t *testing.T) {
	e := newShEnv(t)
	from := filepath.Join(e.release, "local")
	_ = os.MkdirAll(from, 0o755)
	e.fakeBins(from)
	out, err := e.run("--from", from)
	if err != nil {
		t.Fatalf("install.sh failed: %v\n%s", err, out)
	}
	// The grid: brand line, then mark, ten-cell label, value.
	for _, want := range []string{"  🤖 Agent Chat\n", "  ✓ System     ", "  ✓ Installer  ", "  · Local      ", "  → Next step  Run this in a terminal window to finish setup:", "agentchat-install\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	if strings.ContainsAny(out, "\u2014\u2013") {
		t.Errorf("an em or en dash was printed:\n%s", out)
	}
	if got := strings.Join(e.installed(), " "); got != "agentchat agentchat-install agentchat-mcp agentchat-tray agentchatd" {
		t.Fatalf("installed files: %q", got)
	}
	for _, b := range installBins {
		st, err := os.Stat(filepath.Join(e.bin, b))
		if err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("%s should be installed 0755: %v %v", b, st, err)
		}
	}
	if runtime.GOOS == "linux" {
		unit, err := os.ReadFile(filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service"))
		if err != nil || !strings.Contains(string(unit), "ExecStart="+e.bin+"/agentchatd\n") {
			t.Fatalf("the daemon unit should point at the installed binary: %v\n%s", err, unit)
		}
		log := e.systemctlLog()
		for _, want := range []string{"--user daemon-reload", "--user enable agentchatd.service", "--user restart agentchatd.service"} {
			if !strings.Contains(log, want) {
				t.Errorf("systemctl was not asked to %q:\n%s", want, log)
			}
		}
		handler, _ := os.ReadFile(filepath.Join(e.home, ".local", "share", "applications", "agentchat-url-handler.desktop"))
		if !strings.Contains(string(handler), "Exec="+e.bin+"/agentchat open-url %u") {
			t.Errorf("the URL handler should point at the installed CLI:\n%s", handler)
		}
	}
	// With no terminal the interactive setup must NOT have been started.
	if strings.Contains(out, "ran with") {
		t.Fatalf("install.sh started a binary without a terminal:\n%s", out)
	}
}

func TestInstallScriptPassesServerThrough(t *testing.T) {
	e := newShEnv(t)
	from := filepath.Join(e.release, "local")
	_ = os.MkdirAll(from, 0o755)
	e.fakeBins(from)
	out, err := e.run("--from", from, "--server", "https://chat.acme.test")
	if err != nil {
		t.Fatalf("install.sh failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "agentchat-install --server https://chat.acme.test") {
		t.Fatalf("the self-hosted server should carry into the next step:\n%s", out)
	}
}

func TestInstallScriptVerifiesTheDownload(t *testing.T) {
	e := newShEnv(t)
	e.archive()
	out, err := e.run("--releases", "file://"+e.release)
	if err != nil {
		t.Fatalf("install.sh failed: %v\n%s", err, out)
	}
	if !regexp.MustCompile(`  ✓ Verified   sha256 [0-9a-f]{8}…[0-9a-f]{8}\n`).MatchString(out) {
		t.Fatalf("expected the Verified row with a short checksum:\n%s", out)
	}
	if !regexp.MustCompile(`  ✓ Installer  \d+ MB\n`).MatchString(out) {
		t.Fatalf("expected the Installer row with a size:\n%s", out)
	}
	// Only the known binaries are installed, whatever else is in the archive.
	if got := strings.Join(e.installed(), " "); got != "agentchat agentchat-install agentchat-mcp agentchat-tray agentchatd" {
		t.Fatalf("installed files: %q", got)
	}
}

func TestInstallScriptRefusesABadChecksum(t *testing.T) {
	e := newShEnv(t)
	path := e.archive()
	raw, _ := os.ReadFile(path)
	raw[len(raw)/2] ^= 0xff // one flipped byte
	_ = os.WriteFile(path, raw, 0o644)
	out, err := e.run("--releases", "file://"+e.release)
	if err == nil {
		t.Fatalf("a tampered download must fail:\n%s", out)
	}
	if !strings.Contains(out, "does not match its checksum") || !strings.Contains(out, "Nothing was installed.") {
		t.Fatalf("the failure should be explained:\n%s", out)
	}
	if got := e.installed(); len(got) != 0 {
		t.Fatalf("nothing may be installed from a bad download, found %v", got)
	}
	if e.systemctlLog() != "" {
		t.Fatalf("no service may be touched after a bad download:\n%s", e.systemctlLog())
	}
}

func TestInstallScriptRefusesUnsafeArchivePaths(t *testing.T) {
	e := newShEnv(t)
	e.archive("../escape")
	out, err := e.run("--releases", "file://"+e.release)
	if err == nil || !strings.Contains(out, "unsafe paths") {
		t.Fatalf("an archive that escapes its folder must be refused: %v\n%s", err, out)
	}
	if got := e.installed(); len(got) != 0 {
		t.Fatalf("nothing may be installed, found %v", got)
	}
}

func TestInstallScriptMissingReleaseFailsCleanly(t *testing.T) {
	e := newShEnv(t)
	out, err := e.run("--releases", "file://"+filepath.Join(e.release, "nowhere"))
	if err == nil || !strings.Contains(out, "Could not download") || !strings.Contains(out, "Nothing was installed.") {
		t.Fatalf("a missing release should fail with a clear message: %v\n%s", err, out)
	}
}

// The unit and desktop files install.sh writes must stay identical to the
// committed packaging/linux copies (which a Rust test keeps identical to the
// templates in crates/platform-linux), apart from where the binaries live.
func TestInstallScriptUnitsMatchPackaging(t *testing.T) {
	raw, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	for marker, file := range map[string]string{
		"UNIT_DAEMON": "agentchatd.service",
		"UNIT_TRAY":   "agentchat-tray.service",
		"URL_HANDLER": "agentchat-url-handler.desktop",
	} {
		re := regexp.MustCompile(`(?s)<<` + marker + `\n(.*?)\n` + marker + `\n`)
		m := re.FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("install.sh has no %s block", marker)
		}
		want, err := os.ReadFile(filepath.Join("..", "..", "packaging", "linux", file))
		if err != nil {
			t.Fatal(err)
		}
		got := strings.ReplaceAll(m[1], "$BIN_DIR/", "/usr/bin/") + "\n"
		if got != string(want) {
			t.Errorf("install.sh's %s has drifted from packaging/linux/%s:\n--- install.sh\n%s\n--- packaging\n%s", marker, file, got, want)
		}
	}
}

func TestInstallScriptUpgradesExistingInstallAndSeedsReceipt(t *testing.T) {
	e := newShEnv(t)
	if err := os.MkdirAll(e.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, b := range installBins {
		if err := os.WriteFile(filepath.Join(e.bin, b), []byte("#!/bin/sh\necho old-"+b+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e.archive()
	if err := os.WriteFile(filepath.Join(e.release, "version.txt"), []byte("0.118\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := e.run("--releases", "file://"+e.release, "--server", "https://chat.acme.test")
	if err != nil {
		t.Fatalf("upgrade via install.sh failed: %v\n%s", err, out)
	}
	for _, b := range installBins {
		body, err := os.ReadFile(filepath.Join(e.bin, b))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "old-"+b) || !strings.Contains(string(body), b+" ran with") {
			t.Errorf("%s was not upgraded cleanly: %q", b, string(body))
		}
	}

	var stateDir string
	if runtime.GOOS == "darwin" {
		stateDir = filepath.Join(e.home, "Library", "Application Support", "dev.agentchat.agent-chat", "state")
	} else {
		stateDir = filepath.Join(e.home, ".local", "state", "agent-chat")
	}

	srvRaw, err := os.ReadFile(filepath.Join(stateDir, "server_url"))
	if err != nil {
		t.Fatalf("expected seeded server_url: %v", err)
	}
	if strings.TrimSpace(string(srvRaw)) != "https://chat.acme.test" {
		t.Fatalf("unexpected server_url: %q", string(srvRaw))
	}

	receiptRaw, err := os.ReadFile(filepath.Join(stateDir, "install.json"))
	if err != nil {
		t.Fatalf("expected seeded install.json receipt: %v", err)
	}
	var receipt struct {
		ReceiptVersion int    `json:"receipt_version"`
		Channel        string `json:"channel"`
		BinDir         string `json:"bin_dir"`
		ServerURL      string `json:"server_url"`
		ReleasesURL    string `json:"releases_url"`
		Current        struct {
			Version       string `json:"version"`
			ArchiveSHA256 string `json:"archive_sha256"`
		} `json:"current"`
		Binaries []string `json:"binaries"`
	}
	if err := json.Unmarshal(receiptRaw, &receipt); err != nil {
		t.Fatalf("invalid install.json receipt: %v\n%s", err, string(receiptRaw))
	}
	if receipt.ReceiptVersion != 1 || receipt.Channel != "script" || receipt.BinDir != e.bin {
		t.Errorf("unexpected receipt header: %+v", receipt)
	}
	if receipt.ServerURL != "https://chat.acme.test" || receipt.Current.Version != "0.118" || len(receipt.Current.ArchiveSHA256) != 64 {
		t.Errorf("unexpected receipt metadata: %+v", receipt)
	}
	if len(receipt.Binaries) != len(installBins) {
		t.Errorf("expected %d binaries in receipt, got %v", len(installBins), receipt.Binaries)
	}
}

func TestInstallScriptIsPlainPosixSh(t *testing.T) {
	raw, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(string(raw), "\u2014\u2013") {
		t.Errorf("install.sh must not contain em or en dashes")
	}
	if !strings.HasPrefix(string(raw), "#!/bin/sh\n") {
		t.Fatal("install.sh must start with #!/bin/sh")
	}
	for _, bashism := range []string{"[[", "function ", "local ", "<<<", "${BASH", "echo -e", "source "} {
		for i, l := range strings.Split(string(raw), "\n") {
			if strings.Contains(l, bashism) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
				t.Errorf("install.sh:%d uses %q, which is not POSIX sh: %s", i+1, bashism, l)
			}
		}
	}
	for _, sh := range []string{"sh", "dash", "bash"} {
		if p, err := exec.LookPath(sh); err == nil {
			if out, err := exec.Command(p, "-n", installScript).CombinedOutput(); err != nil {
				t.Errorf("%s -n install.sh: %v\n%s", sh, err, out)
			}
		}
	}
	// No harness config knowledge in the script either.
	for _, banned := range []string{".claude", ".codex", ".gemini", "mcp_config", "settings.json", "config.toml", "mcpServers"} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("install.sh mentions %q: config logic belongs in the agentchat CLI", banned)
		}
	}
}
