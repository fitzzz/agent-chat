//go:build unix

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
var darwinInstallBins = []string{"agentchat", "agentchatd", "agentchat-mcp", "agentchat-install"}

func expectedInstallBins() []string {
	if runtime.GOOS == "darwin" {
		return darwinInstallBins
	}
	return installBins
}

func expectedInstalledLine() string {
	if runtime.GOOS == "darwin" {
		return "agentchat agentchat-install agentchat-mcp agentchatd"
	}
	return "agentchat agentchat-install agentchat-mcp agentchat-tray agentchatd"
}

type shEnv struct {
	t                         *testing.T
	home, bin, stubs, release string
	extra                     []string // more environment for the script, "NAME=value"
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
	return e.archiveWith(nil, extra...)
}

// archiveWith is archive with some binaries' contents replaced.
func (e *shEnv) archiveWith(bodies map[string]string, extra ...string) string {
	e.t.Helper()
	src := filepath.Join(e.release, "src")
	_ = os.MkdirAll(src, 0o755)
	e.fakeBins(src)
	for name, body := range bodies {
		e.write(filepath.Join(src, name), body, 0o755)
	}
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
	return e.runScript(installScript, append([]string{"--bin-dir", e.bin}, args...)...)
}

func (e *shEnv) runScript(script string, args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Env = append([]string{
		"HOME=" + e.home,
		"XDG_CONFIG_HOME=" + filepath.Join(e.home, ".config"),
		"XDG_DATA_HOME=" + filepath.Join(e.home, ".local", "share"),
		"XDG_STATE_HOME=" + filepath.Join(e.home, ".local", "state"),
		"PATH=" + e.stubs + ":/usr/bin:/bin",
		"NO_COLOR=1",
	}, e.extra...)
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
	if got := strings.Join(e.installed(), " "); got != expectedInstalledLine() {
		t.Fatalf("installed files: %q", got)
	}
	for _, b := range expectedInstallBins() {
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
	if got := strings.Join(e.installed(), " "); got != expectedInstalledLine() {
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
		got := m[1]
		got = strings.ReplaceAll(got, "$EXEC_DAEMON", "/usr/bin/agentchatd")
		got = strings.ReplaceAll(got, "$EXEC_TRAY", "/usr/bin/agentchat-tray")
		got = strings.ReplaceAll(got, "$EXEC_CLI", "/usr/bin/agentchat")
		got += "\n"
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
	for _, b := range expectedInstallBins() {
		body, err := os.ReadFile(filepath.Join(e.bin, b))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "old-"+b) || !strings.Contains(string(body), b+" ran with") {
			t.Errorf("%s was not upgraded cleanly: %q", b, string(body))
		}
	}

	// PortablePaths uses etcetera XDG strategy on both Linux and macOS.
	stateDir := filepath.Join(e.home, ".local", "state", "agent-chat")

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
		InstalledAtMs  int64  `json:"installed_at_ms"`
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
	if receipt.InstalledAtMs <= 0 {
		t.Errorf("expected positive installed_at_ms in receipt: %+v", receipt)
	}
	if receipt.ServerURL != "https://chat.acme.test" || receipt.Current.Version != "0.118" || len(receipt.Current.ArchiveSHA256) != 64 {
		t.Errorf("unexpected receipt metadata: %+v", receipt)
	}
	if len(receipt.Binaries) != len(expectedInstallBins()) {
		t.Errorf("expected %d binaries in receipt, got %v", len(expectedInstallBins()), receipt.Binaries)
	}
}

func TestInstallScriptPlistMatchesPackaging(t *testing.T) {
	wantRaw, err := os.ReadFile(filepath.Join("..", "..", "packaging", "macos", "dev.agentchat.daemon.plist.template"))
	if err != nil {
		t.Fatal(err)
	}
	want := string(wantRaw)
	re := regexp.MustCompile(`(?s)<<PLIST_DAEMON\n(.*?)\nPLIST_DAEMON\n`)
	for _, scriptPath := range []string{installScript, hostedScript} {
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		m := re.FindStringSubmatch(string(raw))
		if m == nil {
			t.Fatalf("%s has no PLIST_DAEMON block", scriptPath)
		}
		got := m[1]
		got = strings.ReplaceAll(got, "$XML_DAEMON", "__DAEMON_BIN__")
		got = strings.ReplaceAll(got, "$XML_PATH", "__PATH__")
		got = strings.ReplaceAll(got, "$XML_LOG", "__LOG_PATH__")
		got += "\n"
		if got != want {
			t.Errorf("%s PLIST_DAEMON drifted from packaging/macos/dev.agentchat.daemon.plist.template:\n--- script\n%s\n--- template\n%s", scriptPath, got, want)
		}
	}
}

func TestInstallScriptIsPlainPosixSh(t *testing.T) {
	sourceCmdRe := regexp.MustCompile(`(^|[;&|]\s*)source\s+`)
	for _, scriptPath := range []string{installScript, hostedScript} {
		raw, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(string(raw), "\u2014\u2013") {
			t.Errorf("%s must not contain em or en dashes", scriptPath)
		}
		if !strings.HasPrefix(string(raw), "#!/bin/sh\n") {
			t.Fatalf("%s must start with #!/bin/sh", scriptPath)
		}
		for _, bashism := range []string{"[[", "function ", "local ", "<<<", "${BASH", "echo -e"} {
			for i, l := range strings.Split(string(raw), "\n") {
				if strings.Contains(l, bashism) && !strings.HasPrefix(strings.TrimSpace(l), "#") {
					t.Errorf("%s:%d uses %q, which is not POSIX sh: %s", scriptPath, i+1, bashism, l)
				}
			}
		}
		for i, l := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(l)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			// Allow copy-pasteable zsh PATH hint inside quoted warn output, but forbid shell `source`.
			if strings.Contains(l, "source ~/.zshrc") && strings.HasPrefix(trimmed, `warn "PATH"`) {
				continue
			}
			if sourceCmdRe.MatchString(trimmed) {
				t.Errorf("%s:%d uses \"source \", which is not POSIX sh: %s", scriptPath, i+1, l)
			}
		}
		for _, sh := range []string{"sh", "dash", "bash"} {
			if p, err := exec.LookPath(sh); err == nil {
				if out, err := exec.Command(p, "-n", scriptPath).CombinedOutput(); err != nil {
					t.Errorf("%s -n %s: %v\n%s", sh, scriptPath, err, out)
				}
			}
		}
		// No harness config knowledge in the script either.
		for _, banned := range []string{".claude", ".codex", ".gemini", "mcp_config", "settings.json", "config.toml", "mcpServers"} {
			if strings.Contains(string(raw), banned) {
				t.Errorf("%s mentions %q: config logic belongs in the agentchat CLI", scriptPath, banned)
			}
		}
	}
}

// IP-19: Plain HTTP release URLs must be rejected before any downloader runs.
func TestInstallScriptRejectsPlainHTTPReleaseURL(t *testing.T) {
	e := newShEnv(t)
	out, err := e.run("--releases", "http://insecure.example/releases")
	if err == nil || !strings.Contains(out, "https://") {
		t.Fatalf("plain http release URL must be rejected: %v\n%s", err, out)
	}
	if got := e.installed(); len(got) != 0 {
		t.Fatalf("nothing may be installed on rejected http URL, found %v", got)
	}
}

// IP-20: Local --from checksum verification must cover nested binaries and
// reject unlisted, mismatched, or duplicate binaries before installing.
func TestInstallScriptFromChecksumsNestedAndDuplicates(t *testing.T) {
	e := newShEnv(t)
	from := filepath.Join(e.release, "local-nested")
	nested := filepath.Join(from, "sub")
	_ = os.MkdirAll(nested, 0o755)
	e.fakeBins(from)
	// Move one required binary into a subdirectory and omit it from SHA256SUMS.
	if err := os.Rename(filepath.Join(from, "agentchatd"), filepath.Join(nested, "agentchatd")); err != nil {
		t.Fatal(err)
	}
	var sums strings.Builder
	for _, b := range installBins {
		if b == "agentchatd" {
			continue
		}
		raw, _ := os.ReadFile(filepath.Join(from, b))
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(raw), b)
	}
	_ = os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(sums.String()), 0o644)

	out, err := e.run("--from", from)
	if err == nil || !strings.Contains(out, "checksum") {
		t.Fatalf("unlisted nested binary must fail checksum check: %v\n%s", err, out)
	}
	if len(e.installed()) != 0 {
		t.Fatalf("nothing should be installed on missing nested checksum, got %v", e.installed())
	}

	// Add the matching nested entry; installation should now succeed.
	raw, _ := os.ReadFile(filepath.Join(nested, "agentchatd"))
	fmt.Fprintf(&sums, "%x  sub/agentchatd\n", sha256.Sum256(raw))
	_ = os.WriteFile(filepath.Join(from, "SHA256SUMS"), []byte(sums.String()), 0o644)
	out, err = e.run("--from", from)
	if err != nil {
		t.Fatalf("fully checksummed nested --from should install: %v\n%s", err, out)
	}

	// Duplicate binary names in --from must be rejected.
	e2 := newShEnv(t)
	_ = os.WriteFile(filepath.Join(from, "agentchatd"), raw, 0o755)
	out, err = e2.run("--from", from)
	if err == nil || !strings.Contains(out, "Multiple copies") {
		t.Fatalf("duplicate binary names must fail: %v\n%s", err, out)
	}
}

// IP-22: Archives containing symlinks must be rejected before extraction.
func TestInstallScriptRejectsArchiveSymlinks(t *testing.T) {
	e := newShEnv(t)
	sentinel := filepath.Join(e.home, "secret-sentinel.txt")
	_ = os.WriteFile(sentinel, []byte("DO-NOT-COPY"), 0o600)

	osName := map[string]string{"linux": "linux", "darwin": "darwin"}[runtime.GOOS]
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if osName == "" || arch == "" {
		t.Skip("unsupported OS/arch")
	}
	name := fmt.Sprintf("agentchat-%s-%s.tar.gz", osName, arch)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, b := range installBins {
		if b == "agentchat" {
			_ = tw.WriteHeader(&tar.Header{
				Name:     "agentchat/agentchat",
				Typeflag: tar.TypeSymlink,
				Linkname: sentinel,
				Mode:     0o777,
			})
			continue
		}
		body := []byte("#!/bin/sh\necho ok\n")
		_ = tw.WriteHeader(&tar.Header{Name: "agentchat/" + b, Mode: 0o755, Size: int64(len(body))})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = os.WriteFile(filepath.Join(e.release, name), buf.Bytes(), 0o644)
	sum := sha256.Sum256(buf.Bytes())
	_ = os.WriteFile(filepath.Join(e.release, "SHA256SUMS"), []byte(fmt.Sprintf("%x  %s\n", sum, name)), 0o644)

	out, err := e.run("--releases", "file://"+e.release)
	if err == nil || !strings.Contains(out, "links or special files") {
		t.Fatalf("symlink in archive must be rejected: %v\n%s", err, out)
	}
	if len(e.installed()) != 0 {
		t.Fatalf("nothing may be installed from symlink archive, found %v", e.installed())
	}
}

// IP-27, IP-29, IP-30: Spaces/% in BIN_DIR are escaped cleanly, directory
// collisions fail before writing, and noninteractive output quotes the path.
func TestInstallScriptEscapesSpecialBinDirAndPreflightsDirs(t *testing.T) {
	e := newShEnv(t)
	e.bin = filepath.Join(e.home, "my bin%1")
	from := filepath.Join(e.release, "local")
	_ = os.MkdirAll(from, 0o755)
	e.fakeBins(from)

	out, err := e.run("--from", from, "--server", "https://chat.acme.test")
	if err != nil {
		t.Fatalf("install.sh with spaces and percent failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "'"+e.bin+"/agentchat-install' --server https://chat.acme.test") {
		t.Fatalf("noninteractive handoff must shell-quote custom BIN_DIR:\n%s", out)
	}
	if runtime.GOOS == "linux" {
		unit, err := os.ReadFile(filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service"))
		if err != nil || !strings.Contains(string(unit), `ExecStart="`+filepath.Join(e.home, "my bin%%1", "agentchatd")+`"`) {
			t.Fatalf("systemd ExecStart was not escaped properly: %v\n%s", err, unit)
		}
		handler, err := os.ReadFile(filepath.Join(e.home, ".local", "share", "applications", "agentchat-url-handler.desktop"))
		if err != nil || !strings.Contains(string(handler), `Exec="`+filepath.Join(e.home, "my bin%%1", "agentchat")+`" open-url %u`) {
			t.Fatalf("desktop Exec was not escaped properly: %v\n%s", err, handler)
		}
	}

	// Directory at target binary path must fail before installing anything.
	e2 := newShEnv(t)
	_ = os.MkdirAll(filepath.Join(e2.bin, "agentchat-mcp"), 0o755)
	out, err = e2.run("--from", from)
	if err == nil || !strings.Contains(out, "is a directory") {
		t.Fatalf("directory at binary target must fail preflight: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(e2.bin, "agentchat")); err == nil {
		t.Fatal("preflight failure must not have installed earlier binaries")
	}
}

// IP-66: Service and xdg-mime failures must surface warnings instead of hiding.
func TestInstallScriptSurfacesServiceAndXdgMimeFailures(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd/xdg-mime check is Linux-only")
	}
	e := newShEnv(t)
	// systemctl answers show-environment OK, then fails enable/restart/daemon-reload.
	_ = os.WriteFile(filepath.Join(e.stubs, "systemctl"), []byte("#!/bin/sh\nif [ \"$2\" = \"show-environment\" ]; then exit 0; fi\nexit 1\n"), 0o755)
	_ = os.WriteFile(filepath.Join(e.stubs, "xdg-mime"), []byte("#!/bin/sh\nexit 1\n"), 0o755)
	from := filepath.Join(e.release, "local")
	_ = os.MkdirAll(from, 0o755)
	e.fakeBins(from)

	out, err := e.run("--from", from)
	if err != nil {
		t.Fatalf("service warnings should not abort binary install: %v\n%s", err, out)
	}
	for _, want := range []string{"Could not reload systemd user units", "The background service did not start", "Could not register the agentchat:// link handler"} {
		if !strings.Contains(out, want) {
			t.Errorf("expected warning %q in output:\n%s", want, out)
		}
	}
}

const hostedScript = "../server/resources/install/install.sh"

// fakeHost builds a stand-in for the parts of a machine the scripts look at
// to tell what kind of host they are on, and points e at it.
type fakeHost struct {
	init    string   // name of process 1
	systemd bool     // systemd booted this machine
	homeBox bool     // the user's home is /home/box
	dirs    []string // more directories that exist
}

func (e *shEnv) onHost(h fakeHost) string {
	e.t.Helper()
	if runtime.GOOS != "linux" {
		e.t.Skip("host detection is Linux-only")
	}
	probe := filepath.Join(filepath.Dir(e.stubs), "probe")
	dirs := append([]string{"proc/1"}, h.dirs...)
	if h.systemd {
		dirs = append(dirs, "run/systemd/system")
	}
	if h.homeBox {
		dirs = append(dirs, "home/box")
		e.home = filepath.Join(probe, "home", "box")
		e.bin = filepath.Join(e.home, ".local", "bin")
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(probe, d), 0o755); err != nil {
			e.t.Fatal(err)
		}
	}
	e.write(filepath.Join(probe, "proc", "1", "comm"), h.init+"\n", 0o644)
	e.extra = append(e.extra, "AGENTCHAT_INSTALL_PROBE_ROOT="+probe)
	return probe
}

func (e *shEnv) write(path, body string, mode os.FileMode) {
	e.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		e.t.Fatal(err)
	}
}

// deadSystemctl leaves systemctl on PATH with no user manager behind it.
func (e *shEnv) deadSystemctl() {
	log := filepath.Join(filepath.Dir(e.stubs), "systemctl.log")
	e.write(filepath.Join(e.stubs, "systemctl"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+log+"'\nexit 1\n", 0o755)
}

// localBins puts binaries in a folder. The daemon writes its arguments and
// environment to daemon.log beside that folder, and records a live socket.
func (e *shEnv) localBins() string {
	from := filepath.Join(e.release, "local")
	_ = os.MkdirAll(from, 0o755)
	e.fakeBins(from)
	e.write(filepath.Join(from, "agentchatd"), e.daemonScript(), 0o755)
	return from
}

func (e *shEnv) daemonScript() string {
	return "#!/bin/sh\n{ echo \"args: $*\"; env; } > '" + filepath.Join(filepath.Dir(e.stubs), "daemon.log") + `'
state="$XDG_STATE_HOME/agent-chat"
[ -z "$AGENTCHAT_HOME" ] || state="$AGENTCHAT_HOME/agent-chat/state"
[ -z "$AGENTCHAT_PROFILE" ] || state="$state/profiles/$AGENTCHAT_PROFILE"
mkdir -p "$state"
echo '` + e.liveSocket() + `' > "$state/daemon.endpoint"
`
}

// liveSocket listens on a socket for the rest of the test. Its folder is
// short because socket paths are limited to about a hundred bytes.
func (e *shEnv) liveSocket() string {
	e.t.Helper()
	dir, err := os.MkdirTemp("", "ac")
	if err != nil {
		e.t.Fatal(err)
	}
	path := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = l.Close(); _ = os.RemoveAll(dir) })
	return path
}

func (e *shEnv) daemonLog() string {
	raw, _ := os.ReadFile(filepath.Join(filepath.Dir(e.stubs), "daemon.log"))
	return string(raw)
}

// hostedRelease serves the hosted script's release over loopback and returns
// the script with its template tokens filled in, as the server would.
func (e *shEnv) hostedRelease() string {
	e.t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		e.t.Skip("no curl on this machine")
	}
	path := e.archiveWith(map[string]string{"agentchatd": e.daemonScript()})
	e.write(filepath.Join(filepath.Dir(path), "version.txt"), "0.200\n", 0o644)
	srv := httptest.NewServer(http.FileServer(http.Dir(e.release)))
	e.t.Cleanup(srv.Close)
	raw, err := os.ReadFile(hostedScript)
	if err != nil {
		e.t.Fatal(err)
	}
	script := strings.NewReplacer(
		"__SERVER_URL__", "https://chat.acme.test", "__RELEASES_URL__", srv.URL,
		"__DISPLAY_NAME__", "Agent Chat", "__CLI_BIN__", "agentchat", "__DAEMON_BIN__", "agentchatd",
		"__MCP_BIN__", "agentchat-mcp", "__TRAY_BIN__", "agentchat-tray",
		"__INSTALLER_BIN__", "agentchat-install", "__UPDATER_BIN__", "agentchat-update",
		"__URL_SCHEME__", "agentchat", "__SLUG__", "agentchat").Replace(string(raw))
	if strings.Contains(script, "__") {
		e.t.Fatal("the hosted script has a template token this test does not know, or a stray __")
	}
	out := filepath.Join(filepath.Dir(e.stubs), "hosted.sh")
	e.write(out, script, 0o755)
	return out
}

type receiptFile struct {
	BinDir     string   `json:"bin_dir"`
	Supervisor string   `json:"supervisor"`
	Binaries   []string `json:"binaries"`
}

func (e *shEnv) receipt() receiptFile {
	e.t.Helper()
	raw, err := os.ReadFile(filepath.Join(e.home, ".local", "state", "agent-chat", "install.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	var r receiptFile
	if err := json.Unmarshal(raw, &r); err != nil {
		e.t.Fatalf("invalid install.json: %v\n%s", err, raw)
	}
	return r
}

func (e *shEnv) hostProfile() string {
	return filepath.Join(e.home, ".config", "agent-chat", "host-profile.json")
}

// eachScript runs a test against both install scripts. install runs the
// script under test with the default install folder.
func eachScript(t *testing.T, test func(t *testing.T, e *shEnv, install func(args ...string) (string, error))) {
	t.Run("packaging", func(t *testing.T) {
		e := newShEnv(t)
		test(t, e, func(args ...string) (string, error) {
			return e.runScript(installScript, append([]string{"--from", e.localBins()}, args...)...)
		})
	})
	t.Run("hosted", func(t *testing.T) {
		e := newShEnv(t)
		test(t, e, func(args ...string) (string, error) {
			return e.runScript(e.hostedRelease(), args...)
		})
	})
}

func TestManagedContainerInstall(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "tini", homeBox: true})
		e.deadSystemctl()
		e.extra = append(e.extra, "DISPLAY=:0", "XAI_API_KEY=sk-secret", "AGENTCHAT_MODEL_API_KEY=sk-secret",
			"HTTPS_PROXY=http://user:sk-secret@proxy.test", "NO_PROXY=chat.acme.test",
			"XAI_BOT_ID=sk-secret-bot", "XDG_CURRENT_DESKTOP=XFCE", "TERMINAL=xterm")
		out, err := install("--grokbot", "--server", "https://chat.acme.test")
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}

		st, err := os.Stat(e.hostProfile())
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("host-profile.json should exist with mode 0600: %v %v", st, err)
		}
		raw, _ := os.ReadFile(e.hostProfile())
		var profile struct {
			RuntimeProfile string `json:"runtime_profile"`
		}
		if err := json.Unmarshal(raw, &profile); err != nil || profile.RuntimeProfile != "grokbot" {
			t.Errorf("unexpected host profile: %v\n%s", err, raw)
		}

		r := e.receipt()
		if r.Supervisor != "on_demand" {
			t.Errorf("supervisor is %q, want on_demand", r.Supervisor)
		}
		e.bin = filepath.Join(e.home, ".local", "bin")
		if files := strings.Join(append(e.installed(), r.Binaries...), " "); strings.Contains(files, "tray") {
			t.Errorf("the tray should not be installed: %s", files)
		}
		if log := e.systemctlLog(); log != "" {
			t.Errorf("no desktop service tool should run:\n%s", log)
		}
		if _, err := os.Stat(filepath.Join(e.home, ".config", "systemd")); err == nil {
			t.Error("no systemd unit should be written")
		}

		log := e.daemonLog()
		if !strings.HasPrefix(log, "args: --daemonize\n") {
			t.Errorf("the daemon should be started with --daemonize:\n%s", log)
		}
		for _, want := range []string{"HOME=" + e.home + "\n", "DISPLAY=:0\n", "NO_PROXY=chat.acme.test\n",
			"XAI_BOT_ID=1\n", "XDG_CURRENT_DESKTOP=XFCE\n", "TERMINAL=xterm\n"} {
			if !strings.Contains(log, want) {
				t.Errorf("the daemon should get %q:\n%s", want, log)
			}
		}
		if strings.Contains(log, "sk-secret") {
			t.Errorf("credentials reached the daemon:\n%s", log)
		}

		for _, want := range []string{"Two steps finish the setup:", "agentchat setup --no-browser --server", "agentchat-mcp --grokbot=<bot-name>"} {
			// The hosted script quotes paths, so compare without quotes.
			if !strings.Contains(strings.ReplaceAll(out, "'", ""), want) {
				t.Errorf("output is missing %q:\n%s", want, out)
			}
		}
		for _, bad := range []string{"\u2014", "\u2013", "headless", "unhooked", "! Service", "agentchat-install"} {
			if strings.Contains(out, bad) {
				t.Errorf("output should not contain %q:\n%s", bad, out)
			}
		}
	})
}

func TestManagedContainerRespectsDisabledDaemon(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "tini", homeBox: true})
		e.deadSystemctl()
		e.write(filepath.Join(e.home, ".local", "state", "agent-chat", "daemon.disabled"), "", 0o600)
		if out, err := install("--grokbot"); err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		if log := e.daemonLog(); log != "" {
			t.Errorf("a disabled daemon must not be started:\n%s", log)
		}
	})
}

// A daemon that hands over and then stops is not reported as running.
func TestManagedContainerReportsADaemonThatStops(t *testing.T) {
	e := newShEnv(t)
	e.onHost(fakeHost{init: "tini", homeBox: true})
	e.deadSystemctl()
	from := e.localBins()
	e.write(filepath.Join(from, "agentchatd"), "#!/bin/sh\nexit 0\n", 0o755)
	// A crash can leave this behind.
	e.write(filepath.Join(e.home, ".local", "state", "agent-chat", "daemon.endpoint"), "/nonexistent/d.sock\n", 0o600)
	out, err := e.runScript(installScript, "--from", from, "--grokbot")
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if strings.Contains(out, "Running in the background") || !strings.Contains(out, "The background service did not start.") {
		t.Errorf("the stopped daemon should be reported:\n%s", out)
	}
}

// A trial install into another folder leaves a live bot container alone.
func TestTrialInstallLeavesTheLiveContainerAlone(t *testing.T) {
	e := newShEnv(t)
	e.onHost(fakeHost{init: "tini", homeBox: true, dirs: []string{"workspace/screenshots"}})
	e.deadSystemctl()
	receipt := filepath.Join(e.home, ".local", "state", "agent-chat", "install.json")
	live := fmt.Sprintf("{\n  \"bin_dir\": %q\n}\n", filepath.Join(e.home, ".local", "bin"))
	e.write(receipt, live, 0o600)
	stage := filepath.Join(filepath.Dir(e.stubs), "stage")
	out, err := e.runScript(installScript, "--from", e.localBins(), "--bin-dir", stage)
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(e.hostProfile()); err == nil {
		t.Error("a trial install wrote the live host-profile.json")
	}
	if log := e.daemonLog(); log != "" {
		t.Errorf("a trial install started a daemon:\n%s", log)
	}
	if raw, _ := os.ReadFile(receipt); string(raw) != live {
		t.Errorf("a trial install changed the live receipt:\n%s", raw)
	}
	if _, err := os.Stat(filepath.Join(stage, ".agentchat-state", "install.json")); err != nil {
		t.Errorf("the trial has no receipt of its own: %v", err)
	}
}

// The first-time steps are for first-time installs that go on to the setup.
func TestManagedContainerSkipsTheFirstTimeSteps(t *testing.T) {
	const steps = "Two steps finish the setup:"
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "tini", homeBox: true})
		e.deadSystemctl()
		out, err := install("--grokbot", "--no-setup")
		if err != nil || strings.Contains(out, steps) {
			t.Errorf("--no-setup should end without the steps: %v\n%s", err, out)
		}
	})
	t.Run("upgrade", func(t *testing.T) {
		e := newShEnv(t)
		e.onHost(fakeHost{init: "tini", homeBox: true})
		e.deadSystemctl()
		from := e.localBins()
		// Its help lists --from, so the script hands the upgrade over to it.
		cli := "#!/bin/sh\necho \"--from: $*\"\n"
		e.write(filepath.Join(from, "agentchat"), cli, 0o755)
		e.write(filepath.Join(e.bin, "agentchat"), cli, 0o755)
		out, err := e.runScript(installScript, "--from", from, "--grokbot")
		if err != nil || strings.Contains(out, steps) {
			t.Errorf("an upgrade should end without the steps: %v\n%s", err, out)
		}
	})
}

// AGENTCHAT_HOME and AGENTCHAT_PROFILE move the files the scripts write to
// where the daemon they start looks for them.
func TestManagedContainerFollowsARelocatedInstance(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "tini", homeBox: true})
		e.deadSystemctl()
		root := filepath.Join(filepath.Dir(e.stubs), "volume")
		plain := e.extra
		for _, c := range []struct{ profile, state string }{
			{"", "state"},
			{"lead_2", "state/profiles/lead_2"},
		} {
			e.extra = append(plain[:len(plain):len(plain)], "AGENTCHAT_HOME="+root+"/", "AGENTCHAT_PROFILE="+c.profile)
			out, err := install("--grokbot")
			if err != nil || !strings.Contains(out, "Running in the background") {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			for _, want := range []string{"config/host-profile.json", c.state + "/install.json"} {
				if _, err := os.Stat(filepath.Join(root, "agent-chat", want)); err != nil {
					t.Errorf("profile %q: %v", c.profile, err)
				}
			}
		}
		for _, stray := range []string{".config/agent-chat", ".local/state/agent-chat"} {
			if _, err := os.Stat(filepath.Join(e.home, stray)); err == nil {
				t.Errorf("%s should not be used", stray)
			}
		}
		for _, bad := range []string{"AGENTCHAT_HOME=volume", "AGENTCHAT_HOME=" + root + "/../x", "AGENTCHAT_PROFILE=../x", "AGENTCHAT_PROFILE=-x"} {
			e.extra = append(plain[:len(plain):len(plain)], bad)
			if out, err := install("--grokbot"); err == nil {
				t.Errorf("%s should be refused:\n%s", bad, out)
			}
		}
	})
}

// Everyone else sees the same installer as before, on every kind of host.
func TestStandardInstallNeverMentionsManagedHosts(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "systemd", systemd: true})
		out, err := install()
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		if strings.Contains(strings.ToLower(out), "grokbot") {
			t.Errorf("a standard install mentions grokbot:\n%s", out)
		}
		if !strings.Contains(out, "Run this in a terminal window to finish setup:") {
			t.Errorf("the regular next step is missing:\n%s", out)
		}
		if r := e.receipt(); r.Supervisor != "systemd-user" || len(r.Binaries) != len(installBins) {
			t.Errorf("unexpected receipt: %+v", r)
		}
		if _, err := os.Stat(e.hostProfile()); err == nil {
			t.Error("a standard install must not write a host profile")
		}
		if e.daemonLog() != "" {
			t.Error("systemd starts the daemon here, not the script")
		}
		if log := e.systemctlLog(); !strings.Contains(log, "restart agentchatd.service") {
			t.Errorf("the service should be started:\n%s", log)
		}
	})
	out, err := newShEnv(t).run("--help")
	if err != nil || strings.Contains(strings.ToLower(out), "grokbot") {
		t.Errorf("--help should work and not list the hidden option: %v\n%s", err, out)
	}
}

// systemctl can be installed with no user manager behind it. Then no units
// are written, and the receipt says the daemon is started when needed.
func TestDeadSystemctlMeansOnDemand(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "bash"})
		e.deadSystemctl()
		out, err := install()
		if err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		if r := e.receipt(); r.Supervisor != "on_demand" || len(r.Binaries) != len(installBins) {
			t.Errorf("unexpected receipt: %+v", r)
		}
		if _, err := os.Stat(filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service")); err == nil {
			t.Error("no unit should be written without a user manager")
		}
		if log := e.systemctlLog(); strings.Contains(log, "enable") || strings.Contains(log, "restart") {
			t.Errorf("a dead systemctl should only be asked whether it works:\n%s", log)
		}
		if strings.Contains(strings.ToLower(out), "grokbot") {
			t.Errorf("a standard install mentions grokbot:\n%s", out)
		}
	})
}

// On a systemd computer whose user bus is out of reach (over sudo, say), a
// unit from an earlier install still means systemd runs the daemon.
func TestExistingUnitKeepsSystemdSupervisor(t *testing.T) {
	eachScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.onHost(fakeHost{init: "systemd", systemd: true})
		e.deadSystemctl()
		e.write(filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service"), "[Service]\n", 0o644)
		if out, err := install(); err != nil {
			t.Fatalf("install failed: %v\n%s", err, out)
		}
		if r := e.receipt(); r.Supervisor != "systemd-user" {
			t.Errorf("supervisor is %q, want systemd-user", r.Supervisor)
		}
	})
}

// Which machines count as a managed bot container. The two scripts carry the
// same detection code, so its text must be identical and one of them is run.
func TestManagedHostDetection(t *testing.T) {
	detection := func(path string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok1 := strings.Cut(string(raw), "\nis_managed_host() {\n")
		body, _, ok2 := strings.Cut(rest, "\n}\n")
		if !ok1 || !ok2 {
			t.Fatalf("%s has no is_managed_host", path)
		}
		return body
	}
	if detection(installScript) != detection(hostedScript) {
		t.Error("is_managed_host differs between the two install scripts")
	}

	pin := `{"version": 1, "runtime_profile": "grokbot"}`
	box := fakeHost{init: "tini", homeBox: true, dirs: []string{"workspace/screenshots"}}
	with := func(h fakeHost, change func(*fakeHost)) fakeHost { change(&h); return h }
	for _, c := range []struct {
		name string
		host fakeHost
		pin  bool
		env  []string
		args []string
		want bool
	}{
		{"bot container", box, false, nil, nil, true},
		{"bot container with a desktop session", box, false, []string{"DISPLAY=:0", "DBUS_SESSION_BUS_ADDRESS=unix:path=/x"}, nil, true},
		{"home and vendor variable, no workspace", fakeHost{init: "docker-init", homeBox: true}, false, []string{"XAI_BOT_ID=b1"}, nil, true},
		{"home alone", fakeHost{init: "tini", homeBox: true}, false, nil, nil, false},
		{"devcontainer", fakeHost{init: "tini", dirs: []string{"workspaces/app"}}, false, nil, nil, false},
		{"devcontainer with /workspace", fakeHost{init: "tini", dirs: []string{"workspace"}}, false, nil, nil, false},
		{"devcontainer with /workspace/screenshots", fakeHost{init: "docker-init", dirs: []string{"workspace/screenshots"}}, false, nil, nil, false},
		{"devcontainer with /workspace/browser-cdp", fakeHost{init: "tini", dirs: []string{"workspace/browser-cdp"}}, false, nil, nil, false},
		{"other init", with(box, func(h *fakeHost) { h.init = "bash" }), false, nil, nil, false},
		{"unknown init", with(box, func(h *fakeHost) { h.init = "" }), false, nil, []string{"--grokbot"}, false},
		{"opted out", box, true, []string{"AGENTCHAT_RUNTIME_PROFILE=standard"}, []string{"--grokbot"}, false},
		{"opted out in capitals", box, true, []string{"AGENTCHAT_RUNTIME_PROFILE=STANDARD"}, []string{"--grokbot"}, false},
		{"flag", fakeHost{init: "bash"}, false, nil, []string{"--grokbot"}, true},
		{"variable", fakeHost{init: "bash"}, false, []string{"AGENTCHAT_RUNTIME_PROFILE=grokbot"}, nil, true},
		{"pinned earlier", fakeHost{init: "bash"}, true, nil, nil, true},
		{"systemd wins over everything", with(box, func(h *fakeHost) { h.systemd = true }), true, []string{"AGENTCHAT_RUNTIME_PROFILE=grokbot"}, []string{"--grokbot"}, false},
		{"systemd as process 1", with(box, func(h *fakeHost) { h.init = "systemd" }), true, nil, []string{"--grokbot"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newShEnv(t)
			e.onHost(c.host)
			e.extra = append(e.extra, c.env...)
			if c.pin {
				e.write(e.hostProfile(), pin, 0o600)
			}
			out, err := e.runScript(installScript, append([]string{"--from", e.localBins()}, c.args...)...)
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			if got := strings.Contains(out, "Two steps finish the setup:"); got != c.want {
				t.Errorf("managed = %v, want %v:\n%s", got, c.want, out)
			}
			if !c.want && strings.Contains(strings.ToLower(out), "grokbot") {
				t.Errorf("a standard install mentions grokbot:\n%s", out)
			}
		})
	}
}

// An upgrade hands over to the new CLI, which writes its own receipt. The
// supervisor is added to that receipt whichever JSON tool is around, and an
// older value is replaced.
func TestUpgradeRecordsSupervisorWithAnyJSONTool(t *testing.T) {
	for _, script := range []string{installScript, hostedScript} {
		raw, err := os.ReadFile(script)
		if err != nil {
			t.Fatal(err)
		}
		cut := func(name string) string {
			_, rest, ok1 := strings.Cut(string(raw), "\n"+name+"() {\n")
			body, _, ok2 := strings.Cut(rest, "\n}\n")
			if !ok1 || !ok2 {
				t.Fatalf("%s has no %s", script, name)
			}
			return name + "() {\n" + body + "\n}\n"
		}
		funcs := cut("json_escape") + cut("merge_receipt_metadata")
		for _, tool := range []string{"python3", "node", "jq", "awk"} {
			t.Run(filepath.Base(filepath.Dir(script))+"/"+tool, func(t *testing.T) {
				if _, err := exec.LookPath(tool); err != nil {
					t.Skipf("no %s on this machine", tool)
				}
				receipt := filepath.Join(t.TempDir(), "install.json")
				body := "{\n  \"receipt_version\": 1,\n  \"channel\": \"local\",\n  \"supervisor\": \"systemd-user\",\n  \"previous\": {\n    \"version\": \"0.1\"\n  }\n}\n"
				merge := func(supervisor string) map[string]any {
					// Hide every JSON tool but the one under test.
					sh := "have() { command -v \"$1\" >/dev/null 2>&1; }\n" +
						"command() { if [ \"$1\" = -v ]; then [ \"$2\" = " + tool + " ]; else \"$@\"; fi; }\n" + funcs +
						"merge_receipt_metadata \"$1\" script https://s.test https://r.test https://r.test \"$2\"\n"
					out, err := exec.Command("sh", "-c", sh, "sh", receipt, supervisor).CombinedOutput()
					if err != nil {
						t.Fatalf("merge failed: %v\n%s", err, out)
					}
					raw, _ := os.ReadFile(receipt)
					var got map[string]any
					if err := json.Unmarshal(raw, &got); err != nil {
						t.Fatalf("invalid receipt: %v\n%s", err, raw)
					}
					if got["previous"] == nil || got["channel"] != "script" {
						t.Errorf("the rest of the receipt was not kept:\n%s", raw)
					}
					if n := strings.Count(string(raw), "supervisor"); n > 1 {
						t.Errorf("supervisor appears %d times:\n%s", n, raw)
					}
					return got
				}
				if err := os.WriteFile(receipt, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if got := merge("on_demand")["supervisor"]; got != "on_demand" {
					t.Errorf("supervisor is %v, want on_demand", got)
				}
				if got := merge("")["supervisor"]; got != "on_demand" {
					t.Errorf("an unknown supervisor should leave the old one, got %v", got)
				}
			})
		}
	}
}

// buildTargetArchive writes a tar.gz for an explicit os/arch pair (including optional tray)
// and appends its SHA-256 entry to SHA256SUMS in e.release.
func (e *shEnv) buildTargetArchive(osName, arch string, bodies map[string]string, includeTray bool) (string, string) {
	e.t.Helper()
	src := filepath.Join(e.release, "src-"+osName+"-"+arch)
	_ = os.MkdirAll(src, 0o755)
	bins := darwinInstallBins
	if includeTray {
		bins = installBins
	}
	for _, b := range bins {
		body := "#!/bin/sh\necho " + b + " ran with \"$@\"\n"
		if custom, ok := bodies[b]; ok {
			body = custom
		}
		e.write(filepath.Join(src, b), body, 0o755)
	}
	name := fmt.Sprintf("agentchat-%s-%s.tar.gz", osName, arch)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, b := range bins {
		body, _ := os.ReadFile(filepath.Join(src, b))
		_ = tw.WriteHeader(&tar.Header{Name: b, Mode: 0o755, Size: int64(len(body))})
		_, _ = tw.Write(body)
	}
	_ = tw.Close()
	_ = gz.Close()
	path := filepath.Join(e.release, name)
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		e.t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	sumsPath := filepath.Join(e.release, "SHA256SUMS")
	existing, _ := os.ReadFile(sumsPath)
	entry := fmt.Sprintf("%s  %s\n", sum, name)
	if err := os.WriteFile(sumsPath, append(existing, []byte(entry)...), 0o644); err != nil {
		e.t.Fatal(err)
	}
	return path, sum
}

func (e *shEnv) darwinStubs(unameArch, arm64Sysctl, translatedSysctl, launchctlScript string) (string, string) {
	e.t.Helper()
	root := filepath.Dir(e.stubs)
	xattrLog := filepath.Join(root, "xattr.log")
	launchLog := filepath.Join(root, "launchctl.log")
	e.write(filepath.Join(e.stubs, "uname"), "#!/bin/sh\ncase \"$1\" in\n  -s) echo Darwin ;;\n  -m) echo "+unameArch+" ;;\n  *) echo Darwin ;;\nesac\n", 0o755)
	e.write(filepath.Join(e.stubs, "sysctl"), "#!/bin/sh\nfor a in \"$@\"; do\n  case \"$a\" in\n    hw.optional.arm64) echo "+arm64Sysctl+"; exit 0 ;;\n    sysctl.proc_translated) echo "+translatedSysctl+"; exit 0 ;;\n  esac\ndone\nexit 1\n", 0o755)
	e.write(filepath.Join(e.stubs, "id"), "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo 501; exit 0; fi\necho tester\n", 0o755)
	e.write(filepath.Join(e.stubs, "xattr"), "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+xattrLog+"'\nexit 0\n", 0o755)
	e.write(filepath.Join(e.stubs, "launchctl"), launchctlScript, 0o755)
	return xattrLog, launchLog
}

func (e *shEnv) renderHostedFor(releasesURL string) string {
	e.t.Helper()
	raw, err := os.ReadFile(hostedScript)
	if err != nil {
		e.t.Fatal(err)
	}
	script := strings.NewReplacer(
		"__SERVER_URL__", "https://chat.acme.test", "__RELEASES_URL__", releasesURL,
		"__DISPLAY_NAME__", "Agent Chat", "__CLI_BIN__", "agentchat", "__DAEMON_BIN__", "agentchatd",
		"__MCP_BIN__", "agentchat-mcp", "__TRAY_BIN__", "agentchat-tray",
		"__INSTALLER_BIN__", "agentchat-install", "__UPDATER_BIN__", "agentchat-update",
		"__URL_SCHEME__", "agentchat", "__SLUG__", "agentchat").Replace(string(raw))
	if strings.Contains(script, "__") {
		e.t.Fatal("the hosted script has a stray __ token")
	}
	out := filepath.Join(filepath.Dir(e.stubs), "hosted-darwin.sh")
	e.write(out, script, 0o755)
	return out
}

func eachDarwinScript(t *testing.T, test func(t *testing.T, e *shEnv, install func(args ...string) (string, error))) {
	for _, kind := range []string{"packaging", "hosted"} {
		t.Run(kind, func(t *testing.T) {
			e := newShEnv(t)
			e.bin = filepath.Join(e.home, ".local", "bin")
			e.write(filepath.Join(e.release, "version.txt"), "0.147\n", 0o644)
			if kind == "packaging" {
				test(t, e, func(args ...string) (string, error) {
					return e.runScript(installScript, append([]string{"--releases", "file://" + e.release}, args...)...)
				})
			} else {
				if _, err := exec.LookPath("curl"); err != nil {
					t.Skip("no curl on this machine")
				}
				srv := httptest.NewServer(http.FileServer(http.Dir(e.release)))
				t.Cleanup(srv.Close)
				hosted := e.renderHostedFor(srv.URL)
				test(t, e, func(args ...string) (string, error) {
					return e.runScript(hosted, args...)
				})
			}
		})
	}
}

func TestDarwinRosettaQuarantineLaunchAgentAndZshHint(t *testing.T) {
	eachDarwinScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
		e.buildTargetArchive("darwin", "aarch64", map[string]string{
			"agentchatd": e.daemonScript(),
		}, true)
		root := filepath.Dir(e.stubs)
		launchLog := filepath.Join(root, "launchctl.log")
		attemptFile := filepath.Join(root, "bootstrap.attempts")
		// Simulate Rosetta 2 (uname -m = x86_64, hw.optional.arm64 = 1) and async bootout
		// where the first bootstrap attempt fails and the second succeeds.
		launchStub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + launchLog + "'\n" +
			"if [ \"$1\" = \"bootstrap\" ]; then\n" +
			"  n=0; [ -f '" + attemptFile + "' ] && n=$(cat '" + attemptFile + "')\n" +
			"  n=$((n + 1)); echo \"$n\" > '" + attemptFile + "'\n" +
			"  [ \"$n\" -lt 2 ] && exit 5\n" +
			"fi\nexit 0\n"
		xattrLog, _ := e.darwinStubs("x86_64", "1", "0", launchStub)

		// Pre-create ~/.zshrc so we prove the installer never mutates it.
		zshrc := filepath.Join(e.home, ".zshrc")
		const origZshrc = "# user zshrc\nexport FOO=1\n"
		e.write(zshrc, origZshrc, 0o644)

		out, err := install("--server", "https://chat.acme.test")
		if err != nil {
			t.Fatalf("darwin install failed: %v\n%s", err, out)
		}

		// Rosetta override selected aarch64 and installed 4 core binaries (skipping Day-1 tray).
		if !strings.Contains(out, "macOS aarch64") {
			t.Errorf("expected Rosetta override to select macOS aarch64:\n%s", out)
		}
		if got := strings.Join(e.installed(), " "); strings.Contains(got, "agentchat-tray") {
			t.Errorf("agentchat-tray must be skipped on Day-1 macOS, installed: %q", got)
		}
		for _, wantBin := range darwinInstallBins {
			if _, err := os.Stat(filepath.Join(e.bin, wantBin)); err != nil {
				t.Errorf("missing expected darwin binary %s: %v", wantBin, err)
			}
		}

		// Non-recursive quarantine strip ran individually on each core binary, never -r.
		xlogRaw, err := os.ReadFile(xattrLog)
		if err != nil {
			t.Fatalf("expected xattr invocations: %v", err)
		}
		xlog := string(xlogRaw)
		if strings.Contains(xlog, " -r ") || strings.Contains(xlog, "agentchat-tray") {
			t.Errorf("xattr must be non-recursive and skip tray:\n%s", xlog)
		}
		for _, wantBin := range darwinInstallBins {
			wantCall := "-d com.apple.quarantine "
			found := false
			for _, line := range strings.Split(xlog, "\n") {
				if strings.HasPrefix(line, wantCall) && strings.HasSuffix(line, "/"+wantBin) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected xattr -d com.apple.quarantine for %s in:\n%s", wantBin, xlog)
			}
		}

		// Receipt records launchd-user and excludes tray.
		r := e.receipt()
		if r.Supervisor != "launchd-user" {
			t.Errorf("supervisor = %q, want launchd-user", r.Supervisor)
		}
		if len(r.Binaries) != len(darwinInstallBins) {
			t.Errorf("receipt binaries = %v, want %d core binaries", r.Binaries, len(darwinInstallBins))
		}

		// LaunchAgent plist exists and matches required LaunchAgent keys.
		plistPath := filepath.Join(e.home, "Library", "LaunchAgents", "dev.agentchat.daemon.plist")
		plistRaw, err := os.ReadFile(plistPath)
		if err != nil {
			t.Fatalf("expected LaunchAgent plist: %v", err)
		}
		plist := string(plistRaw)
		for _, want := range []string{
			"<string>dev.agentchat.daemon</string>",
			"<string>" + filepath.Join(e.bin, "agentchatd") + "</string>",
			"<key>SuccessfulExit</key>\n    <false/>",
			"<key>ThrottleInterval</key>\n  <integer>2</integer>",
			"<key>ProcessType</key>\n  <string>Interactive</string>",
			"<key>LimitLoadToSessionType</key>\n  <string>Aqua</string>",
			"/opt/homebrew/bin",
			filepath.Join(e.home, ".local", "state", "agent-chat", "daemon.log"),
		} {
			if !strings.Contains(plist, want) {
				t.Errorf("plist missing %q:\n%s", want, plist)
			}
		}

		// launchctl executed bootout, retried bootstrap, enabled, and kickstarted.
		llogRaw, _ := os.ReadFile(launchLog)
		llog := string(llogRaw)
		for _, want := range []string{
			"print gui/501",
			"bootout gui/501/dev.agentchat.daemon",
			"bootstrap gui/501 " + plistPath,
			"enable gui/501/dev.agentchat.daemon",
			"kickstart -k gui/501/dev.agentchat.daemon",
		} {
			if !strings.Contains(llog, want) {
				t.Errorf("launchctl log missing %q:\n%s", want, llog)
			}
		}
		if count := strings.Count(llog, "bootstrap gui/501 "); count != 2 {
			t.Errorf("expected 2 bootstrap attempts (1 retry), got %d:\n%s", count, llog)
		}

		// Zsh PATH hint is printed verbatim and ~/.zshrc is completely untouched.
		wantHint := `Add ~/.local/bin to your zsh PATH: echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc`
		if !strings.Contains(out, wantHint) {
			t.Errorf("missing zsh PATH hint %q:\n%s", wantHint, out)
		}
		gotZshrc, _ := os.ReadFile(zshrc)
		if string(gotZshrc) != origZshrc {
			t.Errorf("~/.zshrc must never be modified by installer; got %q", string(gotZshrc))
		}
	})
}

func TestDarwinHeadlessAndBootstrapFailureFallbackToOnDemand(t *testing.T) {
	t.Run("headless_ssh", func(t *testing.T) {
		eachDarwinScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
			e.buildTargetArchive("darwin", "x86_64", map[string]string{
				"agentchatd": e.daemonScript(),
			}, false)
			// Real Intel Mac (arm64=0, translated=0) with no GUI launchd domain.
			e.darwinStubs("x86_64", "0", "0", "#!/bin/sh\nexit 1\n")
			out, err := install("--server", "https://chat.acme.test")
			if err != nil {
				t.Fatalf("headless darwin install failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "macOS x86_64") {
				t.Errorf("expected macOS x86_64:\n%s", out)
			}
			if r := e.receipt(); r.Supervisor != "on_demand" {
				t.Errorf("supervisor = %q, want on_demand", r.Supervisor)
			}
			plistPath := filepath.Join(e.home, "Library", "LaunchAgents", "dev.agentchat.daemon.plist")
			if _, err := os.Stat(plistPath); err == nil {
				t.Errorf("headless darwin install must not write LaunchAgent plist")
			}
			if !strings.HasPrefix(e.daemonLog(), "args: --daemonize\n") {
				t.Errorf("expected detached daemon start in headless darwin:\n%s", e.daemonLog())
			}
		})
	})

	t.Run("bootstrap_failure_falls_back", func(t *testing.T) {
		eachDarwinScript(t, func(t *testing.T, e *shEnv, install func(...string) (string, error)) {
			e.buildTargetArchive("darwin", "aarch64", map[string]string{
				"agentchatd": e.daemonScript(),
			}, false)
			// GUI launchd domain answers print, but bootstrap fails (e.g. Background Items disabled).
			launchStub := "#!/bin/sh\nif [ \"$1\" = \"print\" ]; then exit 0; fi\nif [ \"$1\" = \"bootstrap\" ]; then exit 5; fi\nexit 0\n"
			e.darwinStubs("arm64", "1", "0", launchStub)
			out, err := install("--server", "https://chat.acme.test")
			if err != nil {
				t.Fatalf("bootstrap fallback install failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "falling back to on-demand start") {
				t.Errorf("expected fallback warning:\n%s", out)
			}
			if r := e.receipt(); r.Supervisor != "on_demand" {
				t.Errorf("supervisor after bootstrap failure = %q, want on_demand", r.Supervisor)
			}
			if !strings.HasPrefix(e.daemonLog(), "args: --daemonize\n") {
				t.Errorf("expected detached daemon start after bootstrap failure:\n%s", e.daemonLog())
			}
		})
	})
}

func TestMergeReleaseScript(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash on this machine")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 on this machine")
	}
	verRaw, err := os.ReadFile("version.txt")
	if err != nil {
		t.Fatal(err)
	}
	ver := strings.TrimSpace(string(verRaw))
	mergeScript := filepath.Join("..", "..", "packaging", "merge-release.sh")

	makeFixture := func(t *testing.T, dist, target, fragVer string, bins []string, extraEntry string) {
		t.Helper()
		archiveName := fmt.Sprintf("agentchat-%s.tar.gz", target)
		archivePath := filepath.Join(dist, archiveName)
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		binHashes := map[string]string{}
		for _, b := range bins {
			body := []byte("#!/bin/sh\necho " + b + " " + target + "\n")
			_ = tw.WriteHeader(&tar.Header{Name: b, Mode: 0o755, Size: int64(len(body))})
			_, _ = tw.Write(body)
			binHashes[b] = fmt.Sprintf("%x", sha256.Sum256(body))
		}
		if extraEntry != "" {
			body := []byte("junk")
			_ = tw.WriteHeader(&tar.Header{Name: extraEntry, Mode: 0o644, Size: int64(len(body))})
			_, _ = tw.Write(body)
		}
		_ = tw.Close()
		_ = gz.Close()
		if err := os.WriteFile(archivePath, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		frag := map[string]any{
			"manifest_version": 1,
			"version":          fragVer,
			"published_at":     "2026-12-28T00:00:00Z",
			"target":           target,
			"archive":          archiveName,
			"sha256":           fmt.Sprintf("%x", sha256.Sum256(buf.Bytes())),
			"size":             len(buf.Bytes()),
			"binaries":         binHashes,
		}
		raw, _ := json.MarshalIndent(frag, "", "  ")
		if err := os.WriteFile(filepath.Join(dist, "target-"+target+".json"), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Happy path: merges linux-x86_64 (5 bins) + darwin-aarch64 (4 bins).
	dist := t.TempDir()
	makeFixture(t, dist, "linux-x86_64", ver, installBins, "")
	makeFixture(t, dist, "darwin-aarch64", ver, darwinInstallBins, "")
	out, err := exec.Command("bash", mergeScript, dist, "--require", "linux-x86_64,darwin-aarch64").CombinedOutput()
	if err != nil {
		t.Fatalf("merge-release.sh failed: %v\n%s", err, out)
	}
	relRaw, err := os.ReadFile(filepath.Join(dist, "release.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		ManifestVersion int                       `json:"manifest_version"`
		Version         string                    `json:"version"`
		Targets         map[string]map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(relRaw, &manifest); err != nil {
		t.Fatalf("invalid release.json: %v\n%s", err, relRaw)
	}
	if manifest.ManifestVersion != 1 || manifest.Version != ver {
		t.Errorf("unexpected manifest header: %+v", manifest)
	}
	if manifest.Targets["linux-x86_64"] == nil || manifest.Targets["darwin-aarch64"] == nil {
		t.Errorf("expected both targets in release.json: %+v", manifest.Targets)
	}
	sumsRaw, _ := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if !strings.Contains(string(sumsRaw), "agentchat-linux-x86_64.tar.gz") || !strings.Contains(string(sumsRaw), "agentchat-darwin-aarch64.tar.gz") {
		t.Errorf("SHA256SUMS missing merged archives:\n%s", sumsRaw)
	}

	// Missing --require target must fail closed.
	out, err = exec.Command("bash", mergeScript, dist, "--require", "linux-x86_64,darwin-aarch64,darwin-x86_64").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "missing required target") {
		t.Fatalf("expected missing required target failure: %v\n%s", err, out)
	}

	// Version mismatch must fail closed.
	badVer := t.TempDir()
	makeFixture(t, badVer, "linux-x86_64", "0.999", installBins, "")
	out, err = exec.Command("bash", mergeScript, badVer).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "version mismatch") {
		t.Fatalf("expected version mismatch failure: %v\n%s", err, out)
	}

	// AppleDouble ._ entry must fail closed.
	appleDouble := t.TempDir()
	makeFixture(t, appleDouble, "darwin-aarch64", ver, darwinInstallBins, "._agentchat")
	out, err = exec.Command("bash", mergeScript, appleDouble).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "AppleDouble") {
		t.Fatalf("expected AppleDouble failure: %v\n%s", err, out)
	}

	// SHA-256 mismatch must fail closed.
	badSha := t.TempDir()
	makeFixture(t, badSha, "darwin-aarch64", ver, darwinInstallBins, "")
	archPath := filepath.Join(badSha, "agentchat-darwin-aarch64.tar.gz")
	rawArch, _ := os.ReadFile(archPath)
	rawArch[len(rawArch)/2] ^= 0xff
	_ = os.WriteFile(archPath, rawArch, 0o644)
	out, err = exec.Command("bash", mergeScript, badSha).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch failure: %v\n%s", err, out)
	}
}

// runScriptPTY executes a shell script with a real controlling terminal so
// `[ -t 1 ]` and `/dev/tty` behave identically to an interactive terminal.
func (e *shEnv) runScriptPTY(script string, args ...string) (string, error) {
	e.t.Helper()
	py := ""
	for _, cand := range []string{"/usr/bin/python3", "/usr/local/bin/python3", "/opt/homebrew/bin/python3"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			py = cand
			break
		}
	}
	if py == "" {
		var err error
		py, err = exec.LookPath("python3")
		if err != nil {
			e.t.Skip("no python3 on this machine for PTY test")
		}
	}
	helper := `import os, pty, select, sys
pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh"] + sys.argv[1:])
chunks = []
while True:
    r, _, _ = select.select([fd], [], [], 30.0)
    if not r:
        break
    try:
        data = os.read(fd, 4096)
    except OSError:
        break
    if not data:
        break
    chunks.append(data)
_, status = os.waitpid(pid, 0)
os.close(fd)
sys.stdout.buffer.write(b"".join(chunks))
if os.WIFEXITED(status):
    sys.exit(os.WEXITSTATUS(status))
sys.exit(1)
`
	cmdArgs := append([]string{"-c", helper, script}, args...)
	cmd := exec.Command(py, cmdArgs...)
	cmd.Env = append([]string{
		"HOME=" + e.home,
		"XDG_CONFIG_HOME=" + filepath.Join(e.home, ".config"),
		"XDG_DATA_HOME=" + filepath.Join(e.home, ".local", "share"),
		"XDG_STATE_HOME=" + filepath.Join(e.home, ".local", "state"),
		"PATH=" + e.stubs + ":/usr/bin:/bin",
		"NO_COLOR=1",
	}, e.extra...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestConsentFirstParityBetweenInstallScripts(t *testing.T) {
	extractFn := func(path, name string) string {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok1 := strings.Cut(string(raw), "\n"+name+"() {\n")
		body, _, ok2 := strings.Cut(rest, "\n}\n")
		if !ok1 || !ok2 {
			t.Fatalf("%s has no %s()", path, name)
		}
		return body
	}
	for _, fn := range []string{"stop_staged_daemon", "is_device_configured", "is_interactive_tty"} {
		if extractFn(installScript, fn) != extractFn(hostedScript, fn) {
			t.Errorf("%s() differs between packaging/install.sh and apps/server/resources/install/install.sh", fn)
		}
	}
}

func TestConsentFirstInteractiveFlow(t *testing.T) {
	type scenario struct {
		name string
		mode string // "quit_welcome", "cancel_signin", "commit"
	}
	for _, sc := range []scenario{
		{"quit_before_signin", "quit_welcome"},
		{"cancel_during_signin_cleans_ephemeral_daemon", "cancel_signin"},
		{"complete_signin_and_commit_install", "commit"},
	} {
		t.Run(sc.name, func(t *testing.T) {
			for _, kind := range []string{"packaging", "hosted"} {
				t.Run(kind, func(t *testing.T) {
					e := newShEnv(t)
					e.bin = filepath.Join(e.home, ".local", "bin")
					root := filepath.Dir(e.stubs)
					markerLog := filepath.Join(root, "installer-args.log")
					ephemeralPIDFile := filepath.Join(root, "ephemeral.pid")
					commitDirFile := filepath.Join(root, "commit.dir")

					// Stand-in agentchat-install that verifies it runs from a temp
					// staging folder with ZERO writes to ~/.local/bin, optionally
					// starts an ephemeral staged daemon, and either aborts or commits.
					fakeInstaller := fmt.Sprintf(`#!/bin/sh
set -eu
printf '%%s\n' "$*" > '%s'
agentchat_bin=""
commit_script=""
installed_bin=""
while [ $# -gt 0 ]; do
  case "$1" in
    --agentchat-bin) agentchat_bin="$2"; shift 2 ;;
    --install-commit) commit_script="$2"; shift 2 ;;
    --installed-bin) installed_bin="$2"; shift 2 ;;
    --server) shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$commit_script" ] || { echo "missing --install-commit" >&2; exit 2; }
[ -x "$commit_script" ] || { echo "commit script not executable" >&2; exit 2; }
[ ! -e "$installed_bin" ] || { echo "installed binary already exists before consent!" >&2; exit 3; }
dirname "$commit_script" > '%s'
stage_dir=$(dirname "$agentchat_bin")
mode='%s'
if [ "$mode" = "quit_welcome" ]; then
  exit 0
fi
# Simulate Sign-in spawning the ephemeral staged daemon and creating state/data dirs.
mkdir -p "$XDG_STATE_HOME/agent-chat" "$XDG_DATA_HOME/agent-chat" "$XDG_CONFIG_HOME/agent-chat"
echo "ephemeral" > "$XDG_STATE_HOME/agent-chat/ephemeral.marker"
"$stage_dir/agentchatd" --ephemeral-test >/dev/null 2>&1 &
echo "$!" > '%s'
sleep 0.1
if [ "$mode" = "cancel_signin" ]; then
  exit 0
fi
# Commit mode: run the commit hook, then verify installed_bin now exists!
"$commit_script"
[ -x "$installed_bin" ] || { echo "installed binary missing after commit" >&2; exit 4; }
exit 0
`, markerLog, commitDirFile, sc.mode, ephemeralPIDFile)

					fakeDaemon := "#!/bin/sh\nif [ \"$1\" = \"--ephemeral-test\" ]; then\n  sleep 60\n  exit 0\nfi\n" + e.daemonScript()

					var out string
					var err error
					if kind == "packaging" {
						e.archiveWith(map[string]string{
							"agentchat-install": fakeInstaller,
							"agentchatd":        fakeDaemon,
						})
						e.write(filepath.Join(e.release, "version.txt"), "0.148\n", 0o644)
						out, err = e.runScriptPTY(installScript, "--releases", "file://"+e.release, "--server", "https://chat.acme.test")
					} else {
						if _, lookErr := exec.LookPath("curl"); lookErr != nil {
							t.Skip("no curl on this machine")
						}
						e.archiveWith(map[string]string{
							"agentchat-install": fakeInstaller,
							"agentchatd":        fakeDaemon,
						})
						e.write(filepath.Join(e.release, "version.txt"), "0.148\n", 0o644)
						srv := httptest.NewServer(http.FileServer(http.Dir(e.release)))
						t.Cleanup(srv.Close)
						hosted := e.renderHostedFor(srv.URL)
						out, err = e.runScriptPTY(hosted)
					}
					if err != nil {
						t.Fatalf("interactive %s (%s) failed: %v\n%s", kind, sc.mode, err, out)
					}

					// Temp staging dir must always be cleaned up after install.sh exits.
					if stageTmpRaw, rerr := os.ReadFile(commitDirFile); rerr == nil {
						stageTmp := strings.TrimSpace(string(stageTmpRaw))
						if stageTmp != "" {
							if _, serr := os.Stat(stageTmp); serr == nil {
								t.Errorf("temp staging dir %s was not cleaned up", stageTmp)
							}
						}
					}

					if sc.mode == "quit_welcome" || sc.mode == "cancel_signin" {
						// Machine must be 100% untouched!
						if _, serr := os.Stat(e.bin); serr == nil {
							t.Errorf("~/.local/bin must not exist when aborted (%s), found %v", sc.mode, e.installed())
						}
						for _, p := range []string{
							filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service"),
							filepath.Join(e.home, "Library", "LaunchAgents", "dev.agentchat.daemon.plist"),
							filepath.Join(e.home, ".config", "agent-chat"),
							filepath.Join(e.home, ".local", "state", "agent-chat"),
							filepath.Join(e.home, ".local", "share", "agent-chat"),
						} {
							if _, serr := os.Stat(p); serr == nil {
								t.Errorf("aborted install (%s) left behind %s", sc.mode, p)
							}
						}
						if log := e.systemctlLog(); strings.Contains(log, "enable") || strings.Contains(log, "restart") || strings.Contains(log, "daemon-reload") {
							t.Errorf("aborted install (%s) mutated systemd:\n%s", sc.mode, log)
						}
						if sc.mode == "cancel_signin" {
							pidRaw, perr := os.ReadFile(ephemeralPIDFile)
							if perr != nil {
								t.Fatalf("expected ephemeral daemon PID file: %v", perr)
							}
							if pid := atoi(string(pidRaw)); pid != 0 && processAlive(pid) {
								t.Fatalf("ephemeral staged daemon (pid %d) survived abort", pid)
							}
						}
						return
					}

					// Commit mode: ephemeral daemon stopped, binaries + receipt + service installed!
					pidRaw, perr := os.ReadFile(ephemeralPIDFile)
					if perr != nil {
						t.Fatalf("expected ephemeral daemon PID file: %v", perr)
					}
					if pid := atoi(string(pidRaw)); pid != 0 && processAlive(pid) {
						t.Fatalf("ephemeral staged daemon (pid %d) should be stopped before persistent service starts", pid)
					}
					for _, b := range expectedInstallBins() {
						if _, serr := os.Stat(filepath.Join(e.bin, b)); serr != nil {
							t.Errorf("missing committed binary %s: %v", b, serr)
						}
					}
					if kind == "hosted" {
						if _, serr := os.Stat(filepath.Join(e.bin, "agentchat-update")); serr != nil {
							t.Errorf("hosted commit missing agentchat-update wrapper: %v", serr)
						}
					}
					r := e.receipt()
					if r.BinDir != e.bin || len(r.Binaries) != len(expectedInstallBins()) {
						t.Errorf("unexpected committed receipt: %+v", r)
					}
					if runtime.GOOS == "linux" {
						if _, serr := os.Stat(filepath.Join(e.home, ".config", "systemd", "user", "agentchatd.service")); serr != nil {
							t.Errorf("expected systemd unit after commit: %v", serr)
						}
						if log := e.systemctlLog(); !strings.Contains(log, "restart agentchatd.service") {
							t.Errorf("expected systemctl restart after commit:\n%s", log)
						}
					}
				})
			}
		})
	}
}

func TestConsentFirstDarwinLaunchAgentNotWrittenBeforeCommit(t *testing.T) {
	for _, commit := range []bool{false, true} {
		name := "abort_leaves_mac_untouched"
		if commit {
			name = "commit_installs_launchagent"
		}
		t.Run(name, func(t *testing.T) {
			for _, kind := range []string{"packaging", "hosted"} {
				t.Run(kind, func(t *testing.T) {
					e := newShEnv(t)
					e.bin = filepath.Join(e.home, ".local", "bin")
					root := filepath.Dir(e.stubs)
					launchLog := filepath.Join(root, "launchctl.log")
					launchStub := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + launchLog + "'\nexit 0\n"
					e.darwinStubs("arm64", "1", "0", launchStub)

					installerBody := "#!/bin/sh\nexit 0\n"
					if commit {
						installerBody = `#!/bin/sh
set -eu
commit_script=""
while [ $# -gt 0 ]; do
  case "$1" in
    --install-commit) commit_script="$2"; shift 2 ;;
    *) shift ;;
  esac
done
"$commit_script"
`
					}
					e.buildTargetArchive("darwin", "aarch64", map[string]string{
						"agentchat-install": installerBody,
						"agentchatd":        e.daemonScript(),
					}, true)
					e.write(filepath.Join(e.release, "version.txt"), "0.148\n", 0o644)

					var out string
					var err error
					if kind == "packaging" {
						out, err = e.runScriptPTY(installScript, "--releases", "file://"+e.release, "--server", "https://chat.acme.test")
					} else {
						if _, lookErr := exec.LookPath("curl"); lookErr != nil {
							t.Skip("no curl on this machine")
						}
						srv := httptest.NewServer(http.FileServer(http.Dir(e.release)))
						t.Cleanup(srv.Close)
						hosted := e.renderHostedFor(srv.URL)
						out, err = e.runScriptPTY(hosted)
					}
					if err != nil {
						t.Fatalf("darwin consent-first (%s/%v) failed: %v\n%s", kind, commit, err, out)
					}

					plistPath := filepath.Join(e.home, "Library", "LaunchAgents", "dev.agentchat.daemon.plist")
					llogRaw, _ := os.ReadFile(launchLog)
					llog := string(llogRaw)
					if !commit {
						if _, serr := os.Stat(plistPath); serr == nil {
							t.Fatal("aborted macOS install must NOT create LaunchAgent plist")
						}
						if _, serr := os.Stat(e.bin); serr == nil {
							t.Fatalf("aborted macOS install must NOT create ~/.local/bin, found %v", e.installed())
						}
						if strings.Contains(llog, "bootstrap") || strings.Contains(llog, "kickstart") {
							t.Fatalf("aborted macOS install must NOT load LaunchAgent:\n%s", llog)
						}
						return
					}

					if _, serr := os.Stat(plistPath); serr != nil {
						t.Fatalf("committed macOS install missing LaunchAgent plist: %v", serr)
					}
					for _, want := range []string{"bootstrap gui/501 " + plistPath, "kickstart -k gui/501/dev.agentchat.daemon"} {
						if !strings.Contains(llog, want) {
							t.Errorf("committed macOS install missing launchctl %q:\n%s", want, llog)
						}
					}
					for _, b := range darwinInstallBins {
						if _, serr := os.Stat(filepath.Join(e.bin, b)); serr != nil {
							t.Errorf("missing committed macOS binary %s: %v", b, serr)
						}
					}
					if _, serr := os.Stat(filepath.Join(e.bin, "agentchat-tray")); serr == nil {
						t.Error("agentchat-tray must still be skipped on Day-1 macOS")
					}
					if r := e.receipt(); r.Supervisor != "launchd-user" {
						t.Errorf("supervisor = %q, want launchd-user", r.Supervisor)
					}
				})
			}
		})
	}
}

func TestRerunOnUnconfiguredVsConfiguredInstall(t *testing.T) {
	for _, kind := range []string{"packaging", "hosted"} {
		t.Run(kind, func(t *testing.T) {
			setupStubs := func(t *testing.T, connected bool) (*shEnv, string, string) {
				t.Helper()
				e := newShEnv(t)
				e.bin = filepath.Join(e.home, ".local", "bin")
				root := filepath.Dir(e.stubs)
				instMarker := filepath.Join(root, "setup-launched")
				statusJSON := `{"contract_version":1,"running":false,"connected":false,"server_url":null}`
				if connected {
					statusJSON = `{"contract_version":1,"running":true,"connected":true,"server_url":"https://chat.acme.test"}`
				}
				cliBody := "#!/bin/sh\nif [ \"$1\" = \"status\" ] && [ \"$2\" = \"--json\" ]; then\n  printf '%s\\n' '" + statusJSON + "'\n  exit 0\nfi\necho cli \"$@\"\n"
				instBody := "#!/bin/sh\necho \"$*\" > '" + instMarker + "'\nexit 0\n"
				// Pre-install binaries (simulating --no-setup or an earlier install).
				for _, b := range expectedInstallBins() {
					body := "#!/bin/sh\necho old\n"
					if b == "agentchat" {
						body = cliBody
					}
					e.write(filepath.Join(e.bin, b), body, 0o755)
				}
				e.archiveWith(map[string]string{
					"agentchat":         cliBody,
					"agentchat-install": instBody,
				})
				e.write(filepath.Join(e.release, "version.txt"), "0.148\n", 0o644)
				var script string
				if kind == "packaging" {
					script = installScript
				} else {
					if _, err := exec.LookPath("curl"); err != nil {
						t.Skip("no curl on this machine")
					}
					srv := httptest.NewServer(http.FileServer(http.Dir(e.release)))
					t.Cleanup(srv.Close)
					script = e.renderHostedFor(srv.URL)
				}
				return e, script, instMarker
			}

			// 1. Unconfigured + TTY -> upgrades AND launches agentchat-install!
			e1, script1, marker1 := setupStubs(t, false)
			var args1 []string
			if kind == "packaging" {
				args1 = []string{"--releases", "file://" + e1.release, "--server", "https://chat.acme.test"}
			}
			out, err := e1.runScriptPTY(script1, args1...)
			if err != nil {
				t.Fatalf("unconfigured TTY re-run failed: %v\n%s", err, out)
			}
			if _, serr := os.Stat(marker1); serr != nil {
				t.Fatalf("unconfigured TTY re-run MUST launch agentchat-install instead of silently exiting:\n%s", out)
			}

			// 2. Unconfigured + non-TTY -> upgrades AND prints Next step setup command!
			e2, script2, marker2 := setupStubs(t, false)
			var args2 []string
			if kind == "packaging" {
				args2 = []string{"--releases", "file://" + e2.release, "--server", "https://chat.acme.test"}
			}
			out, err = e2.runScript(script2, args2...)
			if err != nil {
				t.Fatalf("unconfigured non-TTY re-run failed: %v\n%s", err, out)
			}
			if !strings.Contains(out, "Run this in a terminal window to finish setup:") {
				t.Fatalf("unconfigured non-TTY re-run must print exact setup command:\n%s", out)
			}
			if _, serr := os.Stat(marker2); serr == nil {
				t.Fatal("non-TTY re-run must not execute agentchat-install")
			}

			// 3. Unconfigured + --no-setup -> upgrades cleanly without launching setup!
			e3, script3, marker3 := setupStubs(t, false)
			args3 := []string{"--no-setup"}
			if kind == "packaging" {
				args3 = append([]string{"--releases", "file://" + e3.release}, args3...)
			}
			out, err = e3.runScriptPTY(script3, args3...)
			if err != nil {
				t.Fatalf("unconfigured --no-setup re-run failed: %v\n%s", err, out)
			}
			if _, serr := os.Stat(marker3); serr == nil {
				t.Fatal("--no-setup must never launch agentchat-install")
			}

			// 4. Configured/signed-in + TTY -> upgrades smoothly WITHOUT launching setup!
			e4, script4, marker4 := setupStubs(t, true)
			var args4 []string
			if kind == "packaging" {
				args4 = []string{"--releases", "file://" + e4.release, "--server", "https://chat.acme.test"}
			}
			out, err = e4.runScriptPTY(script4, args4...)
			if err != nil {
				t.Fatalf("configured TTY re-run failed: %v\n%s", err, out)
			}
			if _, serr := os.Stat(marker4); serr == nil {
				t.Fatalf("configured TTY re-run must NOT reopen agentchat-install:\n%s", out)
			}
			if !strings.Contains(out, "Updated") {
				t.Errorf("configured TTY re-run should print Updated summary:\n%s", out)
			}
		})
	}
}
