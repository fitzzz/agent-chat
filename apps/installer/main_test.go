package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func receipt(m *model) []string {
	var out []string
	for _, l := range receiptLines(m) {
		out = append(out, ansi.Strip(l))
	}
	return out
}

func bare(t *testing.T, o options) *model {
	t.Helper()
	d := newDemoBackend()
	d.pace = 0
	m := newModel(d, o)
	t.Cleanup(m.cancel)
	return m
}

// The lines left in the shell keep Prototype 1's grid (two-space indent,
// mark, ten-cell label, value) and only ever say what is true.
func TestShellExitSummaries(t *testing.T) {
	// Quit before anything happened.
	m := bare(t, options{})
	got := receipt(m)
	if len(got) != 3 || got[1] != "  · Closed     Nothing was changed. Run it again any time." {
		t.Fatalf("closed summary: %q", got)
	}

	// Finished.
	m = bare(t, options{})
	m.completed, m.mutated = true, true
	got = receipt(m)
	want := []string{
		"",
		"  ✓ Ready      Agent Chat is ready on this PC",
		"",
		"  → Next step  Copy and paste the message below to one of your agents:",
		"               " + sharePrompt,
		"",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("ready summary:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Signed in during this run, then quit: "nothing was changed" would be untrue.
	m = bare(t, options{})
	m.signedNow = true
	if got := receipt(m)[1]; got != "  · Closed     Signed in. Nothing else was changed. Run it again any time." {
		t.Fatalf("signed-in summary: %q", got)
	}

	// Staged install quit before Apply commits: install.sh cleans up the ephemeral session.
	m = newModel(&cliBackend{bin: "/tmp/staged/agentchat", commitCmd: "/tmp/commit.sh"}, options{})
	t.Cleanup(m.cancel)
	m.signedNow = true
	if got := receipt(m)[1]; got != "  · Closed     Nothing was changed. Run it again any time." {
		t.Fatalf("staged uncommitted summary: %q", got)
	}

	// Quit after Apply started writing.
	m = bare(t, options{})
	m.mutated = true
	if got := receipt(m)[1]; !strings.HasPrefix(got, "  · Closed     Setup stopped part way.") {
		t.Fatalf("part-way summary: %q", got)
	}

	// A rehearsal never claims this PC is ready.
	m = bare(t, options{demo: true})
	m.completed = true
	if got := strings.Join(receipt(m), "\n"); strings.Contains(got, "Ready") || !strings.Contains(got, "· Demo       Nothing was changed.") {
		t.Fatalf("demo summary: %q", got)
	}

	// A manual step is handed over with the CLI's reason and snippet.
	m = bare(t, options{})
	m.completed = true
	m.apply.manual = []manualStep{{name: "Cursor", reason: "the file is read-only", snippet: "{\n  \"a\": 1\n}"}}
	got = receipt(m)
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "  ! By hand    Cursor: the file is read-only") || !strings.Contains(joined, "               {\n                 \"a\": 1\n               }") {
		t.Fatalf("manual step summary:\n%s", joined)
	}

	// Harness version warnings and restart note appear calmly in the receipt.
	m = bare(t, options{})
	m.completed, m.mutated = true, true
	m.apply.restartNote = "Restart open agent sessions to load Agent Chat."
	m.apply.warnings = []applyWarning{{
		harness: "agy",
		message: "Antigravity 1.5.24 (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo; upgrade to >= 1.5.27.",
		fix:     "agy update",
	}}
	got = receipt(m)
	joined = strings.Join(got, "\n")
	for _, want := range []string{
		"  · Restart    Restart open agent sessions to load Agent Chat.",
		"  ! Warning    Antigravity 1.5.24",
		"               agy update",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warning/restart summary missing %q:\n%s", want, joined)
		}
	}
}

func TestShellSummariesFitEightyColumnsWithNoDashes(t *testing.T) {
	variants := []func(*model){
		func(m *model) {},
		func(m *model) { m.completed, m.mutated = true, true },
		func(m *model) { m.signedNow = true },
		func(m *model) { m.serverSwitched = true },
		func(m *model) { m.mutated = true },
		func(m *model) { m.demo = true },
		func(m *model) {
			m.completed, m.mutated = true, true
			m.apply.restartNote = "Restart open agent sessions to load Agent Chat."
			m.apply.warnings = []applyWarning{{
				harness: "agy",
				message: "Antigravity 1.5.24 (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo and blocks matching tool calls on hook error; upgrade to >= 1.5.27 and restart open sessions.",
				fix:     "agy update",
			}}
		},
	}
	for i, v := range variants {
		m := bare(t, options{})
		v(m)
		for _, l := range receipt(m) {
			if w := ansi.StringWidth(l); w > 79 {
				t.Errorf("variant %d: %d cells wide, would wrap at 80 columns: %q", i, w, l)
			}
			if strings.ContainsAny(l, "\u2014\u2013") {
				t.Errorf("variant %d: em or en dash in %q", i, l)
			}
			// The value column is the same on every row.
			if len([]rune(l)) > 15 && strings.TrimSpace(l) != "" && l[:2] != "  " {
				t.Errorf("variant %d: row is not on the two-space grid: %q", i, l)
			}
		}
	}
	th := newTheme(true)
	if got := ansi.Strip(shellRow(th, "✓", "System", "Linux x86_64")); got != "  ✓ System     Linux x86_64" {
		t.Fatalf("grid row: %q", got)
	}
	if got := ansi.Strip(brandLine(th)); got != "  🤖 Agent Chat" {
		t.Fatalf("brand line: %q", got)
	}
}

func TestVersionMatchesVersionTxt(t *testing.T) {
	raw, err := os.ReadFile("version.txt")
	if err != nil {
		t.Fatalf("read version.txt: %v", err)
	}
	want := strings.TrimSpace(string(raw))
	if want == "" {
		t.Fatal("version.txt is empty")
	}
	if version != want {
		t.Fatalf("embedded version = %q, want %q", version, want)
	}
	if versionTag != "v"+want {
		t.Fatalf("versionTag = %q, want %q", versionTag, "v"+want)
	}
	binPath := filepath.Join(t.TempDir(), brandSelf)
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}
	verOut, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("--version failed: %v\n%s", err, string(verOut))
	}
	got := strings.TrimSpace(string(verOut))
	wantLine := brandSelf + " " + want
	if got != wantLine {
		t.Fatalf("--version output = %q, want %q", got, wantLine)
	}
}
