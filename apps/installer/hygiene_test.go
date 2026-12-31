package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func sources(t *testing.T, includeTests bool) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		if !includeTests && strings.HasSuffix(f, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[f] = string(raw)
	}
	return out
}

// The installer and its bootstrap never use an em or en dash, on screen, in
// a shell summary, in a comment or in a test.
func TestNoEmOrEnDashAnywhere(t *testing.T) {
	check := func(name, text string) {
		for i, l := range strings.Split(text, "\n") {
			if strings.ContainsAny(l, "\u2014\u2013") {
				t.Errorf("%s:%d has an em or en dash: %s", name, i+1, strings.TrimSpace(l))
			}
		}
	}
	for name, text := range sources(t, true) {
		check(name, text)
	}
	for _, p := range []string{"../../packaging/install.sh", "go.mod"} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		check(p, string(raw))
	}
}

// Law L5 and docs/rules/harness-configs.md Section 4: zero config logic in
// Go. The installer must not know where any harness keeps its config, must
// not parse or write one, and must not talk to the daemon directly. This
// test fails the build if any of that creeps in.
func TestZeroConfigLogicInGo(t *testing.T) {
	forbidden := []struct{ what, pattern string }{
		{"a harness config path", `[~/"]\.(claude|codex|gemini|cursor|zed|agents)\b|\.config/|opencode\.json|mcp_config|settings\.json|hooks\.json|config\.toml|mcp\.json`},
		{"a harness config key", `mcpServers|mcp_servers|context_servers|PreToolUse|SessionStart`},
		{"an env override that belongs to the CLI", `CLAUDE_CONFIG_DIR|CODEX_HOME|GEMINI_CLI_HOME|CURSOR_CONFIG_DIR|OPENCODE_CONFIG|XDG_CONFIG_HOME|ANTIGRAVITY_`},
		{"a TOML or JSONC library", `"github\.com/[^"]*(toml|jsonc|hujson)[^"]*"`},
		{"writing, moving or linking a file", `os\.(WriteFile|Create|OpenFile|Rename|Remove|RemoveAll|Symlink|Link|Mkdir|MkdirAll|Chmod|Readlink|Lstat)\b|ioutil\.`},
		{"reading a file", `os\.(ReadFile|Open|ReadDir)\b`},
		{"a raw socket or IPC connection", `"net"|net\.Dial|net\.Listen|"net/http"|daemon\.sock|ipc\.cookie`},
		{"detecting a harness itself", `exec\.LookPath\("(claude|codex|agy|antigravity|cursor|cursor-agent|opencode|gemini|zed|zeditor)"\)`},
	}
	for name, text := range sources(t, false) {
		for _, f := range forbidden {
			// seen_features.go is the sole file allowed to read/write the
			// installer's own seen-features.json state file (not a harness config).
			if name == "seen_features.go" && (f.what == "writing, moving or linking a file" || f.what == "reading a file") {
				continue
			}
			re := regexp.MustCompile(f.pattern)
			for i, l := range strings.Split(text, "\n") {
				if re.MatchString(l) {
					t.Errorf("%s:%d contains %s, which belongs in the agentchat CLI: %s", name, i+1, f.what, strings.TrimSpace(l))
				}
			}
		}
	}
	// The only programs the installer ever starts are the agentchat CLI and
	// a desktop clipboard tool.
	re := regexp.MustCompile(`exec\.(Command|CommandContext)\(`)
	n := 0
	for name, text := range sources(t, false) {
		for i, l := range strings.Split(text, "\n") {
			if re.MatchString(l) {
				n++
				if name != "cli.go" && name != "clipboard.go" {
					t.Errorf("%s:%d starts a process outside the CLI backend: %s", name, i+1, strings.TrimSpace(l))
				}
			}
		}
	}
	if n != 2 {
		t.Errorf("expected exactly 2 places that start a process (the CLI and the clipboard), found %d", n)
	}
}

// Every command the installer can send is one of the documented CLI
// commands, and nothing else.
func TestOnlyDocumentedCommandsAreSent(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Clients[2].Configured = true })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter")
	press(m, "down", "down", "space", "enter") // Codex off -> Attachments
	press(m, "enter")                          // Attachments -> Apply
	finishApply(t, m)
	allowed := []*regexp.Regexp{
		regexp.MustCompile(`^status --json$`),
		regexp.MustCompile(`^setup( --server \S+)? --json$`),
		regexp.MustCompile(`^clients list --json$`),
		regexp.MustCompile(`^clients plan( --enable [a-z,]+)?( --disable [a-z,]+)?( --claude-channel)? --json$`),
		regexp.MustCompile(`^clients apply --plan-stdin --yes --json$`),
		regexp.MustCompile(`^settings show --json$`),
		regexp.MustCompile(`^settings attachments (on|off) --json$`),
		regexp.MustCompile(`^doctor --json$`),
	}
	seen := map[string]bool{}
	for _, c := range f.calls() {
		line := strings.SplitN(c, "\t", 2)[0]
		ok := false
		for _, re := range allowed {
			ok = ok || re.MatchString(line)
		}
		if !ok {
			t.Errorf("an undocumented command was sent: %q", line)
		}
		seen[strings.Join(strings.Fields(line)[:min(2, len(strings.Fields(line)))], " ")] = true
	}
	for _, want := range []string{"status --json", "setup --server", "clients list", "clients plan", "clients apply", "settings attachments", "doctor --json"} {
		if !seen[want] {
			t.Errorf("the journey never sent %q (saw %v)", want, fmt.Sprint(seen))
		}
	}
}
