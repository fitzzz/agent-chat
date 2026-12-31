package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tests run the real cliBackend against a fake agentchat: this test
// binary itself, re-executed with FAKE_AGENTCHAT_DIR set. It speaks the same
// JSON contract as the Rust CLI (apps/cli), keeps its state in that
// directory, and logs every call, so the tests can check each subprocess
// contract end to end without touching a real config or account.

const fakeEnv = "FAKE_AGENTCHAT_DIR"

func TestMain(m *testing.M) {
	if dir := os.Getenv(fakeEnv); dir != "" {
		os.Exit(fakeCLI(dir, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// fakeState is everything the fake remembers between calls.
type fakeState struct {
	Contract                  int                 `json:"contract"`
	SignedIn                  bool                `json:"signed_in"`
	Running                   bool                `json:"running"`
	Server                    string              `json:"server"`
	Default                   string              `json:"default"`
	Clients                   []fakeClient        `json:"clients"`
	Setup                     string              `json:"setup"`        // ok, error, hang, manual
	Blocked                   []string            `json:"blocked"`      // harnesses whose files are read-only
	BlockedPaired             bool                `json:"blocked_pair"` // emit a companion hooks edit alongside blocked MCP
	StaleOnce                 bool                `json:"stale_once"`   // the first apply reports a stale plan
	ApplyError                string              `json:"apply_error,omitempty"`
	ApplyBadJSON              bool                `json:"apply_bad_json,omitempty"`
	PlanPadBytes              int                 `json:"plan_pad_bytes,omitempty"`
	DoctorFail                bool                `json:"doctor_fail"` // doctor reports a failed check
	DoctorFailures            []Finding           `json:"doctor_failures,omitempty"`
	DoctorWarnings            []Finding           `json:"doctor_warnings,omitempty"`
	PlanNotes                 map[string][]string `json:"plan_notes,omitempty"`
	PlanWarnings              map[string][]string `json:"plan_warnings,omitempty"`
	PlanFixes                 map[string]string   `json:"plan_fixes,omitempty"`
	RestartNote               string              `json:"restart_note,omitempty"`
	LastPlan                  string              `json:"last_plan"`
	Attachments               *bool               `json:"attachments,omitempty"`
	AttachmentPolicy          string              `json:"attachment_policy,omitempty"`
	AttachmentsUnsupported    bool                `json:"attachments_unsupported,omitempty"`
	AttachmentsMethodNotFound bool                `json:"attachments_method_not_found,omitempty"`
	AttachmentsError          string              `json:"attachments_error,omitempty"`
}

type fakeClient struct {
	ID              string `json:"id"`
	Name            string `json:"display_name"`
	Detected        bool   `json:"detected"`
	Configured      bool   `json:"configured"`
	HooksSupported  *bool  `json:"hooks_supported,omitempty"`
	HooksConfigured *bool  `json:"hooks_configured,omitempty"`
	HooksIncomplete bool   `json:"hooks_incomplete,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	ClaudeChannel   bool   `json:"claude_channel,omitempty"`
}

const fakeDefaultServer = "https://cloud.agentchat.test"

func defaultFakeState() fakeState {
	return fakeState{
		Contract: 1, Default: fakeDefaultServer, Setup: "ok",
		Clients: []fakeClient{
			{ID: "agy", Name: "Antigravity", Detected: true},
			{ID: "claude", Name: "Claude Code", Detected: true},
			{ID: "codex", Name: "Codex", Detected: true},
			{ID: "opencode", Name: "OpenCode", Detected: true},
			{ID: "cursor", Name: "Cursor", Detected: true},
			{ID: "zed", Name: "Zed"},
			{ID: "gemini", Name: "Gemini CLI"},
		},
	}
}

func loadFake(dir string) fakeState {
	s := defaultFakeState()
	if raw, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		s = fakeState{}
		_ = json.Unmarshal(raw, &s)
	}
	return s
}

func saveFake(dir string, s fakeState) {
	raw, _ := json.MarshalIndent(s, "", "  ")
	_ = os.WriteFile(filepath.Join(dir, "state.json"), raw, 0o600)
}

// stdinKind says what the fake was handed on stdin: the installer must pass
// its own terminal to sign-in, a pipe to clients apply, and nothing to the
// read-only commands.
func stdinKind() string {
	st, err := os.Stdin.Stat()
	if err != nil {
		return "none"
	}
	switch mode := st.Mode(); {
	case mode&os.ModeNamedPipe != 0:
		return "pipe"
	case mode&os.ModeCharDevice != 0:
		if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(null, st) {
			return "null"
		}
		return "tty"
	case mode.IsRegular():
		return "handle"
	}
	return "other"
}

func fakeCLI(dir string, args []string) int {
	logf, _ := os.OpenFile(filepath.Join(dir, "calls.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	fmt.Fprintf(logf, "%s\tstdin=%s\n", strings.Join(args, " "), stdinKind())
	logf.Close()

	s := loadFake(dir)
	out := func(v interface{}) int {
		raw, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(raw))
		return 0
	}
	fail := func(code int, msg string) int {
		fmt.Fprintln(os.Stderr, "agentchat: "+msg)
		return code
	}
	has := func(flag string) bool {
		for _, a := range args {
			if a == flag {
				return true
			}
		}
		return false
	}
	value := func(flag string) string {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	ids := func(flag string) []string {
		out := []string{}
		if v := value(flag); v != "" {
			out = strings.Split(v, ",")
		}
		return out
	}
	isSettingsAttachments := len(args) >= 3 && args[0] == "settings" && args[1] == "attachments" && (args[2] == "on" || args[2] == "off")
	if !has("--json") && !(len(args) > 0 && args[0] == "doctor") {
		return fail(2, "the fake only speaks --json")
	}
	cmd := strings.Join(args, " ")

	switch {
	case cmd == "settings show --json":
		if s.AttachmentsUnsupported {
			fmt.Fprintln(os.Stderr, "error: unrecognized subcommand 'settings'")
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "Usage: agentchat <COMMAND>")
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "For more information, try '--help'.")
			return 2
		}
		policy := s.AttachmentPolicy
		if policy == "" {
			if s.Attachments != nil && !*s.Attachments {
				policy = "disabled"
			} else {
				policy = "allow_own_computer_workspace"
			}
		}
		return out(map[string]interface{}{
			"contract_version":            s.Contract,
			"daemon_running":              s.Running,
			"allow_own_computer_actions":  false,
			"restrict_reads_to_workspace": false,
			"attachment_outbound_policy":  policy,
		})

	case isSettingsAttachments:
		if s.AttachmentsUnsupported {
			fmt.Fprintln(os.Stderr, "error: unrecognized subcommand 'settings'")
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "Usage: agentchat <COMMAND>")
			fmt.Fprintln(os.Stderr, "")
			fmt.Fprintln(os.Stderr, "For more information, try '--help'.")
			return 2
		}
		if s.AttachmentsMethodNotFound {
			return fail(1, "RPC error -32601: Method not found")
		}
		if s.AttachmentsError != "" {
			return fail(1, s.AttachmentsError)
		}
		on := args[2] == "on"
		s.Attachments = &on
		if on {
			s.AttachmentPolicy = "allow_own_computer_workspace"
		} else {
			s.AttachmentPolicy = "disabled"
		}
		saveFake(dir, s)
		return 0

	case cmd == "status --json":
		var server interface{}
		if s.Server != "" {
			server = s.Server
		}
		var account interface{}
		if s.SignedIn {
			account = "Fitz"
		}
		return out(map[string]interface{}{
			"contract_version": s.Contract, "running": s.Running, "connected": s.SignedIn,
			"server_url": server, "default_server_url": s.Default, "account": account,
			"active_sessions": 0, "pending_holds": 0, "paused": false,
		})

	case cmd == "clients list --json":
		var clients []map[string]interface{}
		for _, c := range s.Clients {
			hs := true
			if c.HooksSupported != nil {
				hs = *c.HooksSupported
			}
			hc := c.Configured
			if c.HooksConfigured != nil {
				hc = *c.HooksConfigured
			}
			item := map[string]interface{}{
				"id": c.ID, "display_name": c.Name, "detected": c.Detected, "configured": c.Configured,
				"hooks_supported": hs, "hooks_configured": hc, "provenance": "verified_binary",
				"files": []map[string]interface{}{{"role": "mcp", "path": "/fake/" + c.ID, "real_path": "/fake/" + c.ID,
					"exists": true, "readonly": false, "status": "valid"}},
			}
			if c.Disabled {
				item["disabled"] = true
			}
			if c.HooksIncomplete {
				item["hooks_incomplete"] = true
			}
			if c.ClaudeChannel {
				item["claude_channel"] = true
			}
			if c.Detected {
				item["binary"] = map[string]interface{}{"name": c.ID, "path": "/fake/bin/" + c.ID, "version": "1.0.0"}
			}
			clients = append(clients, item)
		}
		return out(map[string]interface{}{"contract_version": s.Contract, "workspace": false, "clients": clients})

	case len(args) >= 2 && args[0] == "clients" && args[1] == "plan":
		enable, disable := ids("--enable"), ids("--disable")
		if len(enable)+len(disable) == 0 {
			return fail(2, "provide at least one `--enable <ids>` or `--disable <ids>`")
		}
		edits := []map[string]interface{}{}
		blocked := false
		add := func(id, action string) {
			e := map[string]interface{}{
				"harness": id, "path": "/fake/" + id, "real_path": "/fake/" + id, "action": action,
				"before_sha256": "aa", "after_sha256": "bb", "deltas": []interface{}{},
			}
			for _, b := range s.Blocked {
				if b == id {
					blocked = true
					e["action"] = "blocked"
					e["blocked"] = map[string]string{
						"reason":         "the file is managed by Nix and is read-only",
						"manual_snippet": "{\n  \"mcpServers\": { \"agent-chat\": { \"command\": \"agentchat-mcp\" } }\n}",
					}
				}
			}
			if action != "delete" {
				if ns := s.PlanNotes[id]; len(ns) > 0 {
					e["notes"] = ns
				}
			}
			if ws := s.PlanWarnings[id]; len(ws) > 0 {
				e["warnings"] = ws
			}
			if fix := s.PlanFixes[id]; fix != "" {
				e["fix_command"] = fix
			}
			edits = append(edits, e)
			if s.BlockedPaired && e["action"] == "blocked" {
				edits = append(edits, map[string]interface{}{
					"harness": id, "path": "/fake/" + id + "-hooks", "real_path": "/fake/" + id + "-hooks", "action": action,
					"before_sha256": "aa", "after_sha256": "bb", "deltas": []interface{}{},
				})
			}
		}
		for _, id := range enable {
			add(id, "update")
		}
		for _, id := range disable {
			add(id, "delete")
		}
		plan := map[string]interface{}{
			"contract_version": s.Contract, "workspace": false, "claude_channel": has("--claude-channel"),
			"enable": enable, "disable": disable, "has_blocked": blocked, "edits": edits,
		}
		if s.RestartNote != "" && len(enable) > 0 {
			plan["restart_note"] = s.RestartNote
		}
		raw, _ := json.MarshalIndent(plan, "", "  ")
		payload := string(raw) + "\n"
		if s.PlanPadBytes > 0 {
			payload = strings.Repeat(" ", s.PlanPadBytes) + payload
		}
		s.LastPlan = payload
		saveFake(dir, s)
		fmt.Print(payload)
		return 0

	case cmd == "clients apply --plan-stdin --yes --json":
		raw, _ := io.ReadAll(os.Stdin)
		if string(raw) != s.LastPlan {
			return fail(2, "the plan on stdin is not the exact bytes that were printed")
		}
		var plan struct {
			Enable, Disable []string
			HasBlocked      bool `json:"has_blocked"`
		}
		if json.Unmarshal(raw, &plan) != nil {
			return fail(2, "invalid plan")
		}
		if plan.HasBlocked {
			return fail(2, "plan contains blocked read-only targets; resolve them or apply manual snippets first")
		}
		if s.ApplyError != "" {
			return fail(1, s.ApplyError)
		}
		if s.StaleOnce {
			s.StaleOnce = false
			saveFake(dir, s)
			return fail(2, "stale plan: files on disk changed since planning (re-run `agentchat clients plan`)")
		}
		set := func(list []string, on bool) {
			for _, id := range list {
				for i := range s.Clients {
					if s.Clients[i].ID == id {
						s.Clients[i].Configured = on
						s.Clients[i].Disabled = false
						s.Clients[i].HooksIncomplete = false
						if on {
							if s.Clients[i].HooksSupported == nil || *s.Clients[i].HooksSupported {
								yes := true
								s.Clients[i].HooksConfigured = &yes
							}
						} else {
							no := false
							s.Clients[i].HooksConfigured = &no
							s.Clients[i].ClaudeChannel = false
						}
					}
				}
			}
		}
		set(plan.Enable, true)
		set(plan.Disable, false)
		saveFake(dir, s)
		if s.ApplyBadJSON {
			fmt.Println("{not-valid-json")
			return 0
		}
		return out(map[string]interface{}{
			"contract_version": s.Contract, "tx_id": "tx-1", "backup_dir": "/fake/backups/tx-1",
			"updated_paths": plan.Enable, "removed_paths": plan.Disable,
		})

	case cmd == "doctor --json":
		findings := []map[string]interface{}{
			{"ok": true, "severity": "ok", "category": "state", "code": "state_dir", "message": "state directory /fake/state"},
			{"ok": true, "severity": "ok", "category": "daemon", "code": "daemon_answers", "message": "agentchatd answers"},
		}
		for _, c := range s.Clients {
			if c.Configured {
				findings = append(findings, map[string]interface{}{"ok": true, "severity": "ok", "category": "client",
					"harness": c.ID, "code": c.ID + "_mcp_ok", "message": c.ID + " config is coherent"})
			}
		}
		for _, w := range s.DoctorWarnings {
			item := map[string]interface{}{
				"ok": true, "severity": "warn", "category": "client",
				"harness": w.Harness, "code": w.Code, "message": w.Message,
			}
			if w.FixCommand != "" {
				item["fix_command"] = w.FixCommand
			}
			findings = append(findings, item)
		}
		if s.DoctorFail {
			findings = append(findings, map[string]interface{}{"ok": false, "severity": "fail", "category": "daemon",
				"code": "peers_connected", "message": "connected to peers", "fix_command": "agentchat setup"})
		}
		for _, f := range s.DoctorFailures {
			item := map[string]interface{}{
				"ok": false, "severity": "fail", "category": f.Category,
				"harness": f.Harness, "code": f.Code, "message": f.Message,
			}
			if f.FixCommand != "" {
				item["fix_command"] = f.FixCommand
			}
			findings = append(findings, item)
		}
		unhealthy := s.DoctorFail || len(s.DoctorFailures) > 0
		raw, _ := json.MarshalIndent(map[string]interface{}{
			"contract_version": s.Contract, "healthy": !unhealthy, "findings": findings,
		}, "", "  ")
		fmt.Println(string(raw))
		if unhealthy {
			return fail(1, "some checks failed") // the real CLI exits non-zero too
		}
		return 0

	case len(args) >= 2 && args[0] == "setup":
		if k := stdinKind(); k == "null" || k == "pipe" {
			return fail(2, "`agentchat setup` needs an interactive terminal: approvals and settings can't be scripted")
		}
		w := bufio.NewWriter(os.Stdout)
		emit := func(v map[string]interface{}) {
			raw, _ := json.Marshal(v)
			w.Write(append(raw, '\n'))
			w.Flush()
		}
		server := value("--server")
		if server == "" {
			if s.SignedIn {
				emit(map[string]interface{}{"event": "already_signed_in", "account": "fitz@example.test", "server": s.Server, "device_fp": "123 456"})
				return 0
			}
			server = s.Default
		}
		emit(map[string]interface{}{"event": "connecting", "server": server})
		s.Running = true
		if server != "" && s.Server != "" && !sameServerOrigin(server, s.Server) {
			// Mirror real daemon set_server: switching origins clears the old enrollment first.
			s.SignedIn = false
			s.Server = server
		}
		saveFake(dir, s)
		switch s.Setup {
		case "error":
			emit(map[string]interface{}{"event": "error", "message": "sign-in was declined"})
			return fail(1, "sign-in was declined")
		case "hang":
			emit(map[string]interface{}{"event": "browser_opened", "url": server + "/link?code=WXYZ-1234", "fallback_code": "WXYZ-1234", "callback": true})
			_ = os.WriteFile(filepath.Join(dir, "setup.pid"), []byte(fmt.Sprint(os.Getpid())), 0o600)
			time.Sleep(time.Hour)
			return 0
		case "manual":
			emit(map[string]interface{}{"event": "browser_opened", "url": server + "/link?code=WXYZ-1234", "fallback_code": "WXYZ-1234", "callback": false})
		default:
			emit(map[string]interface{}{"event": "browser_opened", "url": server + "/link?code=WXYZ-1234", "fallback_code": "WXYZ-1234", "callback": true})
		}
		s.SignedIn, s.Server = true, server
		saveFake(dir, s)
		emit(map[string]interface{}{"event": "signed_in", "account": "fitz@example.test", "server": server, "device_fp": "123 456"})
		return 0
	}
	return fail(2, "unknown command: "+cmd)
}

// fake is a handle on one fake agentchat for a test.
type fake struct {
	t   *testing.T
	dir string
	be  *cliBackend
}

// newFake prepares a fake agentchat and a real cliBackend pointed at it.
func newFake(t *testing.T, edit func(*fakeState)) *fake {
	t.Helper()
	dir := t.TempDir()
	s := defaultFakeState()
	if edit != nil {
		edit(&s)
	}
	saveFake(dir, s)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Stand-in for the person's terminal: a regular file handle, which the
	// fake can tell apart from "nothing" and from a pipe.
	tty, err := os.Create(filepath.Join(dir, "terminal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tty.Close() })
	t.Setenv(fakeEnv, dir)
	return &fake{t: t, dir: dir, be: &cliBackend{bin: self, tty: tty}}
}

func (f *fake) state() fakeState { return loadFake(f.dir) }

// calls returns every command line the fake received, with its stdin kind.
func (f *fake) calls() []string {
	raw, _ := os.ReadFile(filepath.Join(f.dir, "calls.log"))
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// mutating reports the calls that change this PC.
func (f *fake) mutating() []string {
	var out []string
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "setup") || strings.HasPrefix(c, "clients apply") || strings.HasPrefix(c, "settings attachments") {
			out = append(out, c)
		}
	}
	return out
}

func (f *fake) called(prefix string) bool {
	for _, c := range f.calls() {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}
