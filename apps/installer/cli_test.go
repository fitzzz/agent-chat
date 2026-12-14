package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// These tests check every live subprocess contract between the installer and
// the agentchat CLI: the exact command line, what is on stdin, and how the
// JSON that comes back is read.

func bg() context.Context { return context.Background() }

func wantCall(t *testing.T, f *fake, want string) {
	t.Helper()
	for _, c := range f.calls() {
		if c == want {
			return
		}
	}
	t.Fatalf("expected the call %q, got:\n  %s", want, strings.Join(f.calls(), "\n  "))
}

func TestStatusStoppedAndSignedIn(t *testing.T) {
	f := newFake(t, nil)
	s, err := f.be.Status(bg())
	if err != nil {
		t.Fatal(err)
	}
	if s.SignedIn() || s.Running || s.ServerURL != "" || s.DefaultServerURL != fakeDefaultServer {
		t.Fatalf("a stopped daemon should read as not signed in: %+v", s)
	}
	wantCall(t, f, "status --json\tstdin=null")

	f = newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, "https://chat.acme.test" })
	s, err = f.be.Status(bg())
	if err != nil {
		t.Fatal(err)
	}
	if !s.SignedIn() || s.ServerURL != "https://chat.acme.test" {
		t.Fatalf("expected a signed-in status: %+v", s)
	}
}

func TestSettingsShowAndSetters(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Reads = true })
	s, err := f.be.Settings(bg())
	if err != nil {
		t.Fatal(err)
	}
	if s.AllowOwnComputerActions || !s.RestrictReadsWorkspace {
		t.Fatalf("settings were not read from the CLI: %+v", s)
	}
	wantCall(t, f, "settings show --json\tstdin=null")

	on, err := f.be.SetOwnComputerActions(bg(), true)
	if err != nil || !on {
		t.Fatalf("own-computer-actions on: %v %v", on, err)
	}
	off, err := f.be.SetWorkspaceOnlyReads(bg(), false)
	if err != nil || off {
		t.Fatalf("workspace-only-reads off: %v %v", off, err)
	}
	// Both setters must see the person's own terminal on stdin (Law L9).
	wantCall(t, f, "settings own-computer-actions on --json\tstdin=handle")
	wantCall(t, f, "settings workspace-only-reads off --json\tstdin=handle")
	if st := f.state(); !st.Own || st.Reads {
		t.Fatalf("the CLI did not record the settings: %+v", st)
	}
}

func TestSetterRefusalIsReported(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.OwnRefused = true })
	_, err := f.be.SetOwnComputerActions(bg(), true)
	if err == nil || err.Error() != "user presence was not verified" {
		t.Fatalf("expected the CLI's own reason, got %v", err)
	}
}

func TestClientsListDrivesEverything(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Clients[1].Configured = true })
	l, err := f.be.Clients(bg())
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Clients) != 7 {
		t.Fatalf("expected the CLI's 7 harnesses, got %d", len(l.Clients))
	}
	if c := l.Clients[1]; c.ID != "claude" || c.Name() != "Claude Code" || !c.Detected || !c.Configured {
		t.Fatalf("claude was not read correctly: %+v", c)
	}
	if c := l.Clients[5]; c.ID != "zed" || c.Detected || c.Selectable() {
		t.Fatalf("zed should be listed but not selectable: %+v", c)
	}
	wantCall(t, f, "clients list --json\tstdin=null")
}

func TestPlanThenApplyPipesThePlanVerbatim(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Clients[2].Configured = true })
	plan, err := f.be.Plan(bg(), []string{"agy", "claude"}, []string{"codex"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.HasBlocked || len(plan.Edits) != 3 || len(plan.Raw) == 0 {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	wantCall(t, f, "clients plan --enable agy,claude --disable codex --json\tstdin=null")

	// The fake refuses any plan that is not byte-for-byte what it printed.
	if _, err := f.be.Apply(bg(), plan); err != nil {
		t.Fatalf("apply: %v", err)
	}
	wantCall(t, f, "clients apply --plan-stdin --yes --json\tstdin=pipe")
	st := f.state()
	if !st.Clients[0].Configured || !st.Clients[1].Configured || st.Clients[2].Configured {
		t.Fatalf("apply did not connect agy+claude and disconnect codex: %+v", st.Clients)
	}
}

func TestBlockedPlanCarriesReasonAndSnippet(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Blocked = []string{"cursor"} })
	plan, err := f.be.Plan(bg(), []string{"agy", "cursor"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !plan.HasBlocked || strings.Join(plan.blockedIDs(), ",") != "cursor" {
		t.Fatalf("expected cursor to be blocked: %+v", plan)
	}
	var b *PlanBlocked
	for _, e := range plan.Edits {
		if e.Harness == "cursor" {
			b = e.Blocked
		}
	}
	if b == nil || !strings.Contains(b.Reason, "read-only") || !strings.Contains(b.ManualSnippet, "agentchat-mcp") {
		t.Fatalf("the blocker's reason and snippet were lost: %+v", b)
	}
	if _, err := f.be.Apply(bg(), plan); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("the CLI must refuse a blocked plan, got %v", err)
	}
}

func TestDoctorReportWinsOverExitCode(t *testing.T) {
	f := newFake(t, nil)
	r, err := f.be.Doctor(bg())
	if err != nil || !r.Healthy || len(r.Findings) == 0 {
		t.Fatalf("healthy doctor: %+v %v", r, err)
	}
	wantCall(t, f, "doctor --json\tstdin=null")

	f = newFake(t, func(s *fakeState) { s.DoctorFail = true })
	r, err = f.be.Doctor(bg())
	if err != nil {
		t.Fatalf("a failed check exits non-zero but still prints its report: %v", err)
	}
	if r.Healthy {
		t.Fatal("expected an unhealthy report")
	}
	last := r.Findings[len(r.Findings)-1]
	if last.OK || last.FixCommand != "agentchat setup" || last.Category != "daemon" {
		t.Fatalf("the failed finding and its fix were lost: %+v", last)
	}
}

func collect(f *fake, server string) ([]SetupEvent, error) {
	var evs []SetupEvent
	err := f.be.Setup(bg(), server, func(ev SetupEvent) { evs = append(evs, ev) })
	return evs, err
}

func names(evs []SetupEvent) string {
	var n []string
	for _, e := range evs {
		n = append(n, e.Event)
	}
	return strings.Join(n, ",")
}

func TestSetupCloudStreamsEvents(t *testing.T) {
	f := newFake(t, nil)
	evs, err := collect(f, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := names(evs); got != "connecting,browser_opened,signed_in" {
		t.Fatalf("events: %s", got)
	}
	if !evs[1].Callback || evs[1].FallbackCode != "WXYZ-1234" || evs[2].Account != "fitz@example.test" || evs[2].Server != fakeDefaultServer {
		t.Fatalf("event fields were not read: %+v", evs)
	}
	// The default server takes no --server flag, and stdin is the terminal.
	wantCall(t, f, "setup --json\tstdin=handle")
}

func TestSetupSelfHostedPassesServer(t *testing.T) {
	f := newFake(t, nil)
	evs, err := collect(f, "https://chat.acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if evs[0].Server != "https://chat.acme.test" || evs[len(evs)-1].Server != "https://chat.acme.test" {
		t.Fatalf("the self-hosted server was not used: %+v", evs)
	}
	wantCall(t, f, "setup --server https://chat.acme.test --json\tstdin=handle")
	if f.state().Server != "https://chat.acme.test" {
		t.Fatal("the CLI did not sign in to the self-hosted server")
	}
}

func TestSetupAlreadySignedIn(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	evs, err := collect(f, "")
	if err != nil || names(evs) != "already_signed_in" {
		t.Fatalf("events: %s err: %v", names(evs), err)
	}
}

func TestSetupManualWhenNoBrowser(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Setup = "manual" })
	evs, err := collect(f, "")
	if err != nil {
		t.Fatal(err)
	}
	if evs[1].Event != evBrowserOpened || evs[1].Callback || !strings.Contains(evs[1].URL, "/link?code=") {
		t.Fatalf("the no-browser event was not read: %+v", evs[1])
	}
}

func TestSetupErrorEvent(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Setup = "error" })
	evs, err := collect(f, "")
	if err == nil || err.Error() != "sign-in was declined" {
		t.Fatalf("expected the CLI's error message, got %v", err)
	}
	if got := names(evs); got != "connecting" {
		t.Fatalf("the error event should become the returned error, events: %s", got)
	}
}

func atoi(s string) int {
	n := 0
	for _, r := range strings.TrimSpace(s) {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func TestContractVersionMismatchIsRefused(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Contract = 2 })
	if _, err := f.be.Status(bg()); err == nil || !strings.Contains(err.Error(), "contract 2") {
		t.Fatalf("a newer contract must be refused clearly, got %v", err)
	}
	if _, err := f.be.Clients(bg()); err == nil {
		t.Fatal("clients list with another contract must be refused")
	}
	if _, err := f.be.Plan(bg(), []string{"agy"}, nil, false); err == nil {
		t.Fatal("a plan with another contract must be refused")
	}
}

func TestResolveCLIOrder(t *testing.T) {
	dir := t.TempDir()
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	bin := filepath.Join(dir, "agentchat"+ext)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other"+ext)
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	subdir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	nonExec := filepath.Join(dir, "noexec"+ext)
	if err := os.WriteFile(nonExec, []byte("plain"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("AGENTCHAT_BIN", bin)
	if got, err := resolveCLI(""); err != nil || got != bin {
		t.Fatalf("AGENTCHAT_BIN should win over PATH: %q %v", got, err)
	}
	if got, err := resolveCLI(other); err != nil || got != other {
		t.Fatalf("--agentchat-bin should win over the env: %q %v", got, err)
	}
	if _, err := resolveCLI(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("a missing explicit path must be an error, not a silent fallback")
	}
	if _, err := resolveCLI(subdir); err == nil {
		t.Fatal("a directory passed as --agentchat-bin must fail")
	}
	if runtime.GOOS != "windows" {
		if _, err := resolveCLI(nonExec); err == nil {
			t.Fatal("a non-executable file passed as --agentchat-bin must fail")
		}
	}

	// A bare relative filename in CWD must resolve to the absolute file in CWD,
	// never fall through to a different executable in PATH.
	cwdDir := t.TempDir()
	localBin := filepath.Join(cwdDir, "agentchat"+ext)
	if err := os.WriteFile(localBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwdDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	t.Setenv("AGENTCHAT_BIN", "")
	t.Setenv("PATH", dir)
	if got, err := resolveCLI("agentchat" + ext); err != nil || got != localBin {
		t.Fatalf("relative explicit path should resolve to CWD absolute path %q, got %q (%v)", localBin, got, err)
	}

	if got, err := resolveCLI(""); err != nil || got != bin {
		t.Fatalf("PATH lookup: %q %v", got, err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := resolveCLI(""); err == nil {
		t.Fatal("expected an error when agentchat is nowhere")
	}
}

func TestOneLineScrubsOutsideText(t *testing.T) {
	got := oneLine("bad\x1b[31m \u2014 thing\nnext\u2013line\t!")
	if strings.ContainsAny(got, "\x1b\n\t\u2014\u2013") {
		t.Fatalf("control characters or dashes survived: %q", got)
	}
}

func TestPlanWarningsFixAndRestartNoteAreParsed(t *testing.T) {
	const warnMsg = "Antigravity 1.5.24 (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo; upgrade to >= 1.5.27."
	const restartMsg = "Restart open sessions (or Paseo daemon) to load Agent Chat."
	f := newFake(t, func(s *fakeState) {
		s.PlanWarnings = map[string][]string{"agy": {warnMsg}}
		s.PlanFixes = map[string]string{"agy": "agy update"}
		s.RestartNote = restartMsg
	})
	plan, err := f.be.Plan(bg(), []string{"agy"}, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if plan.RestartNote != restartMsg {
		t.Fatalf("restart_note = %q, want %q", plan.RestartNote, restartMsg)
	}
	if len(plan.Edits) != 1 || len(plan.Edits[0].Warnings) != 1 || plan.Edits[0].Warnings[0] != warnMsg {
		t.Fatalf("plan warnings lost: %+v", plan.Edits)
	}
	if plan.Edits[0].FixCommand != "agy update" {
		t.Fatalf("plan fix_command = %q, want agy update", plan.Edits[0].FixCommand)
	}
}
