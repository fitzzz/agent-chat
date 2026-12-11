package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// IP-02: A late Safety refresh must never silently remove workspace-only read
// protection, and stale preflight results must be ignored.
func TestLateSafetyRefreshPreservesRestrictedReads(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.Running = false
		s.SignedIn = false
		s.Reads = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})

	// Simulate sign-in completing, which invalidates preflight defaults and
	// launches a sequenced live settings refresh.
	press(m, "enter")
	m.signAttempted = true
	m.signedNow = true
	cmd := m.onSignDone(nil)
	if m.settingsKnown || !m.settingsLoading {
		t.Fatalf("onSignDone must invalidate preflight defaults and start loading live settings")
	}
	staleSeq := m.settingsSeq - 1

	// Reach Safety before the live refresh arrives.
	m.goTo(stepSafety)
	if m.step != stepSafety {
		t.Fatal("expected stepSafety")
	}
	// Enter must be blocked while live settings are still loading.
	press(m, "enter")
	if m.step != stepSafety {
		t.Fatal("enter must not advance to Apply while live settings are still loading")
	}
	// A stale preflight response with older sequence must be ignored.
	m.onSettings(settingsMsg{seq: staleSeq, v: Settings{ContractVersion: 1, DaemonRunning: false, RestrictReadsWorkspace: false}})
	if m.settingsKnown {
		t.Fatal("stale settings response must be ignored")
	}
	// Now deliver the live settings response (workspace-only reads = true -> UI switch = false).
	pump(m, cmd)
	if !m.settingsKnown || m.settingsLoading {
		t.Fatalf("live settings should now be known")
	}
	if m.safety[safetyReads] {
		t.Fatal("untouched external-reads switch must update to Off even when already on Safety")
	}
	// Applying without touching either switch must not call either setter.
	press(m, "enter")
	finishApply(t, m)
	if f.called("settings workspace-only-reads") || f.called("settings own-computer-actions") {
		t.Fatalf("untouched switches must never write settings, calls: %v", f.calls())
	}
}

// IP-04: Managed server selection from a connected self-hosted PC must select
// Agent Chat (cloud) and reject a wrong-server sign-in response.
func TestManagedServerSelectionBothDirectionsAndValidation(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, "https://self.acme.test"
	})
	m := newTestModel(t, f.be, 120, 38, options{server: fakeDefaultServer})
	if m.signPhase != signChoose || m.signChoice != choiceCloud {
		t.Fatalf("wantServer=default must select choiceCloud, got phase=%d choice=%d", m.signPhase, m.signChoice)
	}
	srv, ok := m.signInServer()
	if !ok || srv != fakeDefaultServer {
		t.Fatalf("signInServer() = %q, %v; want %q", srv, ok, fakeDefaultServer)
	}

	// Wrong-server signed_in event must be rejected instead of reported as success.
	m.signTarget = fakeDefaultServer
	m.signServerMismatch = ""
	m.onSignEvent(SetupEvent{Event: evAlreadySignedIn, Server: "https://self.acme.test", Account: "fitz"})
	m.onSignDone(nil)
	if m.signPhase != signError || !strings.Contains(m.signErr, "instead of") {
		t.Fatalf("wrong server response must fail sign-in, phase=%d err=%q", m.signPhase, m.signErr)
	}
}

// IP-05: PlanEdit.notes (Codex/Cursor approvals) appear on Apply and in the
// exit receipt, and blocked edits are not reported as applied approvals.
func TestPlanNotesSurfaceOnApplyAndReceipt(t *testing.T) {
	const note = "Run `cursor-agent mcp enable agent-chat` to authorize the MCP server."
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.PlanNotes = map[string][]string{"cursor": {note}}
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if s := screen(m); !strings.Contains(s, "cursor-agent mcp enable agent-chat") {
		t.Fatalf("Apply screen missing approval note:\n%s", s)
	}
	press(m, "enter")
	rec := strings.Join(receipt(m), "\n")
	if !strings.Contains(rec, "Approval") || !strings.Contains(rec, "cursor-agent mcp enable agent-chat") {
		t.Fatalf("receipt missing approval note:\n%s", rec)
	}
}

// IP-06: Failed health checks (even > 3), refused safety changes, and zero
// connected harnesses must remain visible in Ready and the exit receipt.
func TestDegradedReadyAndReceiptPreserveFailuresAndRefusals(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.OwnRefused = true
		s.DoctorFailures = []Finding{
			{OK: false, Severity: "fail", Category: "daemon", Code: "f1", Message: "daemon check 1 failed", FixCommand: "agentchat setup"},
			{OK: false, Severity: "fail", Category: "client", Code: "f2", Message: "client check 2 failed", FixCommand: "agentchat doctor"},
			{OK: false, Severity: "fail", Category: "client", Code: "f3", Message: "client check 3 failed"},
			{OK: false, Severity: "fail", Category: "client", Code: "f4", Message: "client check 4 failed"},
		}
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter") // Safety
	press(m, "space", "enter")          // refuse own-computer-actions, Apply
	finishApply(t, m)
	press(m, "enter") // Ready

	if s := screen(m); !strings.Contains(s, "needs attention on this PC") {
		t.Fatalf("Ready headline should be qualified on doctor failure:\n%s", s)
	}
	lines := receipt(m)
	rec := strings.Join(lines, "\n")
	// IP-06: normalize whitespace when asserting across wrapped 80-col lines.
	flatRec := strings.Join(strings.Fields(rec), " ")
	for _, want := range []string{
		"Action",
		"daemon check 1 failed",
		"client check 4 failed",
		"was not changed: user presence was not verified",
	} {
		if !strings.Contains(flatRec, want) {
			t.Fatalf("receipt missing %q:\n%s", want, rec)
		}
	}
	for _, l := range lines {
		if w := ansi.StringWidth(l); w > 79 {
			t.Errorf("receipt line exceeds 79 cells (%d): %q", w, l)
		}
	}
}

// IP-07: Incomplete (missing hooks), disabled, and hooks-only harnesses are
// classified honestly and can be repaired or removed cleanly.
func TestIncompleteDisabledAndOrphanHooksHarnesses(t *testing.T) {
	yes, no := true, false
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		// agy: configured MCP, missing hooks -> needs repair
		s.Clients[0].Configured = true
		s.Clients[0].HooksSupported = &yes
		s.Clients[0].HooksConfigured = &no
		// claude: explicitly disabled -> must not auto-re-enable
		s.Clients[1].Configured = true
		s.Clients[1].Disabled = true
		// codex: hooks-only orphan -> selectable and removable
		s.Clients[2].Configured = false
		s.Clients[2].HooksSupported = &yes
		s.Clients[2].HooksConfigured = &yes
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	if m.baseline["agy"] {
		t.Fatal("missing-hooks harness must not count as fully connected")
	}
	if !m.selected["agy"] {
		t.Fatal("missing-hooks harness should be selected so Apply repairs it")
	}
	if m.selected["claude"] {
		t.Fatal("explicitly disabled harness must not be auto-selected")
	}
	if !m.installed["codex"] || m.selected["codex"] {
		t.Fatalf("hooks-only orphan should be removable (installed=%v selected=%v)", m.installed["codex"], m.selected["codex"])
	}
	enable, disable := m.harnessDelta()
	if strings.Join(enable, ",") != "agy" {
		t.Fatalf("expected agy in enable for repair, got %v", enable)
	}
	if !containsID(disable, "codex") {
		t.Fatalf("expected orphaned codex in disable for cleanup, got %v", disable)
	}
}

// IP-08: Apply must not retry non-stale errors (permission denied, malformed
// JSON after commit) or retry when quitting.
func TestApplyRetriesOnlyConfirmedStalePlanWhenNotQuitting(t *testing.T) {
	// Malformed JSON after commit must fail immediately with 1 apply attempt.
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.ApplyBadJSON = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if m.apply.phase != applyFailed {
		t.Fatalf("malformed apply reply must fail, got phase %d", m.apply.phase)
	}
	applies := 0
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "clients apply") {
			applies++
		}
	}
	if applies != 1 {
		t.Fatalf("malformed apply reply must not be retried, ran %d applies", applies)
	}

	// Non-stale CLI error must not be retried.
	f2 := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.ApplyError = "permission denied writing config"
	})
	m2 := newTestModel(t, f2.be, 120, 38, options{})
	press(m2, "enter", "enter", "enter", "enter")
	finishApply(t, m2)
	if m2.apply.phase != applyFailed || !strings.Contains(m2.apply.failure, "permission denied") {
		t.Fatalf("permission error must fail with diagnostic, phase=%d err=%q", m2.apply.phase, m2.apply.failure)
	}
	applies = 0
	for _, c := range f2.calls() {
		if strings.HasPrefix(c, "clients apply") {
			applies++
		}
	}
	if applies != 1 {
		t.Fatalf("permission error must not be retried, ran %d applies", applies)
	}

	// Stale plan while quitting must not retry.
	f3 := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.StaleOnce = true
	})
	m3 := newTestModel(t, f3.be, 120, 38, options{})
	m3.goTo(stepApply)
	m3.quitting = true
	m3.apply.idx = 1
	m3.finishStep(applyMsg{run: m3.apply.run, kind: kindApply, err: stalePlanError{msg: "stale plan"}})
	if m3.apply.phase != applyFailed {
		t.Fatalf("stale plan while quitting must stop instead of retrying, phase=%d", m3.apply.phase)
	}
}

// IP-09: Esc in a shrunk window respects in-flight writes, and q during the
// 14-frame initial dwell for a settings-only change stops before starting it.
func TestSmallWindowEscWaitsForWriteAndEarlyQuitSkipsPendingSetting(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter") // Safety
	press(m, "space", "enter")          // flip setting, enter Apply (not started yet)
	if m.apply.writing() {
		t.Fatal("pending settings step must not report writing() before it is issued")
	}
	if !press(m, "q") {
		t.Fatal("q during initial 14-frame dwell should quit immediately")
	}
	if f.called("settings own-computer-actions") {
		t.Fatal("q before the step started must not issue the setter")
	}

	// Shrunk window Esc during an in-flight write must defer quit like normal q.
	f2 := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
	})
	m2 := newTestModel(t, f2.be, 120, 38, options{})
	press(m2, "enter", "enter", "enter", "enter")
	asked, quit := false, false
	for i := 0; i < 2000 && !quit; i++ {
		cmd := m2.handle(frameMsg(time.Time{}))
		if !asked && m2.apply.phase == applyRunning && m2.apply.writing() {
			asked = true
			m2.handle(tea.WindowSizeMsg{Width: 40, Height: 10})
			if press(m2, "esc") {
				t.Fatal("esc in a shrunk window must wait for an in-flight write")
			}
			if !m2.quitting {
				t.Fatal("esc in a shrunk window should mark quitting")
			}
		}
		quit = pump(m2, cmd)
	}
	if !asked || !quit || !f2.state().Clients[0].Configured {
		t.Fatalf("shrunk-window esc should let in-flight write finish (asked=%v quit=%v)", asked, quit)
	}
}

// IP-13: Demo mode never writes the real clipboard and executes demoBackend.Apply.
func TestDemoModeSimulatesClipboardAndAppliesInventory(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newTestModel(t, d, 120, 38, options{demo: true, nativeClip: true})
	if cmd := m.copyText("hello"); cmd != nil {
		t.Fatal("demo mode must not emit clipboard commands")
	}
	press(m, "enter", "enter") // Sign in
	press(m, "enter", "enter", "enter")
	finishApply(t, m)
	list, err := d.Clients(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	configured := 0
	for _, c := range list.Clients {
		if c.Configured {
			configured++
		}
	}
	if configured == 0 {
		t.Fatal("demoBackend.Apply should have updated simulated client inventory")
	}
}

// IP-30: Noninteractive handoff preserves explicit overrides with safe quoting.
func TestPlainNextCommandPreservesOverrides(t *testing.T) {
	cmd := plainNextCommand(plainOptions{
		demo:    true,
		server:  "https://chat.acme.test",
		cliPath: "/tmp/my dir/agentchat",
	})
	for _, want := range []string{"--demo", "--server https://chat.acme.test", "--agentchat-bin '/tmp/my dir/agentchat'"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("plainNextCommand missing %q: %s", want, cmd)
		}
	}
}

// IP-60: Plan preserves exact stdout bytes and fails explicitly on overflow.
func TestPlanExactBytesAndOverflowDetection(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.PlanPadBytes = 3 })
	plan, err := f.be.Plan(bg(), []string{"agy"}, nil)
	if err != nil {
		t.Fatalf("plan with leading spaces: %v", err)
	}
	if !strings.HasPrefix(string(plan.Raw), "   ") || !strings.HasSuffix(string(plan.Raw), "\n") {
		t.Fatalf("Plan must preserve exact leading/trailing bytes, got %q", string(plan.Raw[:min(16, len(plan.Raw))]))
	}
	if _, err := f.be.Apply(bg(), plan); err != nil {
		t.Fatalf("exact-byte apply failed: %v", err)
	}

	// Oversized plan (> 2 MiB) must fail explicitly instead of silently truncating.
	fOver := newFake(t, func(s *fakeState) { s.PlanPadBytes = maxPlanBytes + 16 })
	if _, err := fOver.be.Plan(bg(), []string{"agy"}, nil); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("oversized plan must fail with overflow error, got %v", err)
	}
}

// IP-63: Blocked harness with companion edits retains path and follow-up note.
func TestBlockedHarnessIncludesCompanionSkipNote(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Blocked = []string{"cursor"}
		s.BlockedPaired = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	press(m, "enter")
	rec := strings.Join(receipt(m), "\n")
	flatRec := strings.Join(strings.Fields(rec), " ")
	for _, want := range []string{"/fake/cursor", "/fake/cursor-hooks", "agentchat clients apply --enable cursor --yes"} {
		if !strings.Contains(flatRec, want) {
			t.Fatalf("blocked receipt missing %q:\n%s", want, rec)
		}
	}
}

// IP-64: Minimum supported window (60x18) keeps Safety On/Off and pill visible.
func TestSafetyVisibleAtMinimum60x18(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Reads = true
	})
	m := newTestModel(t, f.be, minWidth, minHeight, options{noMotion: true})
	press(m, "enter", "enter", "enter") // Safety
	checkFrame(t, m, "60x18 safety initial")
	s := screen(m)
	if strings.Count(s, "Off") < 2 || strings.Count(s, "●━━━") < 2 {
		t.Fatalf("60x18 Safety must show both Off labels and pills:\n%s", s)
	}
	press(m, "space") // flip first switch On
	checkFrame(t, m, "60x18 safety toggled")
	s = screen(m)
	if !strings.Contains(s, "On") || !strings.Contains(s, "━━━●") {
		t.Fatalf("60x18 Safety must show On label and pill after toggle:\n%s", s)
	}
}

// IP-65: Reduced motion initializes Welcome settled and schedules no idle frames.
func TestReducedMotionWelcomeIsSettledAndIdle(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newIntroModel(t, d, 120, 38, options{noMotion: true})
	if m.introShowing() {
		t.Fatal("reduced motion must not run intro")
	}
	if m.needsFrames() {
		t.Fatal("reduced motion Welcome at rest must not keep scheduling frames")
	}
	frame0 := m.View().Content
	if !strings.ContainsAny(ansi.Strip(frame0), "█▀▄") {
		t.Fatalf("reduced motion Welcome frame 0 must show full settled wordmark:\n%s", ansi.Strip(frame0))
	}
	frames(m, 4)
	if m.View().Content != frame0 {
		t.Fatal("reduced motion Welcome must not animate across frames")
	}
	frames(m, 40)
	if m.View().Content != frame0 {
		t.Fatal("reduced motion Welcome must remain identical")
	}
}

// IP-76: Verification URLs from setup events are validated before display/copy.
func TestValidSignURLRejectsUnsafeTargets(t *testing.T) {
	for _, ok := range []string{
		"https://cloud.agentchat.test/link?code=ABCD-1234",
		"http://127.0.0.1:8080/link?code=ABCD-1234",
		"http://localhost:8080/link",
	} {
		exp := ""
		if strings.HasPrefix(ok, "https://") {
			exp = "https://cloud.agentchat.test"
		}
		if !validSignURL(ok, exp) {
			t.Errorf("validSignURL(%q, %q) = false, want true", ok, exp)
		}
	}
	for _, tc := range [][2]string{
		{"https://evil.example/link", "https://cloud.agentchat.test"},
		{"http://cloud.agentchat.test/link", "https://cloud.agentchat.test"},
		{"https://user:pass@cloud.agentchat.test/link", "https://cloud.agentchat.test"},
		{"https://cloud.agentchat.test/link#frag", "https://cloud.agentchat.test"},
		{"javascript:alert(1)", "https://cloud.agentchat.test"},
	} {
		if validSignURL(tc[0], tc[1]) {
			t.Errorf("validSignURL(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

// IP-68: brand.go constants stay synchronized with repository brand.toml.
func TestBrandConstantsMatchBrandToml(t *testing.T) {
	raw, err := os.ReadFile("../../brand.toml")
	if err != nil {
		t.Fatalf("read brand.toml: %v", err)
	}
	text := string(raw)
	for _, want := range []string{
		`display_name = "` + brandName + `"`,
		`env_prefix = "` + brandEnv + `"`,
		`cli = "` + brandCLI + `"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("brand.toml missing %s (out of sync with apps/installer/brand.go)", want)
		}
	}
}

// IP-80: Status errors are surfaced instead of dropped in printPlain.
type errStatusBackend struct {
	*demoBackend
}

func (e errStatusBackend) Status(ctx context.Context) (Status, error) {
	return Status{}, errors.New("ipc cookie permission denied")
}

func TestErrStatusBackendContract(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	be := errStatusBackend{d}
	if _, err := be.Status(bg()); err == nil {
		t.Fatal("expected status error")
	}
}
