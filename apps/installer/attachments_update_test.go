package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func readSeenDoc(t *testing.T, path string) seenFeaturesDoc {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read seen-features.json (%s): %v", path, err)
	}
	var doc seenFeaturesDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal seen-features.json (%q): %v", string(raw), err)
	}
	return doc
}

func TestFreshSixStepWizardAttachmentsOnAndOff(t *testing.T) {
	for _, tc := range []struct {
		name     string
		toggle   []string
		wantOn   bool
		wantCall string
		wantRow  string
	}{
		{
			name:     "default_on",
			toggle:   nil,
			wantOn:   defaultAttachmentsEnabled,
			wantCall: "settings attachments on --json\tstdin=handle",
			wantRow:  "✓ Attachments enabled",
		},
		{
			name:     "toggled_off_with_space",
			toggle:   []string{"space"},
			wantOn:   false,
			wantCall: "settings attachments off --json\tstdin=handle",
			wantRow:  "✓ Attachments disabled",
		},
		{
			name:     "toggled_off_with_left_then_on_with_right",
			toggle:   []string{"left", "right"},
			wantOn:   true,
			wantCall: "settings attachments on --json\tstdin=handle",
			wantRow:  "✓ Attachments enabled",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, nil)
			seenPath := filepath.Join(t.TempDir(), "state", seenFeaturesFile)
			m := newTestModel(t, f.be, 120, 38, options{seenFeaturesPath: seenPath})

			// Step 1 -> 2 -> 3 -> 4
			if m.step != stepWelcome {
				t.Fatalf("expected stepWelcome, got %d", m.step)
			}
			press(m, "enter") // Sign in
			if m.step != stepSignIn {
				t.Fatalf("expected stepSignIn, got %d", m.step)
			}
			press(m, "enter") // complete sign-in
			if m.signPhase != signDone {
				t.Fatalf("expected signDone, got %d", m.signPhase)
			}
			press(m, "enter") // Tools
			if m.step != stepTools {
				t.Fatalf("expected stepTools, got %d", m.step)
			}
			press(m, "enter") // Attachments
			if m.step != stepAttachments {
				t.Fatalf("expected stepAttachments, got %d", m.step)
			}

			s := screen(m)
			var words []string
			for _, f := range strings.Fields(s) {
				if strings.Trim(f, "·.") == "" {
					continue
				}
				words = append(words, f)
			}
			norm := strings.Join(words, " ")
			for _, want := range []string{
				"Attachments",
				"Allow your agent to send file attachments when you ask",
				"How it works: Files are end-to-end encrypted",
				"automatically deleted from the server as soon as all recipients",
				"7 days if a chat participant is offline",
			} {
				if !strings.Contains(norm, want) {
					t.Errorf("Attachments screen missing %q:\n%s", want, s)
				}
			}
			if strings.Contains(norm, "If turned off, your agent cannot send files") {
				t.Errorf("Attachments screen should not contain removed verbose paragraph:\n%s", s)
			}

			if len(tc.toggle) > 0 {
				press(m, tc.toggle...)
			}
			if m.attachmentsEnabled != tc.wantOn {
				t.Fatalf("attachmentsEnabled = %v, want %v", m.attachmentsEnabled, tc.wantOn)
			}
			// Nothing written to seen-features.json before Apply completes.
			if _, err := os.Stat(seenPath); err == nil {
				t.Fatal("seen-features.json must not exist before Apply")
			}

			press(m, "enter") // Apply
			if m.step != stepApply {
				t.Fatalf("expected stepApply, got %d", m.step)
			}
			finishApply(t, m)
			if m.apply.phase != applyDone {
				t.Fatalf("Apply failed: %s", m.apply.failure)
			}
			wantCall(t, f, tc.wantCall)
			st := f.state()
			if st.Attachments == nil || *st.Attachments != tc.wantOn {
				t.Fatalf("fake CLI attachments = %v, want %v", st.Attachments, tc.wantOn)
			}
			if applyScreen := screen(m); !strings.Contains(applyScreen, tc.wantRow) {
				t.Fatalf("Apply screen missing %q:\n%s", tc.wantRow, applyScreen)
			}

			// Fresh install marks current registered features seen with 0600 mode.
			doc := readSeenDoc(t, seenPath)
			if len(doc.Seen) != 1 || doc.Seen[0] != featureAttachmentsV1 {
				t.Fatalf("seen-features.json = %+v, want [%s]", doc.Seen, featureAttachmentsV1)
			}
			if runtime.GOOS != "windows" {
				info, err := os.Stat(seenPath)
				if err != nil {
					t.Fatal(err)
				}
				if perm := info.Mode().Perm(); perm != 0o600 {
					t.Fatalf("seen-features.json perm = %#o, want 0600", perm)
				}
			}

			press(m, "enter") // Go Live
			if m.step != stepReady || !m.completed {
				t.Fatalf("expected stepReady, got step %d completed=%v", m.step, m.completed)
			}
		})
	}
}

func TestFreshInstallDemoDoesNotWriteSeenFeatures(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	seenPath := filepath.Join(t.TempDir(), seenFeaturesFile)
	m := newTestModel(t, d, 120, 38, options{demo: true, seenFeaturesPath: seenPath})
	press(m, "enter", "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if !d.attachmentsSet || d.attachmentsEnabled != defaultAttachmentsEnabled {
		t.Fatalf("demo backend did not record attachments choice: set=%v on=%v", d.attachmentsSet, d.attachmentsEnabled)
	}
	if _, err := os.Stat(seenPath); err == nil {
		t.Fatal("--demo mode must never write seen-features.json")
	}
}

func TestSetAttachmentPolicyRollingCompatAndRealError(t *testing.T) {
	// Older CLI binary without `settings attachments`: treated gracefully.
	fOld := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.AttachmentsUnsupported = true
	})
	if err := fOld.be.SetAttachmentPolicy(bg(), true); err != nil {
		t.Fatalf("unsupported subcommand should degrade gracefully, got %v", err)
	}
	m := newTestModel(t, fOld.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatalf("older CLI without settings attachments must not fail setup: %s", m.apply.failure)
	}

	// Older v0.153 daemon returning JSON-RPC -32601 Method not found / unknown method: degraded gracefully.
	if !isUnsupportedSubcommand("agentchat: RPC error -32601: Method not found") {
		t.Fatal("isUnsupportedSubcommand must match method not found")
	}
	if !isUnsupportedSubcommand("agentchat: unknown method account.set_attachment_policy") {
		t.Fatal("isUnsupportedSubcommand must match unknown method")
	}
	fOldDaemon := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.AttachmentsMethodNotFound = true
	})
	if err := fOldDaemon.be.SetAttachmentPolicy(bg(), true); err != nil {
		t.Fatalf("older daemon method not found should degrade gracefully, got %v", err)
	}

	// Real CLI failure (e.g. permission denied) must still surface cleanly.
	fErr := newFake(t, func(s *fakeState) {
		s.AttachmentsError = "permission denied writing settings"
	})
	if err := fErr.be.SetAttachmentPolicy(bg(), false); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected real error to surface, got %v", err)
	}
}

func TestUpdateReviewFlowOnAndOffAndNoPendingRerun(t *testing.T) {
	for _, tc := range []struct {
		name        string
		toggle      []string
		wantOn      bool
		wantCall    string
		wantConfirm string
	}{
		{
			name:        "enable_attachments",
			toggle:      nil,
			wantOn:      true,
			wantCall:    "settings attachments on --json\tstdin=handle",
			wantConfirm: "All set · Attachments enabled",
		},
		{
			name:        "disable_attachments",
			toggle:      []string{"space"},
			wantOn:      false,
			wantCall:    "settings attachments off --json\tstdin=handle",
			wantConfirm: "All set · Attachments disabled",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, nil)
			seenPath := filepath.Join(t.TempDir(), "state", seenFeaturesFile)
			pending := resolveUpdateFeatures("", seenPath)
			if len(pending) != 1 || pending[0].ID != featureAttachmentsV1 {
				t.Fatalf("expected pending [%s], got %+v", featureAttachmentsV1, pending)
			}

			m := newTestModel(t, f.be, 120, 38, options{
				updateReview:     true,
				updateFeatures:   pending,
				seenFeaturesPath: seenPath,
			})
			frames(m, 200)
			splash := screen(m)
			if !strings.Contains(splash, "Press Enter to see updates") {
				t.Fatalf("update-review splash missing prompt:\n%s", splash)
			}
			if !strings.Contains(splash, "What's new in Agent Chat.") {
				t.Fatalf("update-review splash missing subtitle:\n%s", splash)
			}
			if strings.Contains(splash, "enter to set up on this computer") {
				t.Fatalf("update-review splash must not show fresh-install prompt:\n%s", splash)
			}
			if strings.Contains(splash, "Sign in") || strings.Contains(splash, "Tools") {
				t.Fatalf("update-review header must not show Sign in or Tools:\n%s", splash)
			}
			// No status or clients list preflight should have run.
			if len(f.calls()) != 0 {
				t.Fatalf("update-review splash must not call CLI before confirm, got %v", f.calls())
			}

			// Enter on splash skips Sign in and Tools, lands directly on Attachments.
			press(m, "enter")
			if m.step != stepAttachments {
				t.Fatalf("expected stepAttachments after splash Enter, got %d", m.step)
			}
			if len(tc.toggle) > 0 {
				press(m, tc.toggle...)
			}
			if m.attachmentsEnabled != tc.wantOn {
				t.Fatalf("attachmentsEnabled = %v, want %v", m.attachmentsEnabled, tc.wantOn)
			}

			// Enter on final feature screen applies policy and records seen-features.json.
			press(m, "enter")
			if m.step != stepApply {
				t.Fatalf("expected stepApply after Attachments Enter, got %d", m.step)
			}
			finishApply(t, m)
			if m.apply.phase != applyDone || !m.completed {
				t.Fatalf("update-review apply did not complete cleanly: phase=%d err=%q completed=%v", m.apply.phase, m.apply.failure, m.completed)
			}
			wantCall(t, f, tc.wantCall)
			if f.called("status") || f.called("setup") || f.called("clients") || f.called("doctor") {
				t.Fatalf("update-review must only run settings attachments, got calls: %v", f.calls())
			}
			st := f.state()
			if st.Attachments == nil || *st.Attachments != tc.wantOn {
				t.Fatalf("fake CLI attachments = %v, want %v", st.Attachments, tc.wantOn)
			}
			doneScreen := screen(m)
			if !strings.Contains(doneScreen, tc.wantConfirm) {
				t.Fatalf("update-review confirmation screen missing %q:\n%s", tc.wantConfirm, doneScreen)
			}
			// Receipt matches confirmation.
			rec := strings.Join(receipt(m), "\n")
			if !strings.Contains(rec, "All set") {
				t.Fatalf("update-review receipt missing All set:\n%s", rec)
			}
			// Clean finish auto-exits after brief confirmation dwell.
			if !frames(m, applyAutoFrames+2) {
				t.Fatal("update-review should exit cleanly after confirmation dwell")
			}

			// seen-features.json now records attachments_v1; re-checking pending is empty.
			doc := readSeenDoc(t, seenPath)
			if len(doc.Seen) != 1 || doc.Seen[0] != featureAttachmentsV1 {
				t.Fatalf("seen-features.json = %+v, want [%s]", doc.Seen, featureAttachmentsV1)
			}
			if again := resolveUpdateFeatures("", seenPath); len(again) != 0 {
				t.Fatalf("expected zero pending features on rerun, got %+v", again)
			}
			// Explicit --features still allows targeted re-review.
			explicit := resolveUpdateFeatures(featureAttachmentsV1, seenPath)
			if len(explicit) != 1 || explicit[0].ID != featureAttachmentsV1 {
				t.Fatalf("explicit --features should resolve %s, got %+v", featureAttachmentsV1, explicit)
			}
		})
	}
}

func TestUpdateReviewCancelDoesNotApplyOrMarkSeen(t *testing.T) {
	for _, tc := range []struct {
		name string
		keys []string
	}{
		{"esc_on_splash", []string{"esc"}},
		{"q_on_splash", []string{"q"}},
		{"esc_on_attachments", []string{"enter", "space", "esc"}},
		{"q_on_attachments", []string{"enter", "space", "q"}},
		{"ctrl_c_on_attachments", []string{"enter", "space", "ctrl+c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake(t, nil)
			seenPath := filepath.Join(t.TempDir(), seenFeaturesFile)
			pending := resolveUpdateFeatures("", seenPath)
			m := newTestModel(t, f.be, 120, 38, options{
				updateReview:     true,
				updateFeatures:   pending,
				seenFeaturesPath: seenPath,
			})
			if !press(m, tc.keys...) {
				t.Fatalf("keys %v should exit update-review cleanly", tc.keys)
			}
			if len(f.calls()) != 0 {
				t.Fatalf("canceling update-review must make zero CLI calls, got %v", f.calls())
			}
			if f.state().Attachments != nil {
				t.Fatalf("canceling update-review must not modify attachments setting, got %v", *f.state().Attachments)
			}
			if _, err := os.Stat(seenPath); err == nil {
				t.Fatal("canceling update-review must NOT create or mark seen-features.json")
			}
			if m.completed || m.mutated {
				t.Fatalf("canceled update-review must leave completed=%v mutated=%v false", m.completed, m.mutated)
			}
			rec := strings.Join(receipt(m), "\n")
			if !strings.Contains(rec, "Nothing was changed.") {
				t.Fatalf("canceled receipt should report Nothing was changed:\n%s", rec)
			}
		})
	}
}

func TestUpdateReviewBinaryFlagsAndRerunExitZero(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), brandSelf)
	build := exec.Command("go", "build", "-buildvcs=false", "-o", binPath, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	xdgState := t.TempDir()
	baseEnv := func() []string {
		var env []string
		for _, kv := range os.Environ() {
			if strings.HasPrefix(kv, "XDG_STATE_HOME=") || strings.HasPrefix(kv, "AGENTCHAT_HOME=") || strings.HasPrefix(kv, "AGENTCHAT_PROFILE=") {
				continue
			}
			env = append(env, kv)
		}
		if runtime.GOOS == "windows" {
			env = append(env, "AGENTCHAT_HOME="+xdgState)
		} else {
			env = append(env, "XDG_STATE_HOME="+xdgState)
		}
		return env
	}()

	// Before seen: --has-pending-update-review exits 0 and prints attachments_v1.
	cmd := exec.Command(binPath, "--has-pending-update-review")
	cmd.Env = baseEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("--has-pending-update-review before seen failed: %v\n%s", err, string(out))
	}
	if got := strings.TrimSpace(string(out)); got != featureAttachmentsV1 {
		t.Fatalf("--has-pending-update-review stdout = %q, want %q", got, featureAttachmentsV1)
	}

	// Mark attachments_v1 seen at the resolved state_dir path.
	var seenPath string
	if runtime.GOOS == "windows" {
		seenPath = filepath.Join(xdgState, brandProductName, "state", seenFeaturesFile)
	} else {
		seenPath = filepath.Join(xdgState, brandProductName, seenFeaturesFile)
	}
	if err := markFeaturesSeen(seenPath, []string{featureAttachmentsV1}); err != nil {
		t.Fatal(err)
	}

	// After seen: --has-pending-update-review exits 1 with empty output.
	cmd2 := exec.Command(binPath, "--has-pending-update-review")
	cmd2.Env = baseEnv
	out2, err2 := cmd2.CombinedOutput()
	if err2 == nil {
		t.Fatalf("--has-pending-update-review after seen exited 0, want non-zero (stdout=%q)", string(out2))
	}
	if strings.TrimSpace(string(out2)) != "" {
		t.Fatalf("--has-pending-update-review after seen printed %q, want empty", string(out2))
	}

	// Re-running --update-review with nothing pending exits 0 immediately without needing a CLI binary.
	cmd3 := exec.Command(binPath, "--update-review", "--agentchat-bin", filepath.Join(t.TempDir(), "nonexistent"))
	cmd3.Env = baseEnv
	out3, err3 := cmd3.CombinedOutput()
	if err3 != nil {
		t.Fatalf("--update-review with nothing pending should exit 0 cleanly, got %v\n%s", err3, string(out3))
	}
	if strings.TrimSpace(string(out3)) != "" {
		t.Fatalf("--update-review with nothing pending printed %q, want empty", string(out3))
	}

	// --demo --update-review ignores the user's real seen-features.json and still renders updates.
	cmd4 := exec.Command(binPath, "--demo", "--update-review")
	cmd4.Env = baseEnv
	out4, err4 := cmd4.CombinedOutput()
	if err4 != nil {
		t.Fatalf("--demo --update-review failed: %v\n%s", err4, string(out4))
	}
	plainDemo := ansi.Strip(string(out4))
	if !strings.Contains(plainDemo, "Updates") || !strings.Contains(plainDemo, "Attachments") {
		t.Fatalf("--demo --update-review must ignore real seen-features.json and show Attachments:\n%s", plainDemo)
	}
}

func TestReRunPreservesExistingAttachmentPolicyUnlessFlipped(t *testing.T) {
	// 1. Re-run over disabled device without flipping preserves disabled.
	fDisabled := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
		s.AttachmentPolicy = "disabled"
	})
	m1 := newTestModel(t, fDisabled.be, 120, 38, options{})
	if !m1.attachmentsBaselineSet || m1.attachmentsBaselineOn || m1.attachmentsEnabled {
		t.Fatalf("disabled device must initialize toggle OFF: baselineSet=%v baselineOn=%v enabled=%v",
			m1.attachmentsBaselineSet, m1.attachmentsBaselineOn, m1.attachmentsEnabled)
	}
	press(m1, "enter", "enter", "enter", "enter") // Welcome -> Sign in -> Tools -> Attachments -> Apply
	finishApply(t, m1)
	if m1.apply.phase != applyDone {
		t.Fatalf("re-run over disabled failed: %s", m1.apply.failure)
	}
	if fDisabled.called("settings attachments") {
		t.Fatalf("re-run without flipping must not call settings attachments, calls: %v", fDisabled.calls())
	}
	if got := fDisabled.state().AttachmentPolicy; got != "disabled" {
		t.Fatalf("disabled policy was mutated to %q", got)
	}

	// 2. Re-run over disabled device when user actively flips ON calls settings attachments on.
	fDisabledFlip := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
		s.AttachmentPolicy = "disabled"
	})
	m2 := newTestModel(t, fDisabledFlip.be, 120, 38, options{})
	press(m2, "enter", "enter", "enter") // -> Attachments
	press(m2, "space", "enter")          // flip ON -> Apply
	finishApply(t, m2)
	if m2.apply.phase != applyDone {
		t.Fatalf("flipping disabled->on failed: %s", m2.apply.failure)
	}
	wantCall(t, fDisabledFlip, "settings attachments on --json\tstdin=handle")
	if got := fDisabledFlip.state().AttachmentPolicy; got != "allow_own_computer_workspace" {
		t.Fatalf("flipped policy = %q, want allow_own_computer_workspace", got)
	}

	// 3. Re-run over human_turn_only device without flipping preserves human_turn_only (Law L8).
	fHuman := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
		s.AttachmentPolicy = "human_turn_only"
	})
	m3 := newTestModel(t, fHuman.be, 120, 38, options{})
	if !m3.attachmentsBaselineSet || !m3.attachmentsBaselineOn || !m3.attachmentsEnabled {
		t.Fatalf("human_turn_only device must initialize toggle ON: baselineSet=%v baselineOn=%v enabled=%v",
			m3.attachmentsBaselineSet, m3.attachmentsBaselineOn, m3.attachmentsEnabled)
	}
	press(m3, "enter", "enter", "enter", "enter")
	finishApply(t, m3)
	if m3.apply.phase != applyDone {
		t.Fatalf("re-run over human_turn_only failed: %s", m3.apply.failure)
	}
	if fHuman.called("settings attachments") {
		t.Fatalf("re-run over human_turn_only without flipping must NEVER silently widen policy, calls: %v", fHuman.calls())
	}
	if got := fHuman.state().AttachmentPolicy; got != "human_turn_only" {
		t.Fatalf("human_turn_only policy was widened to %q", got)
	}

	// 4. Re-run over human_turn_only device when user actively flips OFF calls settings attachments off.
	fHumanFlip := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
		s.AttachmentPolicy = "human_turn_only"
	})
	m4 := newTestModel(t, fHumanFlip.be, 120, 38, options{})
	press(m4, "enter", "enter", "enter") // -> Attachments
	press(m4, "space", "enter")          // flip OFF -> Apply
	finishApply(t, m4)
	if m4.apply.phase != applyDone {
		t.Fatalf("flipping human_turn_only->off failed: %s", m4.apply.failure)
	}
	wantCall(t, fHumanFlip, "settings attachments off --json\tstdin=handle")
	if got := fHumanFlip.state().AttachmentPolicy; got != "disabled" {
		t.Fatalf("flipped policy = %q, want disabled", got)
	}
}

func TestUpdateReviewFramesFitAllWindowSizesAndThemes(t *testing.T) {
	light := false
	dark := true
	for _, forceDark := range []*bool{&dark, &light} {
		for _, sz := range [][2]int{{60, 18}, {64, 20}, {80, 24}, {120, 38}} {
			f := newFake(t, nil)
			seenPath := filepath.Join(t.TempDir(), seenFeaturesFile)
			m := newTestModel(t, f.be, sz[0], sz[1], options{
				forceDark:        forceDark,
				noMotion:         true,
				updateReview:     true,
				updateFeatures:   registeredUpdateFeatures,
				seenFeaturesPath: seenPath,
			})
			checkFrame(t, m, "update-review splash")
			press(m, "enter")
			checkFrame(t, m, "update-review attachments on")
			press(m, "space")
			checkFrame(t, m, "update-review attachments off")
			press(m, "enter")
			finishApply(t, m)
			checkFrame(t, m, "update-review apply done")
			for _, l := range receipt(m) {
				if w := ansi.StringWidth(l); w > 79 {
					t.Errorf("update-review receipt exceeds 79 cells (%d): %q", w, l)
				}
			}
		}
	}
}

func TestResolveStateDirCrossPlatformParityAndMerge(t *testing.T) {
	// Linux / macOS default XDG path
	got, err := resolveStateDir("linux", "/home/alice", "", "", "", "")
	if err != nil || got != filepath.Join("/home/alice", ".local", "state", "agent-chat") {
		t.Fatalf("linux default = %q, %v", got, err)
	}
	got, err = resolveStateDir("darwin", "/Users/alice", "", "", "", "")
	if err != nil || got != filepath.Join("/Users/alice", ".local", "state", "agent-chat") {
		t.Fatalf("darwin default = %q, %v", got, err)
	}
	// XDG_STATE_HOME absolute honored, relative ignored
	got, err = resolveStateDir("linux", "/home/alice", "", "", "/var/tmp/xdg-state", "")
	if err != nil || got != filepath.Join("/var/tmp/xdg-state", "agent-chat") {
		t.Fatalf("linux XDG_STATE_HOME = %q, %v", got, err)
	}
	got, err = resolveStateDir("linux", "/home/alice", "", "", "relative/state", "")
	if err != nil || got != filepath.Join("/home/alice", ".local", "state", "agent-chat") {
		t.Fatalf("relative XDG_STATE_HOME should fall back to default, got %q, %v", got, err)
	}
	// Windows APPDATA & fallback
	got, err = resolveStateDir("windows", `C:\Users\alice`, "", "", "", `C:\Users\alice\AppData\Roaming`)
	if err != nil || got != filepath.Join(`C:\Users\alice\AppData\Roaming`, "agentchat", "agent-chat", "data", "state") {
		t.Fatalf("windows APPDATA = %q, %v", got, err)
	}
	// AGENTCHAT_HOME + AGENTCHAT_PROFILE parity with PortablePaths::with_overrides
	got, err = resolveStateDir("linux", "/home/alice", "/srv/work", "bot-1", "", "")
	if err != nil || got != filepath.Join("/srv/work", "agent-chat", "state", "profiles", "bot-1") {
		t.Fatalf("home+profile = %q, %v", got, err)
	}
	got, err = resolveStateDir("linux", "/home/alice", "/srv/work/agent-chat", "", "", "")
	if err != nil || got != filepath.Join("/srv/work/agent-chat", "state") {
		t.Fatalf("home ending with agent-chat = %q, %v", got, err)
	}

	// Merge preserves prior unseen/future IDs and deduplicates.
	p := filepath.Join(t.TempDir(), seenFeaturesFile)
	if err := markFeaturesSeen(p, []string{"future_feature_v9"}); err != nil {
		t.Fatal(err)
	}
	if err := markFeaturesSeen(p, []string{featureAttachmentsV1, "future_feature_v9"}); err != nil {
		t.Fatal(err)
	}
	doc := readSeenDoc(t, p)
	if strings.Join(doc.Seen, ",") != "future_feature_v9,"+featureAttachmentsV1 {
		t.Fatalf("merged seen-features = %v", doc.Seen)
	}

	// Malformed JSON degrades safely to empty on load and recovers cleanly on write.
	bad := filepath.Join(t.TempDir(), seenFeaturesFile)
	if err := os.WriteFile(bad, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if seen, _ := loadSeenFeatures(bad); len(seen) != 0 {
		t.Fatalf("corrupt JSON should load as empty, got %v", seen)
	}
	if err := markFeaturesSeen(bad, []string{featureAttachmentsV1}); err != nil {
		t.Fatal(err)
	}
	if doc := readSeenDoc(t, bad); len(doc.Seen) != 1 || doc.Seen[0] != featureAttachmentsV1 {
		t.Fatalf("recovered seen-features = %+v", doc.Seen)
	}
}
