package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// These tests drive the whole installer, key by key, against the fake
// agentchat through the real cliBackend.

// pump runs a command to completion and feeds what it produces back in, the
// way Bubble Tea would, until nothing is left. It reports whether the
// program asked to quit.
func pump(m *model, cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	switch msg := cmd().(type) {
	case nil:
		return false
	case tea.QuitMsg:
		return true
	case tea.BatchMsg:
		quit := false
		for _, c := range msg {
			quit = pump(m, c) || quit
		}
		return quit
	default:
		return pump(m, m.handle(msg))
	}
}

func keyMsg(k string) tea.KeyPressMsg {
	switch k {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEscape}
	case "space":
		return tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	}
	return tea.KeyPressMsg{Code: []rune(k)[0], Text: k}
}

func TestKeyNamesMatchBubbleTea(t *testing.T) {
	for _, k := range []string{"enter", "esc", "space", "up", "down", "left", "backspace", "ctrl+c", "q", "a", "c", "r", "s"} {
		if got := keyMsg(k).String(); got != k {
			t.Errorf("key %q stringifies as %q", k, got)
		}
	}
}

// press sends keys and reports whether any of them quit the program.
func press(m *model, keys ...string) bool {
	quit := false
	for _, k := range keys {
		quit = pump(m, m.handle(keyMsg(k))) || quit
	}
	return quit
}

func typeText(m *model, s string) {
	for _, r := range s {
		pump(m, m.handle(tea.KeyPressMsg{Code: r, Text: string(r)}))
	}
}

func frames(m *model, n int) bool {
	quit := false
	for i := 0; i < n; i++ {
		quit = pump(m, m.handle(frameMsg(time.Time{}))) || quit
	}
	return quit
}

// newTestModel builds a model at a given size with the first look at this PC
// already done and the opening pulse skipped, so it starts on Welcome.
func newTestModel(t *testing.T, be Backend, w, h int, o options) *model {
	t.Helper()
	m := newIntroModel(t, be, w, h, o)
	m.skipIntro()
	return m
}

// newIntroModel is newTestModel with the opening pulse still to play.
func newIntroModel(t *testing.T, be Backend, w, h int, o options) *model {
	t.Helper()
	m := newModel(be, o)
	t.Cleanup(m.cancel)
	m.handle(tea.WindowSizeMsg{Width: w, Height: h})
	pump(m, m.preflight())
	return m
}

func screen(m *model) string { return ansi.Strip(m.View().Content) }

// pageScreen is screen without the backdrop, for tests about a page's own
// layout (which lines are blank, how many lines of text it has).
func pageScreen(m *model) string {
	was := m.backdrop
	m.backdrop = backdropOff
	defer func() { m.backdrop = was }()
	return screen(m)
}

// finishApply runs frames until Apply stops moving.
func finishApply(t *testing.T, m *model) {
	t.Helper()
	for i := 0; i < 4000 && m.apply.phase == applyRunning; i++ {
		frames(m, 1)
	}
	if m.apply.phase == applyRunning {
		t.Fatal("apply never finished")
	}
	// Let the bar settle, and stop there: a clean finish then moves on to Go
	// Live by itself after a moment, which the callers press enter to skip.
	for i := 0; i < 600 && !m.progress.settled(); i++ {
		frames(m, 1)
	}
}

func TestFirstRunJourneyAgainstTheCLI(t *testing.T) {
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 120, 38, options{})
	if m.signPhase != signChoose {
		t.Fatalf("a PC that is not signed in should offer the choice, got phase %d", m.signPhase)
	}
	frames(m, 200)
	press(m, "enter") // Welcome
	if m.step != stepSignIn {
		t.Fatal("enter should leave Welcome")
	}
	if got := len(f.mutating()); got != 0 {
		t.Fatalf("nothing may be written before sign-in, got %v", f.mutating())
	}
	press(m, "enter") // sign in with Agent Chat
	if m.signPhase != signDone || !m.signedNow {
		t.Fatalf("expected to be signed in, phase %d (%s)", m.signPhase, m.signErr)
	}
	wantCall(t, f, "setup --server "+fakeDefaultServer+" --json\tstdin=handle")
	frames(m, 60)
	if s := screen(m); !strings.Contains(s, "✓ Signed in") || !strings.Contains(s, "Press enter to continue") {
		t.Fatalf("the signed-in page is wrong:\n%s", s)
	}

	press(m, "enter") // Tools
	if m.step != stepTools {
		t.Fatal("expected the Tools step")
	}
	// First run: everything found on this PC is pre-selected, nothing else.
	for _, c := range m.clients {
		if m.selected[c.ID] != c.Detected {
			t.Errorf("%s selected=%v, detected=%v", c.ID, m.selected[c.ID], c.Detected)
		}
	}
	press(m, "down", "space") // switch Claude Code off
	if m.selected["claude"] {
		t.Fatal("space should switch the focused harness off")
	}
	press(m, "enter") // Safety
	if m.step != stepSafety {
		t.Fatal("expected the Safety step")
	}
	press(m, "down", "space") // turn off external reads (workspace-only reads on)
	if m.safety[safetyReads] || f.called("settings workspace-only-reads") {
		t.Fatal("a switch must change on screen only, with nothing written before Apply")
	}
	if got := f.mutating(); len(got) != 1 {
		t.Fatalf("only sign-in may have run before Apply, got %v", got)
	}

	press(m, "enter") // Apply
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatalf("apply failed: %s", m.apply.failure)
	}
	wantCall(t, f, "clients plan --enable agy,codex,opencode,cursor --json\tstdin=null")
	wantCall(t, f, "clients apply --plan-stdin --yes --json\tstdin=pipe")
	wantCall(t, f, "settings workspace-only-reads on --json\tstdin=handle")
	wantCall(t, f, "doctor --json\tstdin=null")
	if f.called("settings own-computer-actions") {
		t.Fatal("an unchanged setting must not be written")
	}
	st := f.state()
	for _, c := range st.Clients {
		want := c.Detected && c.ID != "claude"
		if c.Configured != want {
			t.Errorf("%s configured=%v, want %v", c.ID, c.Configured, want)
		}
	}
	if !st.Reads || st.Own {
		t.Fatalf("safety settings on the CLI side: %+v", st)
	}

	// A clean finish rests at 100% (enter moves on at once; a moment later
	// it moves on by itself, see TestApplyMovesOnOnlyWhenClean).
	if m.step != stepApply {
		t.Fatal("Apply should rest at 100% first")
	}
	s := screen(m)
	for _, want := range []string{"Setup complete", "100%", "✓ Antigravity", "✓ Background service", "✓ Health check", "Press enter to continue"} {
		if !strings.Contains(s, want) {
			t.Errorf("the finished Apply page is missing %q:\n%s", want, s)
		}
	}
	press(m, "enter")
	if m.step != stepReady || !m.completed {
		t.Fatal("enter at 100% should open Ready")
	}
	if !press(m, "enter") {
		t.Fatal("enter on Ready should close the installer")
	}
}

func TestQuitBeforeApplyChangesNothing(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter") // Welcome
	if m.signPhase != signDone {
		t.Fatalf("a signed-in PC should land on Signed in, got phase %d", m.signPhase)
	}
	press(m, "enter")                  // Tools
	press(m, "down", "space", "space") // fiddle
	press(m, "down", "space")
	press(m, "enter")          // Safety
	press(m, "space", "enter") // flip a switch, open Apply ...
	press(m, "esc")            // ... and back out before its first frame runs
	if !press(m, "q") {
		t.Fatal("q should quit")
	}
	if got := f.mutating(); len(got) != 0 {
		t.Fatalf("quitting before Apply must change nothing, but these ran: %v", got)
	}
	if m.mutated || m.completed || m.signedNow {
		t.Fatalf("the receipt would be wrong: mutated=%v completed=%v signedNow=%v", m.mutated, m.completed, m.signedNow)
	}
	for _, c := range f.calls() {
		if !strings.HasPrefix(c, "status ") && !strings.HasPrefix(c, "settings show ") && !strings.HasPrefix(c, "clients list ") {
			t.Errorf("only read-only commands may run before Apply, saw %q", c)
		}
	}
}

func TestReRunStartsFromWhatIsConnected(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured, s.Clients[2].Configured = true, true
		s.Own = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	for _, c := range m.clients {
		if m.selected[c.ID] != c.Configured {
			t.Errorf("a later run should pre-select what is connected: %s=%v", c.ID, m.selected[c.ID])
		}
	}
	if !m.safety[safetyOwn] || !m.safety[safetyReads] {
		t.Fatalf("the switches should show the live settings: %v", m.safety)
	}
	press(m, "enter", "enter", "enter", "enter") // straight through to Apply
	finishApply(t, m)
	if got := f.mutating(); len(got) != 0 {
		t.Fatalf("with nothing changed, Apply must write nothing: %v", got)
	}
	if f.called("clients plan") {
		t.Fatal("with no harness switched there is nothing to plan")
	}
	if s := screen(m); !strings.Contains(s, "✓ Coding harnesses already up to date") || !strings.Contains(s, "Setup complete") {
		t.Fatalf("expected the up-to-date line:\n%s", s)
	}
	if m.mutated {
		t.Fatal("nothing was changed, so mutated must stay false")
	}
}

func TestDisconnectingAHarness(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured, s.Clients[2].Configured = true, true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter")                // Tools
	press(m, "space")                         // Antigravity off
	press(m, "down", "down", "down", "space") // OpenCode on
	press(m, "enter", "enter")                // Safety, Apply
	finishApply(t, m)
	wantCall(t, f, "clients plan --enable opencode --disable agy --json\tstdin=null")
	st := f.state()
	if st.Clients[0].Configured || !st.Clients[3].Configured || !st.Clients[2].Configured {
		t.Fatalf("expected agy off, opencode on, codex untouched: %+v", st.Clients)
	}
	// Going back and applying again must not repeat the work.
	press(m, "esc", "enter")
	finishApply(t, m)
	n := 0
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "clients apply") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("clients apply ran %d times, want 1", n)
	}
}

func TestSelfHostedTypingAndEnter(t *testing.T) {
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	s := screen(m)
	// Both choices are on screen from the start, at the same indent.
	cloud, self := -1, -1
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "Agent Chat") && strings.Contains(l, "Default") {
			cloud = ansi.StringWidth(l[:strings.Index(l, "Agent Chat")])
		}
		if strings.Contains(l, "Self-hosted") {
			self = ansi.StringWidth(l[:strings.Index(l, "Self-hosted")])
		}
	}
	if cloud < 0 || self < 0 || cloud != self {
		t.Fatalf("Agent Chat and Self-hosted must be peers at one indent (%d vs %d):\n%s", cloud, self, s)
	}

	press(m, "down")
	frames(m, 40)
	if !m.editingURL() || !m.urlInput.Focused() {
		t.Fatal("down should focus the Self-hosted URL field")
	}
	if s := screen(m); !strings.Contains(s, selfHostedExample) {
		t.Fatalf("the URL field should show its placeholder:\n%s", s)
	}

	// Typing works at once, including letters that are keys elsewhere.
	typeText(m, "https://chat.jqs-acme.tesst")
	if got := m.urlInput.Value(); got != "https://chat.jqs-acme.tesst" {
		t.Fatalf("typed text was not taken as written: %q", got)
	}
	if m.step != stepSignIn {
		t.Fatal("typing q, j, k or s must not leave the field")
	}
	press(m, "backspace", "backspace", "backspace")
	typeText(m, "st")
	press(m, "left", "left", "left", "left", "left") // arrows move inside the field
	if got := m.urlInput.Value(); got != "https://chat.jqs-acme.test" {
		t.Fatalf("backspace and retyping: %q", got)
	}
	pump(m, m.handle(tea.PasteMsg{Content: "/"})) // paste works too
	if got := m.urlInput.Value(); got != "https://chat.jqs-acme/.test" {
		t.Fatalf("paste should insert at the cursor: %q", got)
	}
	press(m, "backspace")
	if s := screen(m); !strings.Contains(s, "https://chat.jqs-acme.test") {
		t.Fatalf("the typed address should be on screen:\n%s", s)
	}

	press(m, "enter")
	if m.signPhase != signDone {
		t.Fatalf("enter should sign in to the typed server (phase %d, %s)", m.signPhase, m.signErr)
	}
	wantCall(t, f, "setup --server https://chat.jqs-acme.test --json\tstdin=handle")
	frames(m, 80)
	if m.signServer != "https://chat.jqs-acme.test" || strings.Contains(screen(m), "This PC ›") {
		t.Fatalf("signed in to the typed server, with the track put away (server %q):\n%s", m.signServer, screen(m))
	}
}

func TestSelfHostedRejectsBadAddresses(t *testing.T) {
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "down")
	press(m, "enter") // empty
	if m.signPhase != signChoose || m.urlErr == "" {
		t.Fatal("an empty address must be refused with a message")
	}
	typeText(m, "http://chat.acme.test")
	press(m, "enter")
	if m.signPhase != signChoose || !strings.Contains(m.urlErr, "https://") {
		t.Fatalf("plain http to another machine must be refused: %q", m.urlErr)
	}
	if f.called("setup") {
		t.Fatal("a refused address must never reach the CLI")
	}
	for _, ok := range []string{"https://chat.acme.test", "chat.acme.test", "http://127.0.0.1:8080", "http://localhost:3000/"} {
		if _, problem := checkServerURL(ok); problem != "" {
			t.Errorf("%q should be accepted: %s", ok, problem)
		}
	}
	for _, bad := range []string{"", "ftp://x.test", "https://", "http://10.0.0.5", "https://user:pw@chat.acme.test", "not a url"} {
		if _, problem := checkServerURL(bad); problem == "" {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestSignInErrorAndRetry(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Setup = "error" })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter")
	if m.signPhase != signError || m.signErr != "sign-in was declined" {
		t.Fatalf("expected the CLI's error on screen, phase %d %q", m.signPhase, m.signErr)
	}
	if s := screen(m); !strings.Contains(s, "sign-in was declined") || !strings.Contains(s, "try again") {
		t.Fatalf("the error page is wrong:\n%s", s)
	}
	st := f.state()
	st.Setup = "ok"
	saveFake(f.dir, st)
	press(m, "enter") // retry
	if m.signPhase != signDone {
		t.Fatalf("retry should sign in, phase %d %q", m.signPhase, m.signErr)
	}
}

func TestEscWhileWaitingStopsSignIn(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Setup = "hang" })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	wait := m.handle(keyMsg("enter")) // starts agentchat setup; do not block on it
	if m.signPhase != signConnecting || m.signCancel == nil {
		t.Fatal("enter should start sign-in")
	}
	// Read events until the browser step, as Bubble Tea would.
	for i := 0; i < 2 && wait != nil; i++ {
		msg := wait()
		wait = m.handle(msg)
	}
	if m.signURL == "" {
		t.Fatal("the browser_opened event should have arrived")
	}
	frames(m, 30)
	if s := screen(m); !strings.Contains(s, "This PC ›") || !strings.Contains(s, "‹ Agent Chat") {
		t.Fatalf("the track should show while waiting, chevrons facing in:\n%s", s)
	}
	var pid int
	for i := 0; i < 300 && pid == 0; i++ {
		if raw, err := os.ReadFile(filepath.Join(f.dir, "setup.pid")); err == nil {
			pid = atoi(string(raw))
		}
		time.Sleep(10 * time.Millisecond)
	}
	press(m, "esc")
	if m.signPhase != signChoose {
		t.Fatal("esc should return to the choice")
	}
	pump(m, wait) // the stopped attempt reports back, and is ignored
	if m.signPhase != signChoose || m.signedNow {
		t.Fatal("a cancelled attempt must not sign in")
	}
	if pid != 0 && processAlive(pid) {
		for i := 0; i < 300 && processAlive(pid); i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if processAlive(pid) {
			t.Fatalf("agentchat setup (pid %d) outlived esc", pid)
		}
	}
}

func TestAlreadySignedInOffersSwitchServer(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	s := screen(m)
	if !strings.Contains(s, "✓ Signed in") || !strings.Contains(s, "switch server") {
		t.Fatalf("a signed-in PC should say so and offer to switch:\n%s", s)
	}
	press(m, "s")
	if m.signPhase != signChoose {
		t.Fatal("s should open the choice")
	}
	press(m, "esc")
	if m.signPhase != signDone || m.step != stepSignIn {
		t.Fatal("esc should back out of switching, still signed in")
	}
	press(m, "s", "down")
	typeText(m, "https://chat.acme.test")
	press(m, "enter")
	wantCall(t, f, "setup --server https://chat.acme.test --json\tstdin=handle")
	if f.state().Server != "https://chat.acme.test" {
		t.Fatal("switching should sign in to the new server")
	}
}

func TestBlockedHarnessIsSetAsideNotFatal(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Blocked = []string{"cursor"}
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatalf("a blocked harness must not fail setup: %s", m.apply.failure)
	}
	// Planned again without the blocked one, and that plan was applied.
	wantCall(t, f, "clients plan --enable agy,claude,codex,opencode --json\tstdin=null")
	st := f.state()
	if !st.Clients[0].Configured || st.Clients[4].Configured {
		t.Fatalf("the rest should be connected and cursor left alone: %+v", st.Clients)
	}
	if len(m.apply.manual) != 1 || m.apply.manual[0].name != "Cursor" || !strings.Contains(m.apply.manual[0].snippet, "agentchat-mcp") {
		t.Fatalf("the manual step was not kept for the person: %+v", m.apply.manual)
	}
	if s := screen(m); !strings.Contains(s, "! Cursor") || !strings.Contains(s, "needs a manual step") {
		t.Fatalf("the blocker should be on the page:\n%s", s)
	}
	// Cursor is still wanted, so it stays switched on and unconnected.
	if m.baseline["cursor"] {
		t.Fatal("a blocked harness is not connected")
	}
}

func TestStalePlanIsPlannedAgain(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.StaleOnce = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatalf("one stale plan should be retried, got: %s", m.apply.failure)
	}
	plans, applies := 0, 0
	for _, c := range f.calls() {
		if strings.HasPrefix(c, "clients plan") {
			plans++
		}
		if strings.HasPrefix(c, "clients apply") {
			applies++
		}
	}
	if plans != 2 || applies != 2 {
		t.Fatalf("expected plan, apply (stale), plan, apply: %d plans, %d applies", plans, applies)
	}
	if !f.state().Clients[0].Configured {
		t.Fatal("the second apply should have connected the harnesses")
	}
}

func TestDoctorFailureShowsFixAndStillWaits(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.DoctorFail = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	s := screen(m)
	for _, want := range []string{"Setup finished, with a note", "✗ Background service", "connected to peers", "$ agentchat setup", "Press enter to continue"} {
		if !strings.Contains(s, want) {
			t.Errorf("a failed check should show %q:\n%s", want, s)
		}
	}
}

func TestRefusedSettingStaysAsItWas(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Clients[0].Configured = true
		s.OwnRefused = true
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter") // Safety
	press(m, "space", "enter")          // own-computer actions on, Apply
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatal("a refused setting is a note, not a failure")
	}
	if m.safety[safetyOwn] || f.state().Own {
		t.Fatal("a refused setting must read Off again")
	}
	if s := screen(m); !strings.Contains(s, "! Allow agents to run actions I request from other PCs") {
		t.Fatalf("the refused setting should be flagged:\n%s", s)
	}
}

func TestQuitDuringAWriteWaitsForIt(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	// Step frame by frame. The moment clients apply has been issued but has
	// not run yet, ask to quit: the write must finish first.
	asked, quit := false, false
	for i := 0; i < 2000 && !quit; i++ {
		cmd := m.handle(frameMsg(time.Time{}))
		if !asked && m.apply.phase == applyRunning && m.apply.started && m.apply.writing() {
			asked = true
			if press(m, "q") {
				t.Fatal("q must not close the installer in the middle of a write")
			}
			if !m.quitting {
				t.Fatal("q during a write should be remembered")
			}
		}
		quit = pump(m, cmd)
	}
	if !asked {
		t.Fatal("the test never saw the write in flight")
	}
	if !quit {
		t.Fatal("the installer should close once the write has finished")
	}
	if !f.state().Clients[0].Configured || !m.mutated {
		t.Fatal("the write in flight should have completed")
	}
}

func TestDemoBackendJourneyTouchesNothing(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newTestModel(t, d, 120, 38, options{demo: true})
	press(m, "enter", "enter") // Welcome, sign in
	if m.signPhase != signDone {
		t.Fatalf("demo sign-in should finish, phase %d", m.signPhase)
	}
	press(m, "enter", "enter", "enter")
	finishApply(t, m)
	press(m, "enter")
	if m.step != stepReady {
		t.Fatal("the demo should reach Ready")
	}
	if s := screen(m); !strings.Contains(s, "demo") {
		t.Fatalf("a rehearsal must say so in the header:\n%s", s)
	}
}

func TestPreflightFailureIsShownWithRetry(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Contract = 9 })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	if m.signPhase != signError {
		t.Fatalf("expected the error phase, got %d", m.signPhase)
	}
	if s := screen(m); !strings.Contains(s, "Could not check this PC") {
		t.Fatalf("the failure should be explained:\n%s", s)
	}
	st := f.state()
	st.Contract = 1
	saveFake(f.dir, st)
	press(m, "enter")
	if m.signPhase != signChoose || !m.clientsKnown || !m.settingsKnown {
		t.Fatalf("retry should look at this PC again (phase %d)", m.signPhase)
	}
}

func TestHarnessVersionWarningSurfacesOnApplyAndDedupesWithDoctor(t *testing.T) {
	const warnMsg = "Antigravity 1.5.24 (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo and blocks matching tool calls on hook error; upgrade to >= 1.5.27 and restart open sessions."
	const restartMsg = "Restart open sessions (or Paseo daemon) to load Agent Chat."
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.PlanWarnings = map[string][]string{"agy": {warnMsg}}
		s.PlanFixes = map[string]string{"agy": "agy update"}
		s.RestartNote = restartMsg
		s.DoctorWarnings = []Finding{
			{
				OK:         true,
				Severity:   "warn",
				Category:   "client",
				Harness:    "agy",
				Code:       "agy_version_warning",
				Message:    warnMsg,
				FixCommand: "agy update",
			},
		}
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	if m.apply.phase != applyDone {
		t.Fatalf("version warning must not fail setup: %s", m.apply.failure)
	}
	if len(m.apply.warnings) != 1 {
		t.Fatalf("identical plan and doctor warnings must be deduped to 1, got %+v", m.apply.warnings)
	}
	s := screen(m)
	for _, want := range []string{"Setup finished, with a note", "! Antigravity 1.5.24", "$ agy update", restartMsg, "Press enter to continue"} {
		if !strings.Contains(s, want) {
			t.Errorf("Apply screen missing %q:\n%s", want, s)
		}
	}
	if count := strings.Count(s, "$ agy update"); count != 1 {
		t.Errorf("expected $ agy update once, saw %d:\n%s", count, s)
	}
	// Ready screen stays visually untouched (no warning banner crowding Go Live).
	press(m, "enter")
	if m.step != stepReady {
		t.Fatal("enter should advance from Apply to Ready")
	}
	if rs := screen(m); strings.Contains(rs, "agy update") {
		t.Fatalf("Go Live screen should remain clean:\n%s", rs)
	}
}

func TestPlanOnlyWarningWithoutDoctorWarningStillSurfaces(t *testing.T) {
	const warnMsg = "Claude Code disableAllHooks is true; hooks will not run until disabled."
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.PlanWarnings = map[string][]string{"claude": {warnMsg}}
	})
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	s := screen(m)
	if !strings.Contains(s, "Setup finished, with a note") || !strings.Contains(s, "! Claude Code disableAllHooks") {
		t.Fatalf("plan-only warning must never be swallowed:\n%s", s)
	}
}
