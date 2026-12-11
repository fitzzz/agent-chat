package main

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// checkFrame asserts a frame fits its window exactly: one line per row, each
// exactly as wide as the window, with no em or en dash anywhere.
func checkFrame(t *testing.T, m *model, where string) {
	t.Helper()
	content := m.View().Content
	lines := strings.Split(content, "\n")
	if len(lines) != m.height {
		t.Errorf("%s: %d lines in a %d-row window", where, len(lines), m.height)
	}
	for i, l := range lines {
		if w := ansi.StringWidth(l); w != m.width {
			t.Errorf("%s: line %d is %d cells wide in a %d-column window: %q", where, i, w, m.width, ansi.Strip(l))
			break
		}
	}
	if strings.ContainsAny(content, "\u2014\u2013") {
		t.Errorf("%s: an em or en dash is on screen", where)
	}
}

// walk drives every screen and phase of the installer, calling visit on each.
func walk(t *testing.T, w, h int, o options, visit func(m *model, where string)) {
	t.Helper()
	f := newFake(t, func(s *fakeState) { s.Setup = "manual"; s.Blocked = []string{"cursor"}; s.DoctorFail = true })
	m := newTestModel(t, f.be, w, h, o)
	at := func(name string) { visit(m, fmt.Sprintf("%dx%d %s", w, h, name)) }

	for i := 0; i < 260; i++ {
		frames(m, 1)
		if i%7 == 0 {
			at(fmt.Sprintf("welcome frame %d", i))
		}
	}
	press(m, "enter")
	at("sign in")
	press(m, "down")
	for i := 0; i < 30; i++ {
		frames(m, 1)
		at("self-hosted opening")
	}
	press(m, "enter")
	at("self-hosted empty error")
	typeText(m, "https://chat.a-very-long-company-name.example.com/agent-chat/with/a/long/path")
	at("self-hosted typed")
	press(m, "up")
	frames(m, 30)
	at("back on agent chat")

	// Hold sign-in at the waiting step.
	st := f.state()
	st.Setup = "hang"
	saveFake(f.dir, st)
	wait := m.handle(keyMsg("enter"))
	at("sign in starting")
	for i := 0; i < 2 && wait != nil; i++ {
		wait = m.handle(wait())
	}
	for i := 0; i < 80; i++ {
		frames(m, 1)
		at("sign in waiting")
	}
	press(m, "esc")
	pump(m, wait)

	// No browser: the link and code are shown.
	st = f.state()
	st.Setup = "manual"
	saveFake(f.dir, st)
	m.signManual, m.signURL, m.signCode = true, fakeDefaultServer+"/link?code=WXYZ-1234&state="+strings.Repeat("x", 90), "WXYZ-1234"
	m.signPhase = signConnecting
	at("sign in manual link")
	m.signPhase = signError
	m.signErr = strings.Repeat("the server said no and went on about it at length ", 5)
	at("sign in error")
	m.signPhase = signChoose
	press(m, "enter")
	for i := 0; i < 90; i++ {
		frames(m, 1)
		at("signed in")
	}

	press(m, "enter")
	at("tools")
	press(m, "down", "space", "a", "a")
	for i := 0; i < 40; i++ {
		frames(m, 1)
		at("tools switching")
	}
	press(m, "enter")
	at("safety")
	press(m, "space", "down", "space")
	for i := 0; i < 40; i++ {
		frames(m, 1)
		at("safety switching")
	}
	press(m, "enter")
	for i := 0; i < 4000 && m.apply.phase == applyRunning; i++ {
		frames(m, 1)
		at("apply running")
	}
	frames(m, 120)
	at("apply done")
	m.apply.phase, m.apply.failure = applyFailed, strings.Repeat("stale plan: files on disk changed since planning ", 4)
	at("apply failed")
	m.apply.phase = applyDone

	press(m, "enter")
	if m.step != stepReady {
		t.Fatalf("%dx%d: expected Ready, got step %d", w, h, m.step)
	}
	press(m, "c", "r")
	for i := 0; i < demoLoop+200; i++ {
		frames(m, 1)
		if i%3 == 0 || (i > demoChipAt-5 && i < demoPasteAt+40) {
			at(fmt.Sprintf("ready t=%d", m.demoT))
		}
	}
}

func TestEveryFrameFitsAt120x38And80x24(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		walk(t, sz[0], sz[1], options{}, func(m *model, where string) { checkFrame(t, m, where) })
	}
}

func TestEveryFrameFitsWithMotionOffAndLightTheme(t *testing.T) {
	light := false
	for _, sz := range [][2]int{{120, 38}, {80, 24}, {100, 30}, {64, 20}, {200, 60}} {
		walk(t, sz[0], sz[1], options{noMotion: true, forceDark: &light}, func(m *model, where string) { checkFrame(t, m, where) })
	}
}

func TestTinyWindowAsksForRoom(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newTestModel(t, d, 40, 10, options{})
	if s := screen(m); !strings.Contains(s, "little small") {
		t.Fatalf("a tiny window should ask for more room:\n%s", s)
	}
	if !press(m, "esc") {
		t.Fatal("esc should close a too-small window")
	}
}

func TestHeaderSaysSetupWithACapital(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := newTestModel(t, d, sz[0], sz[1], options{})
		head := strings.Split(screen(m), "\n")[0]
		if !strings.Contains(head, "Agent Chat Setup") || strings.Contains(head, "setup") {
			t.Errorf("%dx%d header: %q", sz[0], sz[1], head)
		}
		for _, tab := range stepNames {
			if !strings.Contains(head, tab) {
				t.Errorf("%dx%d header is missing the %s tab: %q", sz[0], sz[1], tab, head)
			}
		}
	}
}

func TestWelcomeTypesItsPromptIn(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newTestModel(t, d, 120, 38, options{})
	frames(m, welcomeCTAAt-1)
	if strings.Contains(screen(m), "enter to") {
		t.Fatal("the prompt should not be on screen before it starts typing")
	}
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		frames(m, 1)
		seen[m.welcomeTyped()] = true
	}
	// One character at a time: every length from 1 to the full line appears.
	for n := 1; n <= len(welcomeCTA); n++ {
		if !seen[n] {
			t.Fatalf("the prompt jumped past %d characters: it must type in", n)
		}
	}
	frames(m, 200)
	if s := screen(m); !strings.Contains(s, "enter to set up on this computer ›") {
		t.Fatalf("the finished prompt should read with its chevron settled:\n%s", s)
	}
	if !strings.Contains(screen(m), welcomeTagline) {
		t.Fatal("the tagline is missing")
	}
}

func TestWordmarkIsCrispAndFits(t *testing.T) {
	th := newTheme(true)
	if w := wordmarkWidth(brandWordmark); w > 76 {
		t.Fatalf("the wordmark needs %d cells, more than an 80-column window gives", w)
	}
	for r, g := range pixelFont {
		for _, row := range g {
			if len(row) != len(g[0]) {
				t.Errorf("glyph %c has ragged rows", r)
			}
		}
	}
	for _, r := range brandWordmark {
		if _, ok := pixelFont[r]; !ok && r != ' ' {
			t.Errorf("no glyph for %c", r)
		}
	}
	rows := renderWordmark(th, brandWordmark, 5, make([]float64, letterCount(brandWordmark)), -1)
	if len(rows) != 5 {
		t.Fatalf("expected 5 rows, got %d", len(rows))
	}
	plain := ""
	for _, r := range rows {
		if w := ansi.StringWidth(r); w != wordmarkWidth(brandWordmark) {
			t.Errorf("wordmark row is %d cells, want %d", w, wordmarkWidth(brandWordmark))
		}
		plain += ansi.Strip(r)
	}
	// Bold half-block pixel font matching Prototype 1.
	if !strings.ContainsAny(plain, "█▀▄") {
		t.Error("the wordmark should use bold half-block glyphs")
	}
	if strings.TrimSpace(ansi.Strip(rows[0])) != "" {
		t.Error("letters at rest should leave headroom above for the bounce")
	}
}

func TestSignInTrackShowsOnlyWhileSigningIn(t *testing.T) {
	// The track is hidden until sign-in starts (the chevrons, facing in, are
	// checked while waiting in TestEscWhileWaitingStopsSignIn) and put away
	// again once signed in, so the greeting and the vortex breathe.
	d := newDemoBackend()
	d.pace = 0
	m := newTestModel(t, d, 120, 38, options{})
	press(m, "enter")
	if s := screen(m); strings.Contains(s, "This PC") {
		t.Fatalf("the track must be hidden until sign-in starts:\n%s", s)
	}
	press(m, "enter")
	frames(m, 90)
	if m.signPhase != signDone {
		t.Fatalf("the demo should have signed in, phase %d", m.signPhase)
	}
	if s := screen(m); strings.Contains(s, "This PC") || !strings.Contains(s, "Press enter to continue") {
		t.Fatalf("signed in, the track is put away:\n%s", s)
	}
}
func TestSignedInTypesSingularityGreeting(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = false, false, "" })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter") // Sign in
	press(m, "enter") // sign in via fake -> signDone with account "Fitz"
	if m.signPhase != signDone {
		t.Fatalf("expected signDone, got phase %d", m.signPhase)
	}
	if strings.Contains(screen(m), "Welcome to the singularity") {
		t.Fatal("the greeting should type in rather than appearing on frame 0")
	}
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		frames(m, 1)
		seen[m.signGreetTyped(58)] = true
	}
	want1 := "Welcome to the singularity, " + m.signAccount + "."
	const want2 = "I hope you're enjoying your stay."
	total := len([]rune(want1)) + len([]rune(want2))
	for n := 1; n <= total; n++ {
		if !seen[n] {
			t.Fatalf("singularity greeting skipped length %d: it must type one character at a time", n)
		}
	}
	s := pageScreen(m)
	if !strings.Contains(s, want1) || !strings.Contains(s, want2) {
		t.Fatalf("finished signed-in screen should show %q and %q:\n%s", want1, want2, s)
	}
	// Blank line separates Signed in from the greeting plaque.
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if strings.Contains(l, "✓ Signed in") && i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != "" {
			t.Fatalf("expected a blank line below Signed in, got %q", lines[i+1])
		}
	}
	// Re-running when already signed in also populates the account name from status.
	f2 := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m2 := newTestModel(t, f2.be, 120, 38, options{noMotion: true})
	press(m2, "enter")
	if s2 := screen(m2); !strings.Contains(s2, "Welcome to the singularity, Fitz.") || !strings.Contains(s2, want2) {
		t.Fatalf("already-signed-in screen should keep the user's name:\n%s", s2)
	}
}

func TestToolsPageHeadingAndToggles(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := newTestModel(t, f.be, sz[0], sz[1], options{})
		press(m, "enter", "enter")
		frames(m, 30)
		s := screen(m)
		if !strings.Contains(s, "Which harnesses would you like to connect to Agent Chat?") {
			t.Fatalf("%v: the single-line heading is missing:\n%s", sz, s)
		}
		for _, old := range []string{"Choose your coding tools", "Agent Chat connects the ones you select", "[✓]", "[ ]", " of "} {
			if strings.Contains(s, old) {
				t.Errorf("%v: %q should be gone", sz, old)
			}
		}
		if n := strings.Count(s, "━━━●"); n != 5 {
			t.Errorf("%v: expected 5 pills switched on, saw %d:\n%s", sz, n, s)
		}
		if n := strings.Count(s, "●━━━"); n != 2 {
			t.Errorf("%v: expected 2 quiet pills under Also supported, saw %d", sz, n)
		}
		press(m, "space")
		frames(m, 40)
		if n := strings.Count(screen(m), "●━━━"); n != 3 {
			t.Errorf("%v: switching one off should show 3 off pills, saw %d", sz, n)
		}
		// A harness that is not on this PC cannot be switched on.
		for i := 0; i < 12; i++ {
			press(m, "down")
			rows := m.selectable()
			if id := rows[m.cur].ID; id == "zed" || id == "gemini" {
				t.Fatalf("the cursor landed on %s, which is not on this PC", id)
			}
		}
	}
}

func TestPillIsARainbowWhenOn(t *testing.T) {
	th := newTheme(true)
	on, off := pill(th, 1, true), pill(th, 0, true)
	if ansi.Strip(on) != "━━━●" || ansi.Strip(off) != "●━━━" {
		t.Fatalf("pill shapes: %q / %q", ansi.Strip(on), ansi.Strip(off))
	}
	// On, each track cell has its own colour (the gradient); off, one colour.
	colours := func(s string) int {
		seen := map[string]bool{}
		for _, part := range strings.Split(s, "\x1b[")[1:] {
			if i := strings.IndexByte(part, 'm'); i > 0 && strings.HasPrefix(part, "38;") {
				seen[part[:i]] = true
			}
		}
		return len(seen)
	}
	if colours(on) < 4 {
		t.Errorf("a pill that is on should blend through the brand colours, got %d colours", colours(on))
	}
	if colours(off) > 2 {
		t.Errorf("a pill that is off should be quiet, got %d colours", colours(off))
	}
	for _, p := range []float64{-0.3, 0.2, 0.5, 0.8, 1.4} {
		if w := ansi.StringWidth(pill(th, p, true)); w != 4 {
			t.Errorf("pill at %.1f is %d cells wide", p, w)
		}
	}
}

func TestSafetyShowsOnlyTheTwoRealSettings(t *testing.T) {
	f := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.Reads = true
	})
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := newTestModel(t, f.be, sz[0], sz[1], options{})
		press(m, "enter", "enter", "enter")
		frames(m, 30)
		s := pageScreen(m)
		body := strings.Split(s, "\n")
		body = body[2 : len(body)-2] // the page, without header and key bar
		var text []string
		for _, l := range body {
			if strings.TrimSpace(l) != "" {
				text = append(text, strings.TrimSpace(l))
			}
		}
		if len(text) != 3 {
			t.Fatalf("%v: Safety should be a heading and two rows, with no subtext, got %d lines:\n%s", sz, len(text), strings.Join(text, "\n"))
		}
		if text[0] != "Safety" {
			t.Errorf("%v: heading %q", sz, text[0])
		}
		if !strings.Contains(text[1], "Allow agents to run actions I request from other PCs") || !strings.Contains(text[1], "Off") || !strings.Contains(text[1], "●━━━") {
			t.Errorf("%v: first row should read Off from the CLI: %q", sz, text[1])
		}
		if !strings.Contains(text[2], "Allow peers to read outside the working directory") || !strings.Contains(text[2], "Off") || !strings.Contains(text[2], "●━━━") {
			t.Errorf("%v: second row should read Off when workspace-only reads is true on the CLI: %q", sz, text[2])
		}
	}
}

func TestApplyMovesOnOnlyWhenClean(t *testing.T) {
	// A clean finish rests a moment at 100%, then moves on to Go Live by
	// itself; enter must do nothing while it runs, and there is no command
	// preview line any more.
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 80, 24, options{})
	press(m, "enter", "enter", "enter", "enter")
	for i := 0; i < 4000 && m.apply.phase == applyRunning; i++ {
		frames(m, 1)
		if s := screen(m); strings.Contains(s, "$ agentchat") {
			t.Fatalf("the command preview line is gone:\n%s", s)
		}
		if m.apply.phase == applyRunning && (press(m, "enter") || m.step != stepApply) {
			t.Fatal("enter must do nothing while Apply is running")
		}
	}
	for i := 0; i < 600 && !m.progress.settled(); i++ {
		frames(m, 1)
	}
	if s := screen(m); m.step != stepApply || !strings.Contains(s, "100%") || !strings.Contains(s, "Setup complete") {
		t.Fatalf("a clean finish should first rest at 100%%:\n%s", s)
	}
	frames(m, applyAutoFrames+2)
	if m.step != stepReady {
		t.Fatal("a clean finish should move on to Go Live by itself")
	}

	// With a note, it waits for enter.
	g := newFake(t, func(s *fakeState) {
		s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
		s.DoctorFail = true
	})
	w := newTestModel(t, g.be, 80, 24, options{})
	press(w, "enter", "enter", "enter", "enter")
	finishApply(t, w)
	frames(w, 900)
	if w.step != stepApply || !strings.Contains(screen(w), "Press enter to continue") {
		t.Fatal("with a note, Apply must wait for enter")
	}
}

func TestUpdateKeepsFramesRunningOnlyWhenNeeded(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter") // Tools: a still page
	frames(m, 200)
	if m.needsFrames() {
		t.Fatal("a page at rest should stop the frame loop")
	}
	press(m, "space")
	if !m.needsFrames() {
		t.Fatal("a moving switch needs frames")
	}
	if _, cmd := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30}); cmd == nil {
		t.Fatal("Update should schedule a frame while something moves")
	}
}

func TestApplyWarningAndRestartNoteFitAllWindowSizes(t *testing.T) {
	const warnMsg = "Antigravity 1.5.24 (< 1.5.25) drops eager/alwaysLoad MCP tools in agy acp/Paseo and blocks matching tool calls on hook error; upgrade to >= 1.5.27 and restart open sessions."
	const restartMsg = "Restart open sessions (or Paseo daemon) to load Agent Chat."
	for _, sz := range [][2]int{{120, 38}, {80, 24}, {64, 20}} {
		f := newFake(t, func(s *fakeState) {
			s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer
			s.PlanWarnings = map[string][]string{"agy": {warnMsg}}
			s.PlanFixes = map[string]string{"agy": "agy update"}
			s.RestartNote = restartMsg
			s.DoctorWarnings = []Finding{{
				OK: true, Severity: "warn", Category: "client",
				Harness: "agy", Code: "agy_version_warning", Message: warnMsg, FixCommand: "agy update",
			}}
		})
		m := newTestModel(t, f.be, sz[0], sz[1], options{noMotion: true})
		press(m, "enter", "enter", "enter", "enter")
		finishApply(t, m)
		checkFrame(t, m, fmt.Sprintf("%dx%d apply with warning", sz[0], sz[1]))
	}
}
