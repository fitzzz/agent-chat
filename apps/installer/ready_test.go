package main

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// readyModel walks a signed-in PC straight to the Ready page.
func readyModel(t *testing.T, w, h int, o options) *model {
	t.Helper()
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, w, h, o)
	press(m, "enter", "enter", "enter", "enter")
	finishApply(t, m)
	press(m, "enter")
	if m.step != stepReady {
		t.Fatalf("expected Ready, got step %d", m.step)
	}
	return m
}

func at(m *model, t int) {
	for m.demoT != t {
		frames(m, 1)
	}
}

func TestReadyLeadsWithTheHeadlineAndOneNextStep(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := readyModel(t, sz[0], sz[1], options{})
		// The badge must never stack or cascade, at any moment of the loop.
		for i := 0; i < demoLoop+50; i += 7 {
			frames(m, 7)
			s := screen(m)
			if n := strings.Count(s, nextStepLabel); n != 1 {
				t.Fatalf("%v t=%d: %q appears %d times, want exactly 1:\n%s", sz, m.demoT, nextStepLabel, n, s)
			}
		}
		s := screen(m)
		lines := strings.Split(s, "\n")
		first := ""
		for _, l := range lines[2:] {
			if strings.TrimSpace(l) != "" {
				first = strings.TrimSpace(l)
				break
			}
		}
		if first != "Agent Chat is ready on this PC" {
			t.Errorf("%v: the page should lead with the headline, got %q", sz, first)
		}
		// The prompt is on one unbroken line, with the copy pill.
		found := false
		for _, l := range lines {
			found = found || strings.Contains(l, sharePrompt)
		}
		if !found {
			t.Errorf("%v: the prompt must sit on a single line:\n%s", sz, s)
		}
		if !strings.Contains(s, "Copy Prompt") {
			t.Errorf("%v: the copy button is missing:\n%s", sz, s)
		}
		if strings.Contains(s, "c  Copy Prompt") || strings.Contains(s, "c Copy Prompt") {
			t.Errorf("%v: the copy button should not carry a leading c keycap:\n%s", sz, s)
		}
		if badgeRow := row(s, nextStepLabel); badgeRow < 0 || !strings.Contains(lines[badgeRow], "╭") || !strings.Contains(lines[badgeRow], "╮") {
			t.Errorf("%v: Next step badge should sit in the top border of the callout box:\n%s", sz, s)
		}
		if !strings.Contains(s, "▔") {
			t.Errorf("%v: demo windows should have a chrome divider beneath the title bar:\n%s", sz, s)
		}
		raw := m.View().Content
		if !strings.Contains(raw, ";4;") && !strings.Contains(raw, "[4;") && !strings.Contains(raw, ";4m") {
			t.Errorf("%v: the C in Copy Prompt should be underlined as a key mnemonic", sz)
		}
	}
}

func row(s, needle string) int {
	for i, l := range strings.Split(s, "\n") {
		if strings.Contains(l, needle) {
			return i
		}
	}
	return -1
}

func TestTrackerSitsAboveTheTerminals(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := readyModel(t, sz[0], sz[1], options{})
		at(m, demoMsg2At+60)
		s := screen(m)
		hero, tracker, panes, bridge := row(s, nextStepLabel), row(s, "1  Ask for a link"), row(s, "● ● ●  Your agent"), 0
		last := 0
		for i, l := range strings.Split(s, "\n") {
			if strings.Contains(l, "╰") && strings.Contains(l, "Agent Chat") && strings.Contains(l, "╯") {
				last = i
			}
		}
		bridge = last
		if hero < 0 || tracker < 0 || panes < 0 || bridge <= 0 {
			t.Fatalf("%v: hero=%d tracker=%d panes=%d bridge=%d\n%s", sz, hero, tracker, panes, bridge, s)
		}
		if !(tracker < panes && panes < bridge && bridge < hero) {
			t.Fatalf("%v: order must be tracker, terminals, bracket, hero: %d %d %d %d\n%s", sz, tracker, panes, bridge, hero, s)
		}
		for _, want := range []string{"1  Ask for a link", "2  Send it to a colleague", "Your agents talk"} {
			if !strings.Contains(s, want) {
				t.Errorf("%v: tracker is missing %q", sz, want)
			}
		}
	}
}

func TestPanesAreTerminalsWithTheRightNames(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := readyModel(t, sz[0], sz[1], options{})
		at(m, demoReplyAt)
		sEarly := screen(m)
		if !strings.Contains(sEarly, "> Share this session on Agent") {
			t.Errorf("%v: the prompt line should start with the > glyph:\n%s", sz, sEarly)
		}
		at(m, demoMsg3At+80)
		s := screen(m)
		if !strings.Contains(s, "● ● ●  Your agent") || !strings.Contains(s, "● ● ●  Colleague's agent") {
			t.Fatalf("%v: each pane needs window dots and its title:\n%s", sz, s)
		}
		for _, banned := range []string{"Your session", "Colleague's session", "HOW IT WORKS", "flaky"} {
			if strings.Contains(s, banned) {
				t.Errorf("%v: %q must not appear", sz, banned)
			}
		}
		if !strings.Contains(s, "● Got the spec.") || !strings.Contains(s, "● Great. Sharing") {
			t.Errorf("%v: agent replies should start with the ● bullet:\n%s", sz, s)
		}
		// The bracket hangs from both terminals and carries the name.
		ok := false
		for _, l := range strings.Split(s, "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "╰") && strings.HasSuffix(l, "╯") && strings.Contains(l, " Agent Chat ") {
				ok = true
			}
		}
		if !ok || strings.Count(s, "┬") != 2 {
			t.Errorf("%v: the Agent Chat bracket should join both terminals:\n%s", sz, s)
		}
	}
	// With room to spare, each title bar also names its workspace.
	m := readyModel(t, 120, 38, options{})
	at(m, demoMsg1At)
	if s := screen(m); !strings.Contains(s, demoYourRepo) || !strings.Contains(s, demoTheirRepo) {
		t.Errorf("the workspaces should be named in the title bars:\n%s", s)
	}
}

func TestDemoScriptIsTheRealWorkflow(t *testing.T) {
	text := func(ls []termLine) string {
		var out []string
		for _, l := range ls {
			out = append(out, l.text)
		}
		return strings.Join(out, " | ")
	}
	// Step 1: ask for a link.
	s := demoScene(demoReplyAt)
	if s.stage != 0 || s.rightOpen {
		t.Fatalf("step 1 is yours alone: %+v", s)
	}
	if got := text(s.left); got != "Share this session on Agent Chat and give me the link | Share this: agentchat.app/s/k7f2" {
		t.Fatalf("step 1 script: %q", got)
	}
	// Step 2: send it to a colleague.
	s = demoScene(demoLinkedAt)
	if s.stage != 2 || !s.rightOpen || s.wire != 2 {
		t.Fatalf("after connecting: %+v", s)
	}
	if got := text(s.right); got != "agentchat.app/s/k7f2 | Connected over Agent Chat" {
		t.Fatalf("step 2 script: %q", got)
	}
	if demoScene(demoOpenAt).stage != 1 || demoScene(demoLinkedAt-1).stage != 1 {
		t.Fatal("the tracker should light step 2 while the link is sent")
	}
	// Step 3: colleague asks to share, then the two agents talk, alternating, with a packet for each.
	s = demoScene(demoRest)
	if !strings.Contains(text(s.right), demoColleagueAsk) ||
		!strings.Contains(text(s.right), "Sent summary and prototype files.") ||
		!strings.Contains(text(s.left), "Got the spec. Checked the CRM repo: we can reuse the intake route and add co-owner signing.") ||
		!strings.Contains(text(s.right), "Great. Sharing the edge-case notes and screen copy next.") {
		t.Fatalf("step 3 script is wrong:\nleft:  %s\nright: %s", text(s.left), text(s.right))
	}
	wantDir := []int{-1, 1, -1}
	for i, msg := range demoTalk {
		if got := demoScene(msg.at + demoHop/2).packet; got != wantDir[i] {
			t.Errorf("message %d should cross in direction %d, got %d", i+1, wantDir[i], got)
		}
		if demoScene(msg.at-1).packet != 0 || demoScene(msg.at+demoHop).packet != 0 {
			t.Errorf("message %d: the packet should only show while crossing", i+1)
		}
	}
	if s.fade != 0 || s.packet != 0 {
		t.Fatal("the resting frame is the calm finished exchange")
	}
}

func TestLinkIsPastedInOneFrameNeverTyped(t *testing.T) {
	before, after := demoScene(demoPasteAt-1), demoScene(demoPasteAt)
	for _, l := range before.right {
		if l.text != "" {
			t.Fatalf("nothing of the link may be on the right before the paste: %+v", l)
		}
	}
	if len(after.right) == 0 || after.right[0].text != demoLink || after.right[0].kind != lineUser {
		t.Fatalf("the whole link must arrive in one frame: %+v", after.right)
	}
	if after.right[0].flash != 1 {
		t.Error("a paste should flash")
	}
	// No frame ever shows part of the link on the right (the first user line is the pasted link).
	for tt := 0; tt < demoLoop; tt++ {
		rs := demoScene(tt).right
		if len(rs) > 0 && rs[0].kind == lineUser && rs[0].text != "" && rs[0].text != demoLink {
			t.Fatalf("t=%d: a partial link %q was shown, so it looked typed", tt, rs[0].text)
		}
	}
	// By contrast, both your ask and the colleague's follow-up prompt are typed char-by-char.
	a, b := demoScene(demoTypeAt+demoTypeStep*5), demoScene(demoTypeAt+demoTypeStep*6)
	if len(a.left[0].text) != 5 || len(b.left[0].text) != 6 {
		t.Fatalf("the ask should type in: %q then %q", a.left[0].text, b.left[0].text)
	}
	ca := demoScene(demoColleagueTypeAt + demoColleagueTypeStep*5)
	cb := demoScene(demoColleagueTypeAt + demoColleagueTypeStep*6)
	if len(ca.right) < 3 || len(ca.right[2].text) != 5 || len(cb.right[2].text) != 6 {
		t.Fatalf("the colleague's ask should type in: %+v then %+v", ca.right, cb.right)
	}

	// On screen, too: one frame it is not in the colleague's terminal, the
	// next frame all of it is.
	m := readyModel(t, 120, 38, options{})
	at(m, demoPasteAt-1)
	if strings.Contains(screen(m), "> agentchat") {
		t.Fatalf("the link is in the colleague's terminal before the paste:\n%s", screen(m))
	}
	frames(m, 1)
	if !strings.Contains(screen(m), "> "+demoLink) {
		t.Fatalf("the link should be fully there one frame later:\n%s", screen(m))
	}
}

func TestDemoIsPacedForReading(t *testing.T) {
	secs := float64(demoLoop) / fps
	if secs < 18 || secs > 25 {
		t.Fatalf("one loop takes %.1fs, want 18 to 25", secs)
	}
	// Every message gets a generous pause before the next thing happens.
	if gap := float64(demoMsg2At-demoMsg1At) / fps; gap < 2.5 {
		t.Errorf("only %.1fs to read the first message", gap)
	}
	if gap := float64(demoMsg3At-demoMsg2At) / fps; gap < 3 {
		t.Errorf("only %.1fs to read the long reply", gap)
	}
	if gap := float64(demoFadeAt-demoMsg3At) / fps; gap < 3 {
		t.Errorf("only %.1fs on the finished exchange", gap)
	}
	if hop := float64(demoHop) / fps; hop < 0.6 {
		t.Errorf("a packet crosses in %.2fs: too fast to follow", hop)
	}
}

func TestConnectorsLightUpWhenAMessageCrosses(t *testing.T) {
	m := readyModel(t, 120, 38, options{})
	at(m, demoMsg1At-5)
	calm := m.View().Content
	if strings.Contains(screen(m), "━") && strings.Count(screen(m), "◆") != 2 {
		t.Fatal("at rest the link is ◆───◆ and nothing glows")
	}
	if n := strings.Count(screen(m), "◆"); n != 2 {
		t.Fatalf("the transfer connector should rest as two diamonds, saw %d", n)
	}
	at(m, demoMsg1At+demoHop/2)
	s := screen(m)
	lit := m.View().Content
	if lit == calm {
		t.Fatal("nothing changed while the message crossed")
	}
	// The spark is in the gap between the terminals, and the bracket glows.
	sparkRow, bracket := "", ""
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, "│◆") || strings.Contains(l, "◆│") || (strings.Contains(l, "━") && strings.Contains(l, "│") && strings.Contains(l, "●")) {
			sparkRow = l
		}
		if strings.Contains(l, "╰") && strings.Contains(l, "Agent Chat") {
			bracket = l
		}
	}
	if !strings.Contains(sparkRow, "━") {
		t.Errorf("the transfer connector should carry a bright trail:\n%s", s)
	}
	if !strings.Contains(bracket, "━") {
		t.Errorf("the Agent Chat bracket should glow under the packet: %q", bracket)
	}
	// Once it has landed, both go quiet again.
	at(m, demoMsg1At+demoHop+40)
	for _, l := range strings.Split(screen(m), "\n") {
		if strings.Contains(l, "╰") && strings.Contains(l, "Agent Chat") && strings.Contains(l, "━") {
			t.Errorf("the bracket should rest once the message has landed: %q", l)
		}
	}
}

func TestReducedMotionShowsTheFinishedExchange(t *testing.T) {
	m := readyModel(t, 120, 38, options{noMotion: true})
	a := m.View().Content
	frames(m, 500)
	if m.View().Content != a {
		t.Fatal("with motion off the Ready page must hold still")
	}
	s := screen(m)
	for _, want := range []string{"Connected over Agent Chat", "Got the spec.", "Great. Sharing", "Your agents talk", "Agent Chat is ready on this PC"} {
		if !strings.Contains(s, want) {
			t.Errorf("the still frame should show the completed state, missing %q", want)
		}
	}
	if len(m.confetti) != 0 {
		t.Error("no confetti with motion off")
	}
}

func TestCopyKeyClickAndBadge(t *testing.T) {
	m := readyModel(t, 120, 38, options{})
	cmd := m.handle(keyMsg("c"))
	if cmd == nil || m.copies != 1 {
		t.Fatal("c should copy the prompt")
	}
	// The command carries an OSC 52 clipboard write of the exact prompt.
	found := false
	var visit func(tea.Cmd)
	visit = func(c tea.Cmd) {
		if c == nil {
			return
		}
		switch msg := c().(type) {
		case tea.BatchMsg:
			for _, cc := range msg {
				visit(cc)
			}
		default:
			if strings.Contains(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(typeName(msg)), " ", "")), "clipboard") {
				found = true
			}
		}
	}
	visit(cmd)
	if !found {
		t.Error("copying should set the terminal clipboard (OSC 52)")
	}
	frames(m, 12)
	if !strings.Contains(screen(m), "✓ Copied!") {
		t.Fatalf("the Copied! badge should spring out:\n%s", screen(m))
	}
	frames(m, fps*3)
	if strings.Contains(screen(m), "Copied!") {
		t.Fatal("the badge should tuck away again")
	}
	// A click on the Next step box copies too.
	x, y := m.blockX+m.copyRect.Min.X+3, m.blockY+m.copyRect.Min.Y+1
	m.handle(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	if m.copies != 2 {
		t.Fatal("a click on the Next step box should copy")
	}
	m.handle(tea.MouseClickMsg{X: 0, Y: 0, Button: tea.MouseLeft})
	if m.copies != 2 {
		t.Fatal("a click elsewhere should not copy")
	}
	if m.View().MouseMode != tea.MouseModeNone {
		t.Fatal("the Ready page must keep MouseMode off so native terminal text highlighting works")
	}
}

func TestConfettiStaysBehindBoxesAndText(t *testing.T) {
	m := readyModel(t, 120, 38, options{})
	if len(m.confetti) == 0 {
		t.Fatal("arriving on Ready should fire confetti")
	}
	before := len(m.confetti)
	press(m, "r")
	if len(m.confetti) <= before {
		t.Fatal("r should fire more confetti")
	}
	glyphs := strings.Join(confettiGlyphs, "")
	for i := 0; i < 240; i++ {
		frames(m, 1)
		lines := strings.Split(screen(m), "\n")
		for _, c := range m.cards {
			for y := c.Min.Y; y < c.Max.Y; y++ {
				r := []rune(lines[m.blockY+y])
				// The outer cells of a card are its border: confetti must
				// never replace them, and never appear inside.
				for x := c.Min.X; x < c.Max.X && m.blockX+x < len(r); x++ {
					ch := r[m.blockX+x]
					if x == c.Min.X || x == c.Max.X-1 {
						if strings.ContainsRune(glyphs, ch) && ch != '•' {
							t.Fatalf("frame %d: confetti %q replaced a border at (%d,%d)", i, ch, x, y)
						}
					}
				}
			}
		}
		if !strings.Contains(screen(m), sharePrompt) {
			t.Fatalf("frame %d: confetti broke the prompt", i)
		}
	}
}

func typeName(v interface{}) string { return fmt.Sprintf("%T", v) }
