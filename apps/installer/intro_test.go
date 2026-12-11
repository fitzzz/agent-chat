package main

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func introModel(t *testing.T, w, h int, o options) *model {
	t.Helper()
	d := newDemoBackend()
	d.pace = 0
	return newIntroModel(t, d, w, h, o)
}

// solidTiles counts the cells of a frame painted with a background colour:
// the colour grid itself.
func solidTiles(frame string) int {
	n := 0
	for _, line := range strings.Split(frame, "\n") {
		filled := false
		for _, part := range strings.Split(line, "\x1b[")[1:] {
			i := strings.IndexByte(part, 'm')
			if i < 0 {
				continue
			}
			switch sgr := part[:i]; {
			case strings.Contains(sgr, "48;2;"):
				filled = true
			case sgr == "" || strings.HasPrefix(sgr, "0"):
				filled = false
			}
			if filled {
				n += ansi.StringWidth(part[i+1:])
			}
		}
	}
	return n
}

func TestIntroPlaysBeforeWelcomeAndFitsEveryFrame(t *testing.T) {
	light := false
	for _, o := range []options{{}, {forceDark: &light}} {
		for _, sz := range [][2]int{{120, 38}, {80, 24}, {200, 60}, {121, 39}, {64, 20}, {60, 18}} {
			m := introModel(t, sz[0], sz[1], o)
			if !m.introShowing() {
				t.Fatalf("%v: the pulse should play before Welcome", sz)
			}
			peak := 0
			for i := 0; m.intro.on; i++ {
				if i > introFrames {
					t.Fatalf("%v: the pulse never ended", sz)
				}
				checkFrame(t, m, fmt.Sprintf("%dx%d dark=%v intro frame %d", sz[0], sz[1], m.th.dark, i))
				peak = max(peak, solidTiles(m.View().Content))
				frames(m, 1)
			}
			if peak != sz[0]*sz[1] {
				t.Errorf("%v: at full bloom the grid should cover all %d cells, edge to edge; it covered %d", sz, sz[0]*sz[1], peak)
			}
			if m.step != stepWelcome || m.introShowing() {
				t.Fatalf("%v: the pulse should end on Welcome", sz)
			}
			checkFrame(t, m, fmt.Sprintf("%dx%d welcome after the pulse", sz[0], sz[1]))
			if head := strings.Split(screen(m), "\n")[0]; !strings.Contains(head, "Agent Chat Setup") {
				t.Errorf("%v: the header should be back once the pulse has passed: %q", sz, head)
			}
		}
	}
}

func TestIntroRunsAboutOnePointEightSeconds(t *testing.T) {
	if s := float64(introFrames) / fps; s < 1.5 || s > 2.0 {
		t.Fatalf("the pulse lasts %.2fs, outside 1.5s to 2.0s", s)
	}
	m := introModel(t, 120, 38, options{})
	n := 0
	for m.intro.on {
		frames(m, 1)
		n++
	}
	if n != introFrames {
		t.Fatalf("the pulse took %d frames, want %d", n, introFrames)
	}
}

// The wave enters at the top-left corner and leaves by the bottom-right, both
// times travelling the same way.
func TestIntroSweepsInAndOutFromTopLeftToBottomRight(t *testing.T) {
	m := introModel(t, 120, 38, options{})
	const none = -1
	firstLit := map[string]int{"tl": none, "br": none}
	firstClear := map[string]int{"tl": none, "br": none}
	corner := func(lines []string, name string) string {
		if name == "tl" {
			return ansi.Truncate(lines[0], 2, "")
		}
		return ansi.Cut(lines[len(lines)-1], m.width-2, m.width)
	}
	for i := 0; m.intro.on; i++ {
		lines := strings.Split(m.View().Content, "\n")
		for _, name := range []string{"tl", "br"} {
			lit := strings.Contains(corner(lines, name), "48;2;")
			if lit && firstLit[name] == none {
				firstLit[name] = i
			}
			if !lit && firstLit[name] != none && firstClear[name] == none {
				firstClear[name] = i
			}
		}
		frames(m, 1)
	}
	if firstLit["tl"] == none || firstLit["br"] == none {
		t.Fatalf("both corners should light up: %v", firstLit)
	}
	if firstLit["tl"] >= firstLit["br"] {
		t.Errorf("the colour should reach the top-left (frame %d) before the bottom-right (frame %d)", firstLit["tl"], firstLit["br"])
	}
	if firstClear["tl"] == none || firstClear["tl"] <= firstLit["br"] {
		t.Errorf("the whole console should be lit before the way out begins: top-left cleared at %d, bottom-right lit at %d", firstClear["tl"], firstLit["br"])
	}
	// The bottom-right corner is the very last cell to let go.
	if firstClear["br"] != none && firstClear["br"] <= firstClear["tl"] {
		t.Errorf("the way out should also run top-left (frame %d) to bottom-right (frame %d)", firstClear["tl"], firstClear["br"])
	}
}

// At full bloom the four corners are the Lip Gloss grid's four colours.
func TestIntroBloomsIntoTheLipGlossGrid(t *testing.T) {
	m := introModel(t, 120, 38, options{})
	m.intro.fit(m.width, m.height, m.th)
	in := &m.intro
	near := func(got rgb, want string) bool {
		var r, g, b int
		fmt.Sscanf(want, "#%02X%02X%02X", &r, &g, &b)
		d := func(a uint8, b int) int { return max(int(a)-b, b-int(a)) }
		return d(got.r, r) <= 3 && d(got.g, g) <= 3 && d(got.b, b) <= 3
	}
	for _, c := range []struct {
		name string
		got  rgb
		want string
	}{
		{"top-left", in.grid[0], "#F25D94"},
		{"top-right", in.grid[in.tw-1], "#EDFF82"},
		{"bottom-left", in.grid[(m.height-1)*in.tw], "#643AFF"},
		{"bottom-right", in.grid[m.height*in.tw-1], "#19E6C4"},
	} {
		if !near(c.got, c.want) {
			t.Errorf("%s tile is %v, want %s", c.name, c.got, c.want)
		}
	}
	// At full bloom, with the crest long gone from the top-left, the screen
	// shows exactly that grid.
	frames(m, introTrailStart)
	lines := strings.Split(m.View().Content, "\n")
	if want := "\x1b[48;2;242;93;148m  "; !strings.HasPrefix(lines[0], want) {
		t.Errorf("the top-left tile should be two cells of hot pink, got %q", lines[0][:min(len(lines[0]), 40)])
	}
	if s := screen(m); strings.Contains(s, "Agent Chat Setup") || strings.Contains(s, "quit") {
		t.Error("the pulse is full bleed: no header and no key bar while the grid covers the window")
	}
}

func TestIntroStampsTheWordmarkWhereWelcomeDrawsIt(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	for _, sz := range [][2]int{{120, 38}, {80, 24}, {200, 60}, {121, 39}} {
		m := introModel(t, sz[0], sz[1], options{})
		x, y, ok := m.welcomeMark()
		if !ok {
			t.Fatalf("%v: there is room for the wordmark here", sz)
		}
		frames(m, introTrailStart)
		bloom := strings.Split(screen(m), "\n")
		for m.intro.on {
			frames(m, 1)
		}
		frames(m, 400)
		welcome := strings.Split(screen(m), "\n")
		for row, art := range mark {
			want := string(art)
			wRunes := []rune(welcome[y+row])
			bRunes := []rune(bloom[y+row])
			if got := string(wRunes[x : x+len(art)]); got != want {
				t.Fatalf("%v: Welcome draws wordmark row %d somewhere else than welcomeMark says:\n%q\n%q", sz, row, got, want)
			}
			if got := string(bRunes[x : x+len(art)]); got != want {
				t.Fatalf("%v: at full bloom wordmark row %d should be stamped on the grid in place:\n%q\n%q", sz, row, got, want)
			}
		}
	}
	// A window too small for the wordmark still gets its pulse.
	m := introModel(t, 64, 20, options{})
	if _, _, ok := m.welcomeMark(); ok {
		t.Fatal("64x20 has no room for the big wordmark")
	}
}

func TestIntroHandsOverToWelcomeWithoutAJump(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	m := introModel(t, 120, 38, options{})
	for m.intro.frame < introFrames-1 {
		frames(m, 1)
	}
	last := m.View().Content
	frames(m, 1)
	if m.intro.on {
		t.Fatal("the pulse should be over")
	}
	// Apart from a last spark or two in the far corner, the final frame of
	// the pulse already is Welcome.
	a, b := []rune(ansi.Strip(last)), []rune(ansi.Strip(m.View().Content))
	if len(a) != len(b) {
		t.Fatalf("the last frame of the pulse and the first frame of Welcome differ in size: %d and %d", len(a), len(b))
	}
	diff := 0
	for i := range a {
		if a[i] != b[i] {
			diff++
		}
	}
	if diff > 8 {
		t.Errorf("the pulse should hand over to Welcome without a jump: %d cells changed", diff)
	}
	if strings.Contains(last, "48;2;") {
		t.Error("no colour tile should be left on the last frame of the pulse")
	}
	if m.welcomeFrame != introWelcomeAtEnd {
		t.Fatalf("Welcome should pick up at frame %d, got %d", introWelcomeAtEnd, m.welcomeFrame)
	}
	// The wordmark is already lit, the tagline is arriving, the prompt is next.
	s := screen(m)
	if !strings.Contains(s, string(mark[3])) || !strings.Contains(s, welcomeTagline) {
		t.Fatalf("Welcome should open with the wordmark lit and the tagline arriving:\n%s", s)
	}
	if strings.Contains(s, "enter to") {
		t.Fatal("the prompt types in after the pulse, not during it")
	}
	seen := map[int]bool{}
	for i := 0; i < 120; i++ {
		frames(m, 1)
		seen[m.welcomeTyped()] = true
	}
	for n := 1; n <= len(welcomeCTA); n++ {
		if !seen[n] {
			t.Fatalf("after the pulse the prompt jumped past %d characters: it must type in", n)
		}
	}
}

func TestAnyKeySkipsTheIntroAndQuitStillQuits(t *testing.T) {
	for _, k := range []string{"enter", "space", "esc", "x", "r", "down", "backspace"} {
		for _, at := range []int{0, 20, 60, 100} {
			m := introModel(t, 120, 38, options{})
			frames(m, at)
			if quit := press(m, k); quit {
				t.Fatalf("%s at frame %d quit the installer", k, at)
			}
			if m.introShowing() || m.step != stepWelcome {
				t.Fatalf("%s at frame %d should skip straight to Welcome (step %d, intro %v)", k, at, m.step, m.intro.on)
			}
			checkFrame(t, m, fmt.Sprintf("welcome after %s at frame %d", k, at))
			if head := strings.Split(screen(m), "\n")[0]; !strings.Contains(head, "Agent Chat Setup") {
				t.Fatalf("%s at frame %d: Welcome's header should be on screen: %q", k, at, head)
			}
			// The key that skipped is spent: the next enter moves on.
			press(m, "enter")
			if m.step != stepSignIn {
				t.Fatalf("after skipping with %s, enter should open Sign in, got step %d", k, m.step)
			}
		}
	}
	for _, k := range []string{"q", "ctrl+c"} {
		m := introModel(t, 120, 38, options{})
		frames(m, 12)
		if !press(m, k) {
			t.Fatalf("%s should quit during the pulse", k)
		}
	}
}

// A skip before the wave has uncovered the wordmark opens Welcome the way it
// always opened; a late skip keeps the wordmark the wave already uncovered.
func TestSkippingEarlyOrLateLandsCleanly(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	early := introModel(t, 120, 38, options{})
	frames(early, 10)
	press(early, "enter")
	if early.welcomeFrame != 0 {
		t.Fatalf("an early skip should start Welcome from its first frame, got %d", early.welcomeFrame)
	}
	late := introModel(t, 120, 38, options{})
	frames(late, introFrames-8)
	if !strings.Contains(screen(late), string(mark[3])) {
		t.Fatal("near the end the wave has uncovered the wordmark")
	}
	press(late, "enter")
	if !strings.Contains(screen(late), string(mark[len(mark)-1])) {
		t.Fatalf("a late skip must not hide the wordmark again:\n%s", screen(late))
	}
}

func TestRReplaysTheIntroFromWelcome(t *testing.T) {
	m := introModel(t, 120, 38, options{})
	for m.intro.on {
		frames(m, 1)
	}
	frames(m, 300)
	if !strings.Contains(screen(m), "replay intro") {
		t.Fatalf("the key bar should offer the replay:\n%s", screen(m))
	}
	for round := 0; round < 3; round++ {
		press(m, "r")
		if !m.introShowing() || m.intro.frame != 0 {
			t.Fatalf("round %d: r on Welcome should replay the pulse from the beginning", round)
		}
		if s := screen(m); strings.Contains(s, "Agent Chat Setup") || strings.TrimSpace(s) != "" {
			t.Fatalf("round %d: the replay starts from an empty console:\n%s", round, s)
		}
		n := 0
		for m.intro.on {
			checkFrame(t, m, fmt.Sprintf("replay %d frame %d", round, n))
			frames(m, 1)
			n++
		}
		if n != introFrames {
			t.Fatalf("round %d: the replay ran %d frames, want %d", round, n, introFrames)
		}
		frames(m, 300)
		if s := screen(m); !strings.Contains(s, "enter to set up on this computer ›") {
			t.Fatalf("round %d: after the replay Welcome should settle as usual:\n%s", round, s)
		}
	}
	// r only means replay on Welcome.
	press(m, "enter")
	press(m, "r")
	if m.intro.on {
		t.Fatal("r must not start the pulse on another step")
	}
}

func TestReducedMotionSkipsTheIntroEntirely(t *testing.T) {
	light := false
	for _, o := range []options{{noMotion: true}, {noMotion: true, forceDark: &light}} {
		m := introModel(t, 120, 38, o)
		if m.intro.on || m.introShowing() {
			t.Fatal("with motion off there is no pulse")
		}
		s := screen(m)
		if !strings.Contains(s, "Agent Chat Setup") || !strings.Contains(s, "enter to set up on this computer") {
			t.Fatalf("with motion off the first frame is the finished Welcome:\n%s", s)
		}
		if strings.Contains(s, "replay") {
			t.Fatal("with motion off there is nothing to replay")
		}
		press(m, "r")
		if m.intro.on || m.step != stepWelcome {
			t.Fatal("r should do nothing with motion off")
		}
		checkFrame(t, m, "welcome with motion off")
		press(m, "enter")
		if m.step != stepSignIn {
			t.Fatal("enter should move on from Welcome at once")
		}
	}
}

// The pulse waits for the window, so its first frame is never missed, and a
// resize in the middle of it keeps every frame exact.
func TestIntroWaitsForTheWindowAndSurvivesResize(t *testing.T) {
	d := newDemoBackend()
	d.pace = 0
	m := newModel(d, options{})
	t.Cleanup(m.cancel)
	frames(m, 30)
	if m.intro.frame != 0 {
		t.Fatalf("the pulse started before the window size was known (frame %d)", m.intro.frame)
	}
	if m.View().Content != "" {
		t.Fatal("nothing is drawn before the window size is known")
	}
	m.handle(tea.WindowSizeMsg{Width: 120, Height: 38})
	frames(m, 40)
	checkFrame(t, m, "intro at 120x38")
	for _, sz := range [][2]int{{200, 60}, {61, 19}, {90, 28}} {
		m.handle(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		checkFrame(t, m, fmt.Sprintf("intro resized to %dx%d", sz[0], sz[1]))
		frames(m, 5)
		checkFrame(t, m, fmt.Sprintf("intro after resize to %dx%d", sz[0], sz[1]))
	}
	m.handle(tea.WindowSizeMsg{Width: 40, Height: 10})
	if !strings.Contains(screen(m), "little small") {
		t.Fatal("a tiny window still asks for room during the pulse")
	}
}

// A frame is built from style runs, not one escape sequence per cell, and
// behind the crest the grid holds still, so the renderer only ever repaints
// the two moving edges.
func TestIntroFramesAreCheapToDraw(t *testing.T) {
	m := introModel(t, 200, 60, options{})
	biggest := 0
	for m.intro.on {
		biggest = max(biggest, len(m.View().Content))
		frames(m, 1)
	}
	if perCell := float64(biggest) / (200 * 60); perCell > 16 {
		t.Errorf("the heaviest frame spends %.1f bytes per cell; tiles should share one style per pair of cells", perCell)
	}
	m = introModel(t, 120, 38, options{})
	frames(m, introTrailStart)
	a := strings.Split(m.View().Content, "\n")
	frames(m, 1)
	b := strings.Split(m.View().Content, "\n")
	still := 0
	for i := range a {
		if a[i] == b[i] {
			still++
		}
	}
	if still < len(a)/2 {
		t.Errorf("at full bloom most rows should be identical from one frame to the next, only %d of %d were", still, len(a))
	}
}

func BenchmarkIntroFrame120x38(b *testing.B) { benchIntro(b, 120, 38) }
func BenchmarkIntroFrame200x60(b *testing.B) { benchIntro(b, 200, 60) }

// benchIntro draws every frame of the pulse in turn; the time per op is the
// average cost of one frame.
func benchIntro(b *testing.B, w, h int) {
	d := newDemoBackend()
	d.pace = 0
	m := newModel(d, options{})
	b.Cleanup(m.cancel)
	m.handle(tea.WindowSizeMsg{Width: w, Height: h})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.intro.on, m.intro.frame = true, i%introFrames
		_ = m.View().Content
	}
}
