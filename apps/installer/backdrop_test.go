package main

import (
	"fmt"
	"image"
	"strings"
	"testing"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// fitAt draws the bare wave for a band at a moment.
func fitAt(w, rows int, tick int, swell float64) *backdrop {
	var bd backdrop
	mo := waveMoment{t: float64(tick*waveStep) / fps, swell: swell}
	bd.fit(w, rows, tick, mo, styleWave, loomBursts{}, 1, newTheme(true), singGeo{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
	return &bd
}

// At any window size, landscape or portrait, the ribbons are drawn as a
// sparse grid of ramp glyphs with plenty of untouched space, and each has a
// bright ridge somewhere.
func TestBackdropRibbonsAtAnySize(t *testing.T) {
	for _, sz := range [][2]int{{60, 18}, {80, 24}, {120, 38}, {160, 48}, {200, 60}, {300, 80}, {70, 50}, {60, 70}} {
		bd := fitAt(sz[0], sz[1]-4, 40, 0)
		inked, ridge := 0, 0
		for i, v := range bd.val {
			ch, _, ok := waveGlyph(float64(v))
			if !ok {
				continue
			}
			inked++
			if i%bd.w%2 == 1 {
				t.Fatalf("%v: a glyph off the sparse grid at column %d", sz, i%bd.w)
			}
			if ch == '@' || ch == '%' {
				ridge++
			}
			if int(bd.hue[i]) >= waveHues {
				t.Fatalf("%v: a hue off the gradient: %d", sz, bd.hue[i])
			}
		}
		share := float64(inked) / float64(len(bd.val)/2)
		if share < 0.08 || share > 0.45 {
			t.Errorf("%v: the ribbons should fill some but far from all of the grid, got %.0f%%", sz, share*100)
		}
		if ridge == 0 {
			t.Errorf("%v: no bright ridge anywhere", sz)
		}
	}
}

// The ribbons move on their clock, are cached between clock steps, and swell.
func TestBackdropMovesAndIsCached(t *testing.T) {
	th := newTheme(true)
	bd := fitAt(120, 34, 10, 0)
	first := &bd.val[0]
	before := append([]float32(nil), bd.val...)
	bd.fit(120, 34, 10, waveMoment{t: float64(10*waveStep) / fps}, styleWave, loomBursts{}, 1, th, singGeo{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
	if &bd.val[0] != first {
		t.Fatal("the same clock step should reuse the drawn field")
	}
	bd.fit(120, 34, 30, waveMoment{t: float64(30*waveStep) / fps}, styleWave, loomBursts{}, 1, th, singGeo{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
	moved := 0
	for i := range before {
		if before[i] != bd.val[i] {
			moved++
		}
	}
	if moved < 40 {
		t.Fatalf("a second later the ribbons should have moved, only %d cells changed", moved)
	}
	count := func(bd *backdrop) (n int) {
		for _, v := range bd.val {
			if v > 0 {
				n++
			}
		}
		return n
	}
	if calm, swollen := fitAt(120, 34, 30, 0), fitAt(120, 34, 30, 0.8); count(swollen) <= count(calm) {
		t.Fatalf("a swell should widen the ribbons: %d vs %d", count(swollen), count(calm))
	}
}

// The palette belongs to the installer's warm brand gradient: no tone is a
// cool blue, and the brightest ridges lean warm (coral to amber) somewhere.
func TestBackdropPaletteIsTheBrandGradient(t *testing.T) {
	for _, dark := range []bool{true, false} {
		var bd backdrop
		th := newTheme(dark)
		bg := rgb{0x17, 0x28, 0x22}
		if !dark {
			bg = rgb{0xFF, 0xFF, 0xFF}
		}
		bd.palette(th, backdropMedium, bg)
		warm := false
		for h := 0; h < waveHues; h++ {
			for k := range waveRamp {
				c := bd.tones[h][k]
				if int(c.b) > int(c.r)+40 && int(c.b) > int(c.g)+60 && int(c.r) < 0x60 {
					t.Errorf("dark=%v: tone %d,%d is a cool blue: %+v", dark, h, k, c)
				}
			}
			ridge := bd.tones[h][len(waveRamp)-1]
			if dark && ridge.r > ridge.b && ridge.g > 0x80 {
				warm = true
			}
		}
		if dark && !warm {
			t.Error("the ridges should glint warm somewhere along the gradient")
		}
	}
}

// A step change swells the ribbons and glides them to a new pose on springs;
// at rest the frame loop stops and the ribbons wake on their own slow beat.
func TestBackdropSwellsAndTicksSlowlyAtRest(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	if m.swell.vel == 0 && m.swell.pos == 0 {
		t.Fatal("a step change should kick the swell")
	}
	if m.glide.target == 0 || !m.bursts.step.on {
		t.Fatal("a step change should glide the ribbons and send a packet burst")
	}
	press(m, "enter") // Tools, a still page
	frames(m, 400)
	if m.needsFrames() {
		t.Fatal("at rest the 60 fps frame loop should stop")
	}
	m.ticking, m.waveWait = false, false
	_, cmd := m.Update(waveTickMsg{})
	if cmd == nil || !m.waveWait {
		t.Fatal("at rest the ribbons should schedule their own slow tick")
	}
	before := m.waveT
	m.Update(waveTickMsg{})
	if m.waveT != before+waveStep {
		t.Fatalf("a slow tick should move the ribbon clock by %d frames, got %d", waveStep, m.waveT-before)
	}
	m.backdrop = backdropOff
	m.waveWait = false
	if _, cmd := m.Update(waveTickMsg{}); cmd != nil {
		t.Fatal("with the backdrop off nothing should tick")
	}
}

// With motion off every backdrop rests on one pose: nothing ticks and nothing moves.
func TestBackdropRestsWithMotionOff(t *testing.T) {
	for _, style := range []backdropStyle{styleWave, styleSingularity, styleLoom, styleMatrix} {
		f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
		m := newTestModel(t, f.be, 120, 38, options{noMotion: true, backdrop: style})
		press(m, "enter", "enter")
		frames(m, 5)
		a := m.View().Content
		frames(m, 300)
		if m.View().Content != a {
			t.Fatalf("%s: with motion off the backdrop should not move", style)
		}
		if m.swell.pos != 0 || m.glide.pos != 0 || m.bursts.step.on {
			t.Fatalf("%s: with motion off there is no swell, glide or burst", style)
		}
		m.ticking, m.waveWait = false, false
		if _, cmd := m.Update(waveTickMsg{}); cmd != nil {
			t.Fatalf("%s: with motion off nothing should tick", style)
		}
		if screen(m) == pageScreen(m) {
			t.Fatalf("%s: the resting backdrop should still show", style)
		}
	}
}

// cells returns a frame as rows of cells, one string per cell; a wide glyph
// takes its cell and leaves an empty string in the next.
func cells(s string) [][]string {
	var out [][]string
	for _, l := range strings.Split(s, "\n") {
		var row []string
		for l != "" {
			cl, w := ansi.FirstGraphemeCluster(l, ansi.GraphemeWidth)
			l = l[len(cl):]
			row = append(row, cl)
			for k := 1; k < w; k++ {
				row = append(row, "")
			}
		}
		out = append(out, row)
	}
	return out
}

// Every page keeps its own text exactly as it was, with every backdrop and
// both clearing styles: the header and the key bar are untouched, the picture
// only fills cells the page leaves blank, never within a clean margin of the
// page's text (feathered), and never inside the clearing but for its hairline
// (framed).
func TestBackdropNeverTouchesThePage(t *testing.T) {
	frameGlyphs := "╭╮╰╯─│"
	for _, style := range []backdropStyle{styleWave, styleSingularity, styleLoom, styleMatrix} {
		for _, halo := range []haloMode{haloFeathered, haloFramed} {
			for _, sz := range [][2]int{{120, 38}, {80, 24}} {
				f := newFake(t, func(s *fakeState) { s.Setup = "manual" })
				m := newTestModel(t, f.be, sz[0], sz[1], options{backdrop: style})
				m.halo = halo
				check := func(name string, wantArt bool) {
					t.Helper()
					where := fmt.Sprintf("%s %s %dx%d %s", style, halo, sz[0], sz[1], name)
					checkFrame(t, m, where)
					with, without := cells(screen(m)), cells(pageScreen(m))
					// Each row's text span, for the feathered margin.
					span := make([][2]int, len(without))
					for y, row := range without {
						span[y] = [2]int{-1, -1}
						if y < 2 || y >= m.height-2 {
							continue // the header and the key bar keep no margin
						}
						for x, c := range row {
							if c != " " && c != "" {
								if span[y][0] < 0 {
									span[y][0] = x
								}
								span[y][1] = x
							}
						}
					}
					near := func(x, y int) bool {
						for dy := -1; dy <= 1; dy++ {
							yy := y + dy
							if yy < 0 || yy >= len(span) || span[yy][0] < 0 {
								continue
							}
							pad := 2
							if dy != 0 {
								pad = 0
							}
							if x >= span[yy][0]-pad && x <= span[yy][1]+pad {
								return true
							}
						}
						return false
					}
					art := 0
					for y := range with {
						for x := range with[y] {
							a, b := with[y][x], without[y][x]
							if a == b {
								continue
							}
							edge := y < 2 || y >= m.height-2
							inner := image.Pt(x, y).In(m.knock.Inset(1))
							onFrame := image.Pt(x, y).In(m.knock) && !inner
							switch {
							case edge || b != " ":
								t.Fatalf("%s: the backdrop changed the page at (%d,%d): %q became %q", where, x, y, b, a)
							case halo == haloFeathered && near(x, y):
								t.Fatalf("%s: the backdrop is in the page's margin at (%d,%d): %q", where, x, y, a)
							case halo == haloFramed && inner:
								t.Fatalf("%s: the backdrop is inside the clearing at (%d,%d): %q", where, x, y, a)
							case halo == haloFramed && onFrame && !strings.Contains(frameGlyphs, a):
								t.Fatalf("%s: the clearing's edge holds %q at (%d,%d)", where, a, x, y)
							}
							art++
						}
					}
					if wantArt && art < m.width/3 {
						t.Errorf("%s: only %d cells of the picture show", where, art)
					}
				}
				frames(m, 260)
				check("welcome", true)
				press(m, "enter")
				frames(m, 30)
				// At 80x24 the Sign in card leaves no room above it for the hole.
				check("sign in", !(style == styleSingularity && sz[0] == 80))
				press(m, "enter")
				frames(m, 90)
				check("signed in", false)
				press(m, "enter")
				frames(m, 30)
				check("tools", false)
				press(m, "enter")
				frames(m, 30)
				check("safety", true)
				press(m, "enter")
				finishApply(t, m)
				check("apply", false)
				press(m, "enter")
				frames(m, 400)
				check("go live", false)
			}
		}
	}
}

// b steps the strength, f the clearing style and v the picture, on any page;
// in the Self-hosted field each is just a letter.
func TestBackdropKeysCycle(t *testing.T) {
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 120, 38, options{})
	frames(m, 260)
	if m.backdrop != backdropSubtle || m.halo != haloFeathered || m.style != styleAuto {
		t.Fatalf("defaults should be subtle, feathered, auto; got %s %s %s", m.backdrop, m.halo, m.style)
	}
	if !strings.Contains(screen(m), "b backdrop") {
		t.Fatal("Welcome should offer b for the backdrop")
	}
	for _, want := range []backdropLevel{backdropMedium, backdropOff, backdropSubtle} {
		press(m, "b")
		if m.backdrop != want || !strings.Contains(m.hint, "Strength: "+want.String()) {
			t.Fatalf("b should step to %s and say so, got %s %q", want, m.backdrop, m.hint)
		}
	}
	press(m, "b", "b")
	if screen(m) != pageScreen(m) {
		t.Fatal("off should draw exactly the page")
	}
	press(m, "b")
	press(m, "f")
	if m.halo != haloFramed || m.hint != "Frame: framed (press f to compare)" {
		t.Fatalf("f should switch to framed and say so, got %s %q", m.halo, m.hint)
	}
	press(m, "f")
	for _, want := range []backdropStyle{styleWave, styleSingularity, styleLoom, styleMatrix, styleAuto} {
		press(m, "v")
		if m.style != want || !strings.Contains(m.hint, "Backdrop: "+want.title()+" (v to switch · b strength · f frame)") {
			t.Fatalf("v should step to %s and say so, got %s %q", want, m.style, m.hint)
		}
		checkFrame(t, m, "after v")
	}

	press(m, "enter", "down")
	frames(m, 30)
	typeText(m, "bfv")
	if m.backdrop != backdropSubtle || m.halo != haloFeathered || m.style != styleAuto {
		t.Fatal("typing b, f or v in the Self-hosted field must not change the backdrop")
	}
	if !strings.Contains(m.urlInput.Value(), "bfv") {
		t.Fatalf("the letters should be typed into the field, got %q", m.urlInput.Value())
	}
}

// --backdrop names each style.
func TestBackdropFlagNames(t *testing.T) {
	for s := styleAuto; s < backdropStyles; s++ {
		if got, ok := parseBackdropStyle(s.String()); !ok || got != s {
			t.Fatalf("%q should parse to itself", s)
		}
	}
	if _, ok := parseBackdropStyle("rainbow"); ok {
		t.Fatal("an unknown style should be refused")
	}
}

// The rain's glyphs are each one cell wide, and none is a CJK ideograph or a
// full-width kana.
func TestMatrixGlyphsAreOneCellWide(t *testing.T) {
	for _, r := range matrixGlyphs {
		if w := ansi.StringWidth(string(r)); w != 1 {
			t.Errorf("%q (U+%04X) is %d cells wide", r, r, w)
		}
		if unicode.Is(unicode.Han, r) || (r >= 0x30A0 && r <= 0x30FF) {
			t.Errorf("%q (U+%04X) is not a half-width Matrix glyph", r, r)
		}
	}
	kana := 0
	for _, r := range matrixGlyphs {
		if r >= 0xFF71 && r <= 0xFF9D {
			kana++
		}
	}
	if kana != 0xFF9D-0xFF71+1 {
		t.Errorf("all %d half-width katakana should be in the pool, got %d", 0xFF9D-0xFF71+1, kana)
	}
}

// Auto plays the wave until Go Live, then the rain, which opens with a
// cascade; r there sends another and the key bar offers it as a pulse.
func TestAutoBackdropRainsOnGoLive(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter")
	if m.activeStyle() != styleWave {
		t.Fatalf("auto should play the wave on Tools, got %s", m.activeStyle())
	}
	m = readyModel(t, 120, 38, options{})
	if m.activeStyle() != styleMatrix {
		t.Fatalf("auto should rain on Go Live, got %s", m.activeStyle())
	}
	if !m.bursts.party.on || m.shock.target != 1 {
		t.Fatal("arriving on Go Live should open with a cascade")
	}
	frames(m, 120)
	kana := func() bool {
		for _, r := range screen(m) {
			if r >= 0xFF71 && r <= 0xFF9D {
				return true
			}
		}
		return false
	}
	if !kana() {
		t.Fatal("the rain should show katakana on Go Live")
	}
	if !strings.Contains(screen(m), "r pulse") || strings.Contains(screen(m), "confetti") {
		t.Fatal("the Go Live key bar should offer r pulse, not confetti")
	}
	was := m.bursts.party.t
	press(m, "r")
	if m.bursts.party.t == was {
		t.Fatal("r should send a fresh cascade")
	}
	still := readyModel(t, 120, 38, options{noMotion: true})
	if strings.Contains(screen(still), "r pulse") || still.bursts.party.on {
		t.Fatal("with motion off there is no pulse to offer")
	}
}

// The loom names the real harnesses, never made-up people, and has no relay
// box in the middle.
func TestLoomNamesTheRealHarnesses(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 200, 60, options{backdrop: styleLoom})
	frames(m, 260)
	s := screen(m)
	seen := 0
	for _, name := range loomHarnesses {
		if strings.Contains(s, name) {
			seen++
		}
	}
	if seen < 4 {
		t.Fatalf("most harnesses should be named around the edge, saw %d:\n%s", seen, s)
	}
	for _, fake := range []string{"relay", "reese", "priya", "mika", "ci-03"} {
		if strings.Contains(s, fake) {
			t.Fatalf("%q should not be on the loom", fake)
		}
	}
	if !strings.ContainsFunc(s, func(r rune) bool { return r > 0x2800 && r <= 0x28FF }) {
		t.Fatal("the loom should draw braille comets and mesh")
	}
}

// A styled blank in the page (the filled prompt pill, a field) keeps its own
// look even on a row the picture also draws on: only cells that get a glyph
// are rewritten.
func TestBackdropKeepsStyledBlanks(t *testing.T) {
	for _, style := range []backdropStyle{styleWave, styleSingularity, styleLoom, styleMatrix} {
		m := newModel(newDemoBackend(), options{noMotion: true, backdrop: style})
		m.width, m.height = 120, 38
		m.step = stepReady
		m.celebrate.set(1)
		pill := "\x1b[48;2;1;2;3mab  cd\x1b[m"
		lines := make([]string, m.height)
		for y := range lines {
			lines[y] = strings.Repeat(" ", m.width)
			if y >= 2 && y < m.height-2 {
				lines[y] = strings.Repeat(" ", 57) + pill + strings.Repeat(" ", m.width-63)
			}
		}
		before := append([]string(nil), lines...)
		out := m.paintBackdrop(lines, image.Rectangle{})
		changed := 0
		for y := range out {
			if out[y] != before[y] {
				changed++
			}
			if y >= 2 && y < m.height-2 && !strings.Contains(out[y], pill) {
				t.Fatalf("%s: row %d lost the styled pill: %q", style, y, out[y])
			}
			if ansi.StringWidth(out[y]) != m.width {
				t.Fatalf("%s: row %d is %d cells wide", style, y, ansi.StringWidth(out[y]))
			}
		}
		if changed == 0 {
			t.Fatalf("%s: the picture should draw on some of these rows", style)
		}
	}
}

// Auto plays the singularity on Sign in; a fresh sign-in sends a golden flare
// across the disk, r there replays the flare and the greeting, and the
// greeting's plaque is clean: no fill behind the text and no star.
func TestSingularityOnSignIn(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = false, false, "" })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter")
	if m.activeStyle() != styleSingularity {
		t.Fatalf("auto should play the singularity on Sign in, got %s", m.activeStyle())
	}
	press(m, "enter") // the fake signs in
	if m.signPhase != signDone || !m.bursts.flare.on {
		t.Fatal("a fresh sign-in should send the flare")
	}
	frames(m, 200)
	was := m.bursts.flare.t
	press(m, "r")
	if m.bursts.flare.t == was || m.signGreetFrame != 0 {
		t.Fatal("r on the signed-in page should replay the flare and the greeting")
	}
	frames(m, 200)
	raw := strings.Split(m.View().Content, "\n")
	found := false
	for _, l := range raw {
		if strings.Contains(ansi.Strip(l), "Welcome to the singularity") {
			found = true
			if strings.Contains(l, "48;2;") || strings.Contains(l, "48;5;") {
				t.Errorf("the greeting should sit on the terminal's own background: %q", l)
			}
			if strings.Contains(l, "✦") {
				t.Error("the greeting has no star")
			}
			if !strings.HasPrefix(strings.TrimLeft(strings.SplitN(ansi.Strip(l), "│", 2)[1], " "), "Welcome") ||
				!strings.HasPrefix(strings.SplitN(ansi.Strip(l), "│", 2)[1], "  Welcome") {
				t.Errorf("the greeting should be left-aligned with a two-cell inset: %q", ansi.Strip(l))
			}
		}
	}
	if !found {
		t.Fatal("the greeting should be on screen")
	}
	disk := newModel(newDemoBackend(), options{noMotion: true, backdrop: styleSingularity})
	disk.width, disk.height = 120, 38
	lines := make([]string, 38)
	for i := range lines {
		lines[i] = strings.Repeat(" ", 120)
	}
	out := disk.paintBackdrop(lines, image.Rectangle{})
	if !strings.ContainsAny(strings.Join(out, ""), "@%#") {
		t.Fatal("the disk should have bright filaments near the horizon")
	}
}
