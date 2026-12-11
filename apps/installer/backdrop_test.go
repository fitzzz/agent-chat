package main

import (
	"fmt"
	"image"
	"strings"
	"testing"
)

// fitAt draws the bare field for a band at a moment.
func fitAt(w, rows int, level backdropLevel, tick int) *backdrop {
	var bd backdrop
	bd.fit(w, rows, level, rgb{0x16, 0x14, 0x1F}, true, tick, float64(tick*waveStep)/fps, 0, 0)
	return &bd
}

// At any window size, landscape or portrait, the ribbons are drawn as a
// sparse grid of ramp glyphs with plenty of untouched space, and each has a
// bright ridge somewhere.
func TestBackdropRibbonsAtAnySize(t *testing.T) {
	for _, sz := range [][2]int{{60, 18}, {80, 24}, {120, 38}, {160, 48}, {200, 60}, {300, 80}, {70, 50}, {60, 70}} {
		bd := fitAt(sz[0], sz[1]-4, backdropSubtle, 40)
		if len(bd.cells) != sz[0]*(sz[1]-4) {
			t.Fatalf("%v: %d cells for the band", sz, len(bd.cells))
		}
		inked, ridge := 0, 0
		for i, c := range bd.cells {
			if c.tone == 0 {
				continue
			}
			inked++
			if i%bd.w%2 == 1 {
				t.Fatalf("%v: a glyph off the sparse grid at column %d", sz, i%bd.w)
			}
			if int(c.tone) > len(waveRamp) || waveRamp[c.tone-1] != c.ch {
				t.Fatalf("%v: a cell outside the ramp: %+v", sz, c)
			}
			if c.ch == '@' || c.ch == '%' {
				ridge++
			}
		}
		share := float64(inked) / float64(len(bd.cells)/2)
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
	bd := fitAt(120, 34, backdropSubtle, 10)
	first := &bd.cells[0]
	before := append([]bcell(nil), bd.cells...)
	bd.fit(120, 34, backdropSubtle, bd.bg, true, 10, float64(10*waveStep)/fps, 0, 0)
	if &bd.cells[0] != first {
		t.Fatal("the same clock step should reuse the drawn field")
	}
	bd.fit(120, 34, backdropSubtle, bd.bg, true, 30, float64(30*waveStep)/fps, 0, 0)
	moved := 0
	for i := range before {
		if before[i] != bd.cells[i] {
			moved++
		}
	}
	if moved < 40 {
		t.Fatalf("a second later the ribbons should have moved, only %d cells changed", moved)
	}
	calm, swollen := fitAt(120, 34, backdropSubtle, 30), &backdrop{}
	swollen.fit(120, 34, backdropSubtle, calm.bg, true, 30, float64(30*waveStep)/fps, 0.8, 0)
	count := func(bd *backdrop) (n int) {
		for _, c := range bd.cells {
			if c.tone > 0 {
				n++
			}
		}
		return n
	}
	if count(swollen) <= count(calm) {
		t.Fatalf("a swell should widen the ribbons: %d vs %d", count(swollen), count(calm))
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
	if m.glide.target == 0 {
		t.Fatal("a step change should glide the ribbons to a new pose")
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

// With motion off the ribbons rest on one pose: nothing ticks and nothing moves.
func TestBackdropRestsWithMotionOff(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{noMotion: true})
	press(m, "enter", "enter")
	frames(m, 5)
	a := m.View().Content
	frames(m, 300)
	if m.View().Content != a {
		t.Fatal("with motion off the ribbons should not move")
	}
	if m.swell.pos != 0 || m.glide.pos != 0 {
		t.Fatal("with motion off there is no swell and no glide")
	}
	m.ticking, m.waveWait = false, false
	if _, cmd := m.Update(waveTickMsg{}); cmd != nil {
		t.Fatal("with motion off nothing should tick")
	}
	if screen(m) == pageScreen(m) {
		t.Fatal("the resting ribbons should still show")
	}
}

// cells returns a frame as rows of runes, one per cell.
func cells(t *testing.T, s string, w int) [][]rune {
	t.Helper()
	var out [][]rune
	for _, l := range strings.Split(s, "\n") {
		r := []rune(l)
		if len(r) != w {
			return nil // a wide glyph on screen: compare nothing rather than guess
		}
		out = append(out, r)
	}
	return out
}

// Every page keeps its own text exactly as it was: the header, the key bar
// and the clearing around the page are untouched, and outside the clearing
// the picture only ever fills cells the page left blank.
func TestBackdropNeverTouchesThePage(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		f := newFake(t, func(s *fakeState) { s.Setup = "manual" })
		m := newTestModel(t, f.be, sz[0], sz[1], options{})
		check := func(name string, wantArt bool) {
			t.Helper()
			where := fmt.Sprintf("%dx%d %s", sz[0], sz[1], name)
			checkFrame(t, m, where)
			with, without := cells(t, screen(m), m.width), cells(t, pageScreen(m), m.width)
			if with == nil || without == nil {
				return
			}
			art := 0
			for y := range with {
				for x := range with[y] {
					a, b := with[y][x], without[y][x]
					inside := image.Pt(x, y).In(m.knock)
					edge := y < 2 || y >= m.height-2
					switch {
					case (inside || edge || b != ' ') && a != b:
						t.Fatalf("%s: the backdrop changed the page at (%d,%d): %q became %q", where, x, y, b, a)
					case a != b:
						art++
					}
				}
			}
			if wantArt && art < m.width {
				t.Errorf("%s: only %d cells of the picture show", where, art)
			}
		}
		frames(m, 260)
		check("welcome", true)
		press(m, "enter")
		frames(m, 30)
		check("sign in", true)
		press(m, "enter")
		frames(m, 90)
		check("signed in", true)
		press(m, "enter")
		frames(m, 30)
		check("tools", true)
		press(m, "enter")
		frames(m, 30)
		check("safety", true)
		press(m, "enter")
		finishApply(t, m)
		check("apply", true)
		press(m, "enter")
		frames(m, 400)
		check("go live", false)
	}
}

// b steps the backdrop through subtle, medium and off, on any page, and off
// draws exactly the page; in the Self-hosted field a b is just a letter.
func TestBackdropKeyCycles(t *testing.T) {
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 120, 38, options{})
	frames(m, 260)
	if m.backdrop != backdropSubtle {
		t.Fatalf("the backdrop should start subtle, got %s", m.backdrop)
	}
	if !strings.Contains(screen(m), "b backdrop") {
		t.Fatal("Welcome should offer b for the backdrop")
	}
	for _, want := range []backdropLevel{backdropMedium, backdropOff, backdropSubtle} {
		press(m, "b")
		if m.backdrop != want {
			t.Fatalf("b should step to %s, got %s", want, m.backdrop)
		}
		if !strings.Contains(m.hint, "Backdrop: "+want.String()) {
			t.Fatalf("b should say what it chose, got %q", m.hint)
		}
	}
	press(m, "b", "b")
	if screen(m) != pageScreen(m) {
		t.Fatal("off should draw exactly the page")
	}
	press(m, "b")

	press(m, "enter", "down")
	frames(m, 30)
	typeText(m, "b")
	if m.backdrop != backdropSubtle {
		t.Fatal("typing b in the Self-hosted field must not change the backdrop")
	}
	if !strings.Contains(m.urlInput.Value(), "b") {
		t.Fatalf("b should be typed into the field, got %q", m.urlInput.Value())
	}
}

// With motion off the backdrop is still there, and every frame still fits.
func TestBackdropWithMotionOffAndLightTheme(t *testing.T) {
	light := false
	f := newFake(t, nil)
	m := newTestModel(t, f.be, 80, 24, options{noMotion: true, forceDark: &light})
	frames(m, 5)
	checkFrame(t, m, "80x24 light, no motion")
	if screen(m) == pageScreen(m) {
		t.Fatal("the backdrop should show with motion off")
	}
	if !strings.Contains(m.View().Content, "38;2;") {
		t.Fatal("the backdrop should be drawn in a set colour")
	}
}
