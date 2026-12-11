package main

import (
	"fmt"
	"image"
	"strings"
	"testing"
)

// The Great Wave ink map ships inside the binary and decodes.
func TestBackdropArtIsEmbedded(t *testing.T) {
	im := greatWave()
	if im.w < 120 || im.h < 120 || len(im.px) != im.w*im.h {
		t.Fatalf("the embedded ink map should decode to a usable picture, got %dx%d", im.w, im.h)
	}
	lo, hi := 1.0, 0.0
	for _, v := range im.px {
		lo, hi = min(lo, v), max(hi, v)
	}
	if hi-lo < 0.8 {
		t.Fatalf("the ink map should run from bare paper to full ink, got %.2f..%.2f", lo, hi)
	}
}

// ink sums a block of the fitted picture, as a share of full ink.
func ink(bd *backdrop, x0, y0, x1, y1 int) float64 {
	s, n := 0.0, 0.0
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			s += float64(bd.cells[y*bd.w+x].tone) / backdropTone
			n++
		}
	}
	return s / n
}

// At any window size, landscape or portrait, the picture fills the band and
// keeps its composition: the curling crest on the left carries far more ink
// than the open sky to its right, and the sea at the bottom is drawn.
func TestBackdropResamplesAtAnySize(t *testing.T) {
	for _, sz := range [][2]int{{60, 18}, {80, 24}, {120, 38}, {160, 48}, {200, 60}, {300, 80}, {70, 50}, {60, 70}} {
		var bd backdrop
		rows := sz[1] - 4
		bd.fit(sz[0], rows, backdropSubtle, rgb{0x16, 0x14, 0x1F}, true)
		if len(bd.cells) != sz[0]*rows {
			t.Fatalf("%v: %d cells for a %dx%d band", sz, len(bd.cells), sz[0], rows)
		}
		w, h := sz[0], rows
		crest := ink(&bd, 0, h/5, w*2/5, h*3/5)
		sky := ink(&bd, w*3/5, 0, w, h*2/5)
		sea := ink(&bd, 0, h*3/4, w, h)
		if crest < 2*sky || crest < 0.08 {
			t.Errorf("%v: the crest (%.3f) should stand out from the sky (%.3f)", sz, crest, sky)
		}
		if sea < 0.05 {
			t.Errorf("%v: the sea along the bottom should be drawn (%.3f)", sz, sea)
		}
		for _, c := range bd.cells {
			if c.tone > backdropTone || (c.tone > 0 && !strings.ContainsRune(waveRamp, rune(c.ch))) {
				t.Fatalf("%v: a cell outside the ramp: %+v", sz, c)
			}
		}
	}
}

// The picture is resampled once per size, theme and strength, not per frame.
func TestBackdropIsCachedPerWindow(t *testing.T) {
	var bd backdrop
	bg := rgb{0x16, 0x14, 0x1F}
	bd.fit(120, 34, backdropSubtle, bg, true)
	first := &bd.cells[0]
	bd.fit(120, 34, backdropSubtle, bg, true)
	if &bd.cells[0] != first {
		t.Fatal("the same window should reuse the fitted picture")
	}
	bd.fit(121, 34, backdropSubtle, bg, true)
	if len(bd.cells) != 121*34 {
		t.Fatal("a new size should refit the picture")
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
