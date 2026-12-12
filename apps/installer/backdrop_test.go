package main

import (
	"fmt"
	"image"
	"math"
	"strings"
	"testing"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

// fitAt draws the bare wave for a band at a moment.
func fitAt(w, rows int, tick int, swell float64) *backdrop {
	var bd backdrop
	mo := waveMoment{t: float64(tick*waveStep) / fps, swell: swell}
	bd.fit(w, rows, tick, mo, styleWave, loomBursts{}, 1, newTheme(true), singGeo{}, loomOrbit{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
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
	bd.fit(120, 34, 10, waveMoment{t: float64(10*waveStep) / fps}, styleWave, loomBursts{}, 1, th, singGeo{}, loomOrbit{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
	if &bd.val[0] != first {
		t.Fatal("the same clock step should reuse the drawn field")
	}
	bd.fit(120, 34, 30, waveMoment{t: float64(30*waveStep) / fps}, styleWave, loomBursts{}, 1, th, singGeo{}, loomOrbit{}, rgb{0x16, 0x14, 0x1F}, backdropSubtle)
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

// The palette is the violet to pink half of the brand: every tone has more
// blue than green and more red than green (violet, orchid, pink; never
// orange, amber or brown, which turn muddy on a green terminal).
func TestBackdropPaletteIsVioletToPink(t *testing.T) {
	for _, dark := range []bool{true, false} {
		var bd backdrop
		bg := rgb{0x10, 0x10, 0x18}
		if !dark {
			bg = rgb{0xFF, 0xFF, 0xFF}
		}
		bd.palette(newTheme(dark), backdropMedium, bg)
		for h := 0; h < waveHues; h++ {
			for k := range waveRamp {
				c := bd.tones[h][k]
				if c.b < c.g || c.r < c.g {
					t.Errorf("dark=%v: tone %d,%d is outside violet to pink: %+v", dark, h, k, c)
				}
			}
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
					// Each row's text: one span on the page's rows (boxes are
					// solid), runs of words on the header and the key bar.
					edgeRow := func(y int) bool { return y < 2 || y >= m.height-2 }
					spans := make([][][2]int, len(without))
					for y, row := range without {
						last := -100
						for x, c := range row {
							if c == " " || c == "" {
								continue
							}
							n := len(spans[y])
							switch {
							case n > 0 && (!edgeRow(y) || x-last <= 3):
								spans[y][n-1][1] = x
							default:
								spans[y] = append(spans[y], [2]int{x, x})
							}
							last = x
						}
					}
					near := func(x, y int) bool {
						for dy := -1; dy <= 1; dy++ {
							yy := y + dy
							if yy < 0 || yy >= len(spans) {
								continue
							}
							pad := 2
							if dy != 0 {
								pad = 0
							}
							for _, sp := range spans[yy] {
								if x >= sp[0]-pad && x <= sp[1]+pad {
									return true
								}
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
							inner := image.Pt(x, y).In(m.knock.Inset(1))
							onFrame := image.Pt(x, y).In(m.knock) && !inner
							switch {
							case b != " ":
								t.Fatalf("%s: the backdrop changed the page at (%d,%d): %q became %q", where, x, y, b, a)
							case near(x, y) && !(halo == haloFramed && onFrame):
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

// Auto plays the loom on Tools and the rain on Go Live, which opens with a
// cascade; r there sends another and the key bar offers it as a pulse.
func TestAutoBackdropRainsOnGoLive(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 120, 38, options{})
	press(m, "enter", "enter")
	if m.activeStyle() != styleLoom {
		t.Fatalf("auto should play the loom on Tools, got %s", m.activeStyle())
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

// On normal and tall terminals the full Singularity sits below the header's
// feathered halo so the upper photon-ring arc over the event horizon is never
// sliced flat.
func TestSingularityUpperLobeUnclippedOnSignIn(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {148, 46}, {160, 48}} {
		f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = false, false, "" })
		m := newTestModel(t, f.be, sz[0], sz[1], options{noMotion: true})
		press(m, "enter") // Sign in (signChoose)
		raw := strings.Split(m.View().Content, "\n")
		geo := m.singAt // where the hole was actually drawn
		if geo != singPlace(m.width, m.height, 2, m.knock) {
			t.Fatalf("%dx%d: the hole (%+v) should sit where the Sign in page leaves room for it (%+v)", sz[0], sz[1], geo, singPlace(m.width, m.height, 2, m.knock))
		}
		if topEdge := geo.cy - 0.825*geo.r; topEdge < 3.8 {
			t.Fatalf("%dx%d: upper photon ring reaches row %.2f (inside header halo); cy=%.2f r=%.2f knock=%v",
				sz[0], sz[1], topEdge, geo.cy, geo.r, m.knock)
		}
		// Check that bright photon-ring glyphs actually render directly above
		// the event-horizon shadow (rows 4..ceil(cy - r/2), centered on cx).
		cx := int(geo.cx)
		half := max(2, int(geo.r/2))
		horizonTop := int(math.Ceil(geo.cy - geo.r/2))
		upperHits := 0
		for y := 4; y <= horizonTop && y < len(raw); y++ {
			plain := []rune(ansi.Strip(raw[y]))
			for x := max(0, cx-half); x <= min(len(plain)-1, cx+half); x++ {
				if strings.ContainsRune("@%#x+*:", plain[x]) {
					upperHits++
				}
			}
		}
		if upperHits < 3 {
			var dump strings.Builder
			for y := 0; y < min(22, len(raw)); y++ {
				fmt.Fprintf(&dump, "%02d: %s\n", y, ansi.Strip(raw[y]))
			}
			t.Fatalf("%dx%d: expected visible upper photon ring arc above shadow (rows 4..%d, geo=%+v knock=%v), got %d glyphs:\n%s",
				sz[0], sz[1], horizonTop, geo, m.knock, upperHits, dump.String())
		}
	}
}

// The loom follows the Tools switches: a harness that is off (or not on this
// PC) never sends or receives a packet and is drawn hollow; switching one on
// wakes it with a pulse and joins it to the traffic.
func TestLoomFollowsTheToolsSwitches(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
	m := newTestModel(t, f.be, 160, 48, options{backdrop: styleLoom})
	press(m, "enter", "enter") // Tools
	frames(m, 30)
	idx := func(id string) int {
		for i, x := range loomIDs {
			if x == id {
				return i
			}
		}
		t.Fatalf("no node for %s", id)
		return -1
	}
	zed, agy := idx("zed"), idx("agy")
	if m.bursts.active[zed] {
		t.Fatal("zed is not on this PC: it should be dormant")
	}
	traffic := func(node int) bool {
		var out []loomFlight
		for k := 0; k < 400; k++ {
			out = loomFlights(float64(k)*0.05+m.wavePhase, 0, m.bursts, out)
			for _, fl := range out {
				if fl.from == node || fl.to == node {
					return true
				}
			}
		}
		return false
	}
	if traffic(zed) {
		t.Fatal("a dormant harness must never relay")
	}
	if !m.bursts.active[agy] || !traffic(agy) {
		t.Fatal("a switched-on harness should relay")
	}
	press(m, "space") // Antigravity is first: switch it off
	if m.selected["agy"] || m.bursts.active[agy] || traffic(agy) {
		t.Fatal("switching Antigravity off should stop its traffic")
	}
	if m.bursts.sleep[agy] == 0 {
		t.Fatal("switching Antigravity off should trigger a power-down pulse")
	}
	// Smooth disconnect: conn[agy] ramps down across frames instead of snapping to 0 in 1 frame.
	frames(m, 6)
	midOff := m.bursts.conn[agy]
	if midOff == 0 || midOff == 100 {
		t.Fatalf("expected smooth disconnect interpolation after 6 frames, got conn=%d", midOff)
	}
	frames(m, 90)
	if m.bursts.conn[agy] != 0 {
		t.Fatalf("expected conn[agy] to settle at 0 after disconnect, got %d", m.bursts.conn[agy])
	}
	_ = m.View()
	dormantRobots, activeRobots := 0, 0
	for _, c := range m.bd.layer.cells {
		if c.r == '🤖' {
			if c.dim {
				dormantRobots++
			} else {
				activeRobots++
			}
		}
	}
	if dormantRobots < 2 || activeRobots < 1 {
		t.Fatalf("expected dimmed dormant 🤖 (>=2) and bright active 🤖 (>=1), got dormant=%d active=%d", dormantRobots, activeRobots)
	}
	// Unrelated flights must stay on identical (from, to) pairs when toggling a harness.
	beforePairs := map[[2]int]bool{}
	var flOut []loomFlight
	for _, fl := range loomFlights(m.wavePhase+1.5, 0, m.bursts, flOut) {
		beforePairs[[2]int{fl.from, fl.to}] = true
	}
	press(m, "space") // and on again
	if !m.bursts.active[agy] || m.bursts.wake[agy] == 0 {
		t.Fatal("switching it on should wake it with a pulse")
	}
	for pair := range beforePairs {
		found := false
		for _, fl := range loomFlights(m.wavePhase+1.5, 0, m.bursts, flOut) {
			if fl.from == pair[0] && fl.to == pair[1] {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("existing flight %v teleported when toggling Antigravity back on", pair)
		}
	}
	frames(m, 6)
	midOn := m.bursts.conn[agy]
	if midOn == 0 || midOn == 100 {
		t.Fatalf("expected smooth connect interpolation after 6 frames, got conn=%d", midOn)
	}
	frames(m, 90)
	if m.bursts.conn[agy] != 100 {
		t.Fatalf("expected conn[agy] to settle at 100 after connect, got %d", m.bursts.conn[agy])
	}
}

// Double-width robot glyphs in the Loom orbit must consume both blank cells so
// every row keeps exact terminal width and never shifts page borders.
func TestSplicePreservesExactWidthWithDoubleWidthRobot(t *testing.T) {
	line := "    │ box │    "
	got := splice(line, func(x int, out []byte) ([]byte, int) {
		if x == 1 {
			return append(out, "🤖"...), 2
		}
		return out, 0
	})
	if ansi.StringWidth(got) != ansi.StringWidth(line) {
		t.Fatalf("splice width drifted: want %d got %d (%q)", ansi.StringWidth(line), ansi.StringWidth(got), got)
	}
	if !strings.Contains(ansi.Strip(got), "🤖 │ box │") {
		t.Fatalf("expected double-width robot to preserve border alignment, got %q", ansi.Strip(got))
	}

	for _, sz := range [][2]int{{80, 24}, {120, 38}, {148, 46}, {200, 60}} {
		f := newFake(t, func(s *fakeState) { s.SignedIn, s.Running, s.Server = true, true, fakeDefaultServer })
		m := newTestModel(t, f.be, sz[0], sz[1], options{backdrop: styleLoom})
		press(m, "enter", "enter") // Tools
		frames(m, 20)
		content := m.View().Content
		if !strings.Contains(content, "🤖") {
			t.Fatalf("%dx%d: expected 🤖 robot markers in Loom orbit", sz[0], sz[1])
		}
		for y, row := range strings.Split(content, "\n") {
			if w := ansi.StringWidth(row); w != sz[0] {
				t.Fatalf("%dx%d row %d: width %d != %d: %q", sz[0], sz[1], y, w, sz[0], ansi.Strip(row))
			}
		}
	}
}

// Transitioning from Apply (Loom) to Go Live (Matrix) freezes the outgoing
// Loom's pre-transition clearing, glide, and calm traffic so the orbit never
// expands or surges while dissolving into Matrix rain.
func TestLoomFreezesOnApplyToGoLiveTransition(t *testing.T) {
	m := newTestModel(t, newDemoBackend(), 148, 46, options{})
	press(m, "enter", "enter", "enter", "enter", "enter") // Welcome -> Sign in -> done -> Tools -> Safety -> Apply
	for i := 0; i < 300 && m.step != stepApply; i++ {
		frames(m, 1)
		if m.step == stepSignIn && m.signPhase == signDone {
			press(m, "enter")
		} else if m.step == stepTools || m.step == stepSafety {
			press(m, "enter")
		}
	}
	if m.step != stepApply {
		t.Fatalf("expected stepApply, got %d", m.step)
	}
	// Render Apply so lastOrbit records Apply's compact shape.
	frames(m, 10)
	_ = m.View()
	applyOrbit := m.lastOrbit
	if !m.lastOrbitOK {
		t.Fatal("expected Apply orbit to be recorded before Go Live transition")
	}

	// Advance until Apply auto-advances to Go Live.
	for i := 0; i < 400 && m.step != stepReady; i++ {
		applyOrbit = m.lastOrbit
		frames(m, 1)
		_ = m.View()
	}
	if m.step != stepReady {
		t.Fatal("expected Apply to auto-advance to Go Live")
	}
	if m.from != styleLoom || m.shown != styleMatrix || m.xfade >= 1 {
		t.Fatalf("expected active Loom->Matrix fade, got from=%s shown=%s xfade=%v", m.from, m.shown, m.xfade)
	}
	if m.fromOrbit != applyOrbit {
		t.Fatalf("expected outgoing Loom orbit to stay frozen at Apply %+v, got %+v", applyOrbit, m.fromOrbit)
	}
	if m.fromBursts.party.on {
		t.Fatal("outgoing Loom must not play a party burst while fading into Matrix rain")
	}
	frames(m, 12)
	_ = m.View()
	if m.fromOrbit != applyOrbit {
		t.Fatalf("outgoing Loom orbit changed while fading out: before=%+v mid=%+v", applyOrbit, m.fromOrbit)
	}
	if goLive := loomOrbitFor(m.width, m.height, m.knock); goLive.rx <= applyOrbit.rx && goLive.ry <= applyOrbit.ry {
		t.Fatalf("expected Go Live's own orbit (%+v) to differ from Apply's (%+v), or this test proves nothing", goLive, applyOrbit)
	}
}

// The backdrop runs full-bleed: rain falls past the header and the key bar
// to the very top and bottom rows, keeping only their text clear. Changing
// the picture dissolves from one to the other over xfadeFrames.
func TestBackdropIsFullBleedAndDissolves(t *testing.T) {
	m := readyModel(t, 120, 38, options{})
	frames(m, 120)
	rows := strings.Split(screen(m), "\n")
	kana := func(s string) bool {
		return strings.ContainsFunc(s, func(r rune) bool { return r >= 0xFF71 && r <= 0xFF9D })
	}
	if !kana(rows[0]+rows[1]) || !kana(rows[len(rows)-1]+rows[len(rows)-2]) {
		t.Fatalf("the rain should reach the header and key bar rows:\n%s\n%s", rows[0], rows[len(rows)-1])
	}
	if !strings.Contains(rows[0], "Agent Chat Setup") || !strings.Contains(rows[len(rows)-1], "copy prompt") {
		t.Fatal("the header and key bar text stay intact")
	}
	press(m, "v") // auto to wave: a dissolve
	if m.xfade != 0 || m.from != styleMatrix || m.shown != styleWave {
		t.Fatalf("v should start a dissolve from matrix to wave: %v %s %s", m.xfade, m.from, m.shown)
	}
	if !m.needsFrames() {
		t.Fatal("the dissolve runs on the frame loop")
	}
	frames(m, xfadeFrames/2)
	if m.xfade <= 0 || m.xfade >= 1 {
		t.Fatal("half way through the dissolve")
	}
	checkFrame(t, m, "mid dissolve")
	frames(m, xfadeFrames)
	if m.xfade != 1 {
		t.Fatal("the dissolve should finish")
	}
	still := readyModel(t, 120, 38, options{noMotion: true})
	press(still, "v")
	if still.xfade != 1 || still.shown != styleWave {
		t.Fatal("with motion off the picture switches at once")
	}
}

// toSignedIn drives a demo install from Welcome to the signed-in Sign in page.
func toSignedIn(t *testing.T, w, h int, o options) *model {
	t.Helper()
	be := newDemoBackend()
	be.pace = 0
	m := newTestModel(t, be, w, h, o)
	press(m, "enter") // Sign in
	for i := 0; i < 200 && m.signPhase != signDone; i++ {
		if m.signPhase == signChoose {
			press(m, "enter")
		}
		frames(m, 1)
	}
	if m.step != stepSignIn || m.signPhase != signDone {
		t.Fatalf("expected to be signed in on Sign in, got step %d phase %d", m.step, m.signPhase)
	}
	return m
}

// The black hole never resizes or shifts: not between choosing, connecting
// and signed in, and not while it fades away as Tools arrives. Its upper
// photon ring stays clear of the header halo at every size.
func TestSingularityNeverResizes(t *testing.T) {
	for _, sz := range [][2]int{{120, 38}, {148, 46}, {160, 48}} {
		m := toSignedIn(t, sz[0], sz[1], options{})
		want := singAnchor(m.width, m.height)
		if top := want.cy - 0.825*want.r; top < 3.8 {
			t.Fatalf("%dx%d: upper photon ring reaches row %.2f (inside header halo): %+v", sz[0], sz[1], top, want)
		}
		for _, ph := range []int{signChoose, signConnecting, signDone} {
			m.signPhase = ph
			_ = m.View()
			if m.singAt != want {
				t.Fatalf("%dx%d phase %d: hole drawn at %+v, want the fixed %+v", sz[0], sz[1], ph, m.singAt, want)
			}
			if got := singPlace(m.width, m.height, 2, m.knock); got != want {
				t.Fatalf("%dx%d phase %d: the anchor %+v disagrees with the Sign in page's own place %+v", sz[0], sz[1], ph, want, got)
			}
		}
		m.signPhase = signDone
		press(m, "enter") // Tools: the Singularity fades out
		if m.step != stepTools || m.from != styleSingularity || m.xfade >= 1 {
			t.Fatalf("%dx%d: expected the Singularity to be fading out on Tools", sz[0], sz[1])
		}
		for m.xfade < xfadeOutEnd {
			_ = m.View()
			if m.singAt != want {
				t.Fatalf("%dx%d xfade %.2f: the fading hole moved or resized to %+v (want %+v)", sz[0], sz[1], m.xfade, m.singAt, want)
			}
			frames(m, 1)
		}
	}
}

// Sign in -> Tools never smears the two pictures together: the Singularity
// fades all the way out to the terminal's background, the window rests empty
// for a breath, and only then does the Loom fade in, already settled at
// Tools's own orbit (no resize as it appears).
func TestSingularityFadesToBackgroundBeforeLoom(t *testing.T) {
	m := toSignedIn(t, 148, 46, options{})
	frames(m, 30)
	press(m, "enter") // Tools
	bare := func() string {
		was := m.backdrop
		m.backdrop = backdropOff
		defer func() { m.backdrop = was }()
		return m.View().Content
	}
	sawOld, sawEmpty, sawNew := false, false, false
	for i := 0; i <= xfadeFrames; i++ {
		p := m.xfade
		got := m.View().Content
		robots := strings.Count(got, "🤖") - strings.Count(bare(), "🤖") // the header wears one too
		switch {
		case p < xfadeOutEnd*0.5:
			if got != bare() {
				sawOld = true
			}
			if robots > 0 {
				t.Fatalf("xfade %.2f: the Loom shows while the Singularity is still fading out", p)
			}
		case p >= xfadeOutEnd && p < xfadeInAt:
			if got != bare() {
				t.Fatalf("xfade %.2f: the window should rest empty between the two pictures", p)
			}
			sawEmpty = true
		case p >= xfadeInAt:
			// The orbit fades in settled: its springs sit at Tools's own shape.
			want := loomOrbitFor(m.width, m.height, m.knock)
			for k, v := range []float64{want.cx, want.cy, want.rx, want.ry} {
				if math.Abs(m.orbit[k].pos-v) > 0.05 {
					t.Fatalf("xfade %.2f: the incoming orbit is still moving (%d: %.2f, want %.2f)", p, k, m.orbit[k].pos, v)
				}
			}
			if p > 0.85 && robots > 0 {
				sawNew = true
			}
		}
		if m.xfade >= 1 {
			break
		}
		frames(m, 1)
	}
	if !sawOld || !sawEmpty || !sawNew {
		t.Fatalf("expected fade out (%v), an empty breath (%v), then the Loom fading in (%v)", sawOld, sawEmpty, sawNew)
	}
	for s := 0.0; s <= 1; s += 0.125 {
		if o, i := xfadeAlpha(xfadeOutEnd, s); o != 0 || i != 0 {
			t.Fatalf("cell %.2f at the end of the fade out: out %.2f in %.2f", s, o, i)
		}
		if o, i := xfadeAlpha(1, s); o != 0 || i != 1 {
			t.Fatalf("cell %.2f at the end: out %.2f in %.2f", s, o, i)
		}
	}
}

// Changing page inside the Loom (Tools -> Safety -> Apply) breathes the orbit
// to its new shape on springs, like a harness connecting, instead of snapping
// it in one frame.
func TestLoomOrbitBreathesBetweenPages(t *testing.T) {
	m := toSignedIn(t, 148, 46, options{})
	press(m, "enter") // Tools
	frames(m, 2*xfadeFrames)
	_ = m.View()
	frames(m, 120)
	_ = m.View()
	for _, next := range []step{stepSafety, stepApply} {
		before := m.lastOrbit
		press(m, "enter")
		if m.step != next {
			t.Fatalf("expected step %d, got %d", next, m.step)
		}
		_ = m.View()
		target := loomOrbitFor(m.width, m.height, m.knock)
		dx, dy := target.rx-before.rx, target.ry-before.ry
		if math.Abs(dx) < 1 && math.Abs(dy) < 1 {
			t.Fatalf("step %d: the orbit should change shape (%+v -> %+v) for this test to mean anything", next, before, target)
		}
		prev := before
		moved := 0
		for i := 0; i < 8; i++ {
			frames(m, 1)
			_ = m.View()
			cur := m.lastOrbit
			for _, d := range [][3]float64{{prev.rx, cur.rx, target.rx - before.rx}, {prev.ry, cur.ry, target.ry - before.ry}} {
				if step := math.Abs(d[1] - d[0]); step > 0.25*math.Abs(d[2])+0.01 {
					t.Fatalf("step %d frame %d: the orbit jumped %.2f of a %.2f change in one frame", next, i, step, math.Abs(d[2]))
				}
			}
			if cur != prev {
				moved++
			}
			prev = cur
		}
		if moved < 6 {
			t.Fatalf("step %d: the orbit should be easing every frame, moved on %d of 8", next, moved)
		}
		if next == stepApply {
			break // Apply auto-advances; easing has been shown
		}
		frames(m, 150)
		_ = m.View()
		if got := m.lastOrbit; math.Abs(got.rx-target.rx) > 0.05 || math.Abs(got.ry-target.ry) > 0.05 {
			t.Fatalf("step %d: the orbit should settle at %+v, got %+v", next, target, got)
		}
	}
	// With motion off the orbit is simply at each page's shape.
	still := toSignedIn(t, 148, 46, options{noMotion: true})
	press(still, "enter", "enter")
	_ = still.View()
	if got, want := still.lastOrbit, loomOrbitFor(still.width, still.height, still.knock); math.Abs(got.rx-want.rx) > 0.01 || math.Abs(got.ry-want.ry) > 0.01 {
		t.Fatalf("--reduced-motion: the orbit should sit at once at %+v, got %+v", want, got)
	}
}
