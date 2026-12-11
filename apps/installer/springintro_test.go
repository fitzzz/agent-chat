package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func springModel(t *testing.T, w, h int, o options) *model {
	t.Helper()
	o.intro = introSpring
	return introModel(t, w, h, o)
}

// --intro names each intro.
func TestIntroFlagNames(t *testing.T) {
	for k := introPulse; k < introKinds; k++ {
		if got, ok := parseIntroKind(k.String()); !ok || got != k {
			t.Fatalf("%q should parse to itself", k)
		}
	}
	if _, ok := parseIntroKind("fade"); ok {
		t.Fatal("an unknown intro should be refused")
	}
}

// Every frame of the spring intro fits the window exactly, and on the way the
// wordmark's pixels really are scattered and flying.
func TestSpringIntroFitsEveryFrame(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := springModel(t, sz[0], sz[1], options{})
		if !m.introShowing() || m.intro.kind != introSpring {
			t.Fatalf("%v: the spring intro should be playing", sz)
		}
		x, y, _ := m.welcomeMark()
		flying := false
		for i := 0; m.intro.on; i++ {
			checkFrame(t, m, fmt.Sprintf("%dx%d spring frame %d", sz[0], sz[1], i))
			if i == 12 {
				rows := strings.Split(screen(m), "\n")
				if string([]rune(rows[y+3])[x:x+len(mark[3])]) != string(mark[3]) {
					flying = true
				}
			}
			frames(m, 1)
		}
		if !flying {
			t.Errorf("%v: early on the wordmark should not be assembled yet", sz)
		}
	}
}

// The last frame of the spring intro already is Welcome: every particle sits
// on its own pixel of the wordmark, drawn exactly as Welcome draws it, and
// the page carries on from there.
func TestSpringIntroHandsOverPixelForPixel(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	for _, sz := range [][2]int{{120, 38}, {80, 24}} {
		m := springModel(t, sz[0], sz[1], options{})
		m.backdrop = backdropOff // compare the page itself, not the moving backdrop
		for m.intro.frame < m.introTotal()-1 {
			frames(m, 1)
		}
		last := m.View().Content
		frames(m, 1)
		if m.intro.on {
			t.Fatalf("%v: the intro should be over", sz)
		}
		a, b := screen(m), ansiStrip(last)
		if a != b {
			t.Errorf("%v: the spring intro should hand over to Welcome without a single cell changing", sz)
		}
		x, y, _ := m.welcomeMark()
		rows := strings.Split(a, "\n")
		for r, art := range mark {
			if got := string([]rune(rows[y+r])[x : x+len(art)]); got != string(art) {
				t.Fatalf("%v: wordmark row %d is not in place:\n%q\n%q", sz, r, got, string(art))
			}
		}
		if strings.Contains(last, "48;2;") {
			t.Errorf("%v: no trail should be left on the last frame", sz)
		}
		if m.welcomeFrame != introWelcomeAtEnd {
			t.Fatalf("%v: Welcome should pick up at frame %d, got %d", sz, introWelcomeAtEnd, m.welcomeFrame)
		}
	}
}

// Any key lands on the settled Welcome at once; q still quits.
func TestSpringIntroSkipsOnAnyKey(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	m := springModel(t, 120, 38, options{})
	frames(m, 20)
	if press(m, "x") || m.intro.on {
		t.Fatal("a key should skip the spring intro, not quit")
	}
	frames(m, 1)
	if !strings.Contains(screen(m), string(mark[3])) {
		t.Fatal("after a skip the wordmark should be settled in place")
	}
	m = springModel(t, 120, 38, options{})
	frames(m, 20)
	if !press(m, "q") {
		t.Fatal("q should still quit during the spring intro")
	}
}

// i switches the intro and plays the new one; r replays whichever is active.
func TestIntroKeyTogglesAndReplays(t *testing.T) {
	m := newTestModel(t, newFake(t, nil).be, 120, 38, options{})
	frames(m, 260)
	if m.intro.kind != introPulse {
		t.Fatal("the pulse is the default intro")
	}
	press(m, "i")
	if m.intro.kind != introSpring || !m.introShowing() {
		t.Fatal("i should switch to the spring intro and play it")
	}
	if !strings.Contains(m.hint, "Intro: spring") {
		t.Fatalf("i should say what it chose, got %q", m.hint)
	}
	for m.intro.on {
		frames(m, 1)
	}
	press(m, "r")
	if !m.introShowing() || m.intro.kind != introSpring {
		t.Fatal("r should replay the spring intro")
	}
	press(m, "i")
	if m.intro.kind != introPulse || !m.introShowing() {
		t.Fatal("i during an intro should switch back and play the pulse")
	}
}

// With motion off there is no intro at all; i still records the choice.
func TestSpringIntroWithMotionOff(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	m := springModel(t, 120, 38, options{noMotion: true})
	if m.introShowing() {
		t.Fatal("with motion off there is no intro")
	}
	frames(m, 60) // the letters seat themselves without moving
	if !strings.Contains(screen(m), string(mark[3])) {
		t.Fatal("with motion off Welcome shows the settled wordmark at once")
	}
	press(m, "i")
	if m.intro.kind != introPulse || m.introShowing() {
		t.Fatal("i should switch the intro without playing it when motion is off")
	}
}

func ansiStrip(s string) string { return ansi.Strip(s) }

// With the backdrop on, the handover is still exact: the hidden wordmark
// already counts as the page, so the ribbons give way around it the same way
// before and after.
func TestSpringIntroHandsOverWithTheBackdrop(t *testing.T) {
	for _, style := range []backdropStyle{styleWave, styleLoom, styleMatrix} {
		m := springModel(t, 120, 38, options{backdrop: style})
		for m.intro.frame < m.introTotal()-1 {
			frames(m, 1)
		}
		m.waveT -= m.waveT % waveStep // hold the backdrop on one clock step across the handover
		last := ansi.Strip(m.View().Content)
		frames(m, 1)
		if m.intro.on {
			t.Fatal("the intro should be over")
		}
		if got := screen(m); got != last {
			a, b := strings.Split(last, "\n"), strings.Split(got, "\n")
			for i := range a {
				if a[i] != b[i] {
					t.Fatalf("%s: row %d changed at the handover:\n%q\n%q", style, i, a[i], b[i])
				}
			}
		}
	}
}

// The spring intro is a chain: first the colour-grid sweep, with no wordmark
// stamped on its tiles and none uncovered behind it, then, as its trailing
// edge leaves, the particles fly in.
func TestSpringIntroFollowsTheSweep(t *testing.T) {
	mark := wordmarkCells(brandWordmark, wordmarkRows)
	m := springModel(t, 120, 38, options{})
	x, y, _ := m.welcomeMark()
	row := func() string {
		return string([]rune(strings.Split(screen(m), "\n")[y+3])[x : x+len(mark[3])])
	}
	frames(m, introTrailStart) // full bloom
	if strings.Contains(m.View().Content, "48;2;") == false {
		t.Fatal("the sweep should be on screen first")
	}
	if row() == string(mark[3]) {
		t.Fatal("the sweep should not stamp the wordmark on its tiles")
	}
	if len(m.intro.spring.acc) != 0 {
		t.Fatal("the particles should wait for the sweep to leave")
	}
	for m.intro.frame < introFrames-1 {
		frames(m, 1)
		if r := row(); m.intro.frame < springStart && r == string(mark[3]) {
			t.Fatalf("frame %d: the wordmark should not be uncovered behind the sweep", m.intro.frame)
		}
	}
	if len(m.intro.spring.acc) == 0 {
		t.Fatal("the particles should be flying as the sweep leaves")
	}
}
