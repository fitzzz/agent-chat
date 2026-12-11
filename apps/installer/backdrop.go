package main

import (
	"image"
	"math"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// The backdrop (prototype)
//
// Behind every page, glowing violet ribbons of ASCII glide through a lot of
// empty space, the way the Lip Gloss layout example sets its dialog on a field
// of dim characters. The page itself sits in a clean, padded clearing, and the
// header and the key bar stay clear, so the ribbons never compete with text.
//
// Nothing here is artwork. Each ribbon is a band around a wandering centre
// line, laid out in fractions of the window and measured in square units (a
// cell is about twice as tall as it is wide), so it fits any size. A ribbon
// twists as it travels: face on it is wide and lit, edge on it thins to a
// line, and along a fold facing the viewer a bright ridge catches the light.
// The ribbons drift on a slow clock; a Harmonica spring swells them and
// another glides them to a new pose whenever the step changes. Glyphs sit on
// every other column, a sparse grid, and the deep indigo edge, royal violet
// body and lavender ridge are blended from the terminal's own background so
// they read on black, slate, green or white alike.
//
// The field is recomputed at most waveFPS times a second and only drawn into
// cells the page leaves blank. With motion off it rests on one frame and asks
// for no ticks at all. b cycles the strength (subtle, medium, off).
// ─────────────────────────────────────────────────────────────────────────────

type backdropLevel uint8

const (
	backdropSubtle backdropLevel = iota
	backdropMedium
	backdropOff
	backdropLevels
)

func (l backdropLevel) String() string {
	return [...]string{"subtle", "medium", "off"}[l]
}

const (
	waveFPS      = 20       // how often the ribbons move, at most
	waveStep     = fps / 20 // frames per move
	waveRestT    = 7.3      // the pose the ribbons rest in with motion off, in seconds
	waveBlank    = 0.10     // below this a cell stays empty
	backdropPadX = 4        // the clearing around a page, in cells
	backdropPadY = 1
)

// waveRamp runs from a ribbon's frayed edge to its brightest ridge.
const waveRamp = "-=+*#%@"

type bcell struct {
	ch   byte
	tone uint8 // 0 is empty, else 1..len(waveRamp)
}

// backdrop is the drawn field for one window, theme, strength and moment.
type backdrop struct {
	w, rows int
	level   backdropLevel
	bg      rgb
	dark    bool
	tick    int     // the clock step the cells were drawn for
	swell   int     // the swell they were drawn with, in hundredths
	glide   int     // and the glide
	cells   []bcell // rows*w
	tones   [len(waveRamp) + 1]rgb
	blank   []bool
	pen     pen
}

// wavePalette is the ribbon's deep indigo edge, royal violet body and
// lavender ridge, and how far each strength goes from the background to it.
func wavePalette(dark bool) (edge, body, ridge rgb) {
	if dark {
		return rgb{0x45, 0x30, 0xD0}, rgb{0x74, 0x5C, 0xFF}, rgb{0xCF, 0xC2, 0xFF}
	}
	return rgb{0x9A, 0x8C, 0xF0}, rgb{0x5B, 0x45, 0xE0}, rgb{0x2E, 0x1A, 0xA8}
}

func waveReach(l backdropLevel, dark bool) float64 {
	switch {
	case l == backdropMedium:
		return 0.95
	case dark:
		return 0.70
	default:
		return 0.48
	}
}

// ribbon is one band, in window fractions: where it starts, which way it runs
// (radians, 0 is rightwards, down is positive), how long, how wide and how it
// twists and wanders.
type ribbon struct {
	ou, ov      float64 // origin, as fractions of width and height
	angle, long float64 // direction, and length in band heights
	width       float64 // half width face on, in band heights
	twist       float64 // turns of twist per band height
	amp, freq   float64 // how far and how often the centre line wanders
	speed, seed float64
}

// The composition after the reference: a tall fall from the top on the left,
// a thin rising sweep from the bottom left to the top right, and a broad swell
// along the bottom.
var waveRibbons = [...]ribbon{
	{ou: 0.30, ov: -0.10, angle: 1.38, long: 1.05, width: 0.085, twist: 0.55, amp: 0.05, freq: 3.1, speed: 0.38, seed: 0.0},
	{ou: 0.02, ov: 0.98, angle: -0.42, long: 2.4, width: 0.05, twist: 0.42, amp: 0.035, freq: 2.2, speed: 0.30, seed: 2.1},
	{ou: 0.04, ov: 0.74, angle: -0.06, long: 2.6, width: 0.13, twist: 0.30, amp: 0.06, freq: 1.7, speed: 0.24, seed: 4.4},
	{ou: 0.97, ov: -0.05, angle: 2.05, long: 0.75, width: 0.055, twist: 0.7, amp: 0.05, freq: 2.8, speed: 0.33, seed: 6.0},
}

func smooth(e0, e1, x float64) float64 {
	t := math.Max(0, math.Min(1, (x-e0)/(e1-e0)))
	return t * t * (3 - 2*t)
}

// pose is a ribbon placed for one moment: everything about it that does not
// depend on the cell, worked out once per frame.
type pose struct {
	r              *ribbon
	ox, oy, ca, sa float64
	ph, amp, wide  float64
	reach          float64 // no cell further than this across the ribbon is lit
}

func (r *ribbon) pose(aspect, t, swell, glide float64) pose {
	p := pose{r: r, ox: r.ou * aspect, oy: r.ov, ca: math.Cos(r.angle), sa: math.Sin(r.angle)}
	p.ph = r.speed*t + glide + r.seed
	p.amp = r.amp * (1 + 0.8*swell)
	p.wide = r.width * (1 + 0.35*swell)
	p.reach = 1.5*p.amp + p.wide
	return p
}

// light is how brightly the ribbon shows at a point (square units, band
// height 1).
func (p *pose) light(px, py float64) float64 {
	r := p.r
	dx, dy := px-p.ox, py-p.oy
	d := -dx*p.sa + dy*p.ca // across the ribbon
	if d > p.reach || d < -p.reach {
		return 0 // the common case: far from this ribbon, no trigonometry
	}
	a := dx*p.ca + dy*p.sa // along it
	if a < -0.15 || a > r.long+0.1 {
		return 0
	}
	c := p.amp*math.Sin(r.freq*a-p.ph) + 0.5*p.amp*math.Sin(2.3*r.freq*a+1.7*p.ph+r.seed)
	face := math.Abs(math.Cos(2*math.Pi*r.twist*a - 0.7*p.ph))
	hw := p.wide * (0.16 + 0.84*face) * (0.75 + 0.25*math.Sin(1.3*r.freq*a+p.ph))
	q := 1 - math.Abs(d-c)/hw
	if q <= 0 {
		return 0
	}
	env := smooth(-0.15, 0.12, a) * (1 - smooth(r.long-0.35, r.long+0.1, a))
	f2 := face * face
	ridge := q * q * q * f2 * f2 * face
	return env * (math.Pow(q, 0.7)*(0.26+0.44*face) + 0.42*ridge)
}

// cellHash is a fixed random number per cell, for a frayed, granular edge.
func cellHash(x, y int) float64 {
	return float64(hash32(uint32(x)*0x9e3779b9^uint32(y)*0x85ebca6b^0x27d4eb2f)&0xffff) / 65535
}

// waveField draws the ribbons into cells at time t.
func waveField(cells []bcell, w, rows int, t, swell, glide float64) {
	aspect := float64(w) / (2 * float64(rows))
	var poses [len(waveRibbons)]pose
	for i := range waveRibbons {
		poses[i] = waveRibbons[i].pose(aspect, t, swell, glide)
	}
	n := len(waveRamp)
	for y := 0; y < rows; y++ {
		py := (float64(y) + 0.5) / float64(rows)
		for x := 0; x < w; x++ {
			cells[y*w+x] = bcell{}
			if x&1 == 1 {
				continue // a sparse grid: every other column
			}
			px := (float64(x) + 0.5) / (2 * float64(rows))
			v := 0.0
			for i := range poses {
				if l := poses[i].light(px, py); l > 0 {
					v = 1 - (1-v)*(1-l)
				}
			}
			if v <= 0 {
				continue
			}
			v += (cellHash(x, y) - 0.5) * 0.14
			if v < waveBlank {
				continue
			}
			f := math.Min(1, (v-waveBlank)/(0.98-waveBlank))
			k := min(n-1, int(f*float64(n)))
			cells[y*w+x] = bcell{ch: waveRamp[k], tone: uint8(k + 1)}
		}
	}
}

// fit draws the field for a window and moment. It only does the work when the
// size, theme, strength, clock step or swell has changed.
func (bd *backdrop) fit(w, rows int, level backdropLevel, bg rgb, dark bool, tick int, t, swell, glide float64) {
	sw, gl := int(math.Round(swell*100)), int(math.Round(glide*100))
	if bd.w == w && bd.rows == rows && bd.level == level && bd.bg == bg && bd.dark == dark &&
		bd.tick == tick && bd.swell == sw && bd.glide == gl && bd.cells != nil {
		return
	}
	resized := bd.w != w || bd.rows != rows || bd.cells == nil
	bd.w, bd.rows, bd.level, bd.bg, bd.dark, bd.tick, bd.swell, bd.glide = w, rows, level, bg, dark, tick, sw, gl
	if resized {
		bd.cells = make([]bcell, w*rows)
		bd.blank = make([]bool, w)
	}
	edge, body, ridge := wavePalette(dark)
	reach := waveReach(level, dark)
	n := len(waveRamp)
	for i := 1; i <= n; i++ {
		f := float64(i-1) / float64(n-1)
		ink := edge.mix(body, f*2)
		if f > 0.5 {
			ink = body.mix(ridge, (f-0.5)*2)
		}
		// The frayed edge sits closer to the background than the ridge.
		bd.tones[i] = bg.mix(ink, reach*(0.55+0.45*f))
	}
	if w < 1 || rows < 1 || level == backdropOff {
		return
	}
	waveField(bd.cells, w, rows, t, swell, glide)
}

// waveAlive reports whether the ribbons are moving on their own clock.
func (m *model) waveAlive() bool {
	return !m.noMotion && m.backdrop != backdropOff && m.width >= minWidth && m.height >= minHeight
}

// waveClock is the clock step and time the ribbons are drawn at.
func (m *model) waveClock() (tick int, t float64) {
	if m.noMotion {
		return -1, waveRestT
	}
	tick = int(m.waveT) / waveStep
	return tick, float64(tick*waveStep) / fps
}

// waveTick wakes the ribbons when nothing else needs frames: a slower beat
// than the 60 fps frame loop, since they only move waveFPS times a second.
type waveTickMsg time.Time

func waveTick() tea.Cmd {
	return tea.Tick(time.Second/waveFPS, func(t time.Time) tea.Msg { return waveTickMsg(t) })
}

// kickWave swells the ribbons and glides them to the step's own pose.
func (m *model) kickWave() {
	if m.noMotion {
		return // at rest, one pose
	}
	m.swell.vel += 2.4
	m.glide.target = 0.9 * float64(m.step)
}

// paint lays the picture behind one line of a frame: it fills cells the line
// leaves blank, except inside [kx0, kx1), the clearing around the page.
func (bd *backdrop) paint(fg string, y, kx0, kx1 int) string {
	if y < 0 || y >= bd.rows || bd.level == backdropOff {
		return fg
	}
	w := bd.w
	plain := ansi.Strip(fg)
	x := 0
	for x < w && plain != "" {
		cl, cw := ansi.FirstGraphemeCluster(plain, ansi.GraphemeWidth)
		plain = plain[len(cl):]
		for k := 0; k < cw && x < w; k++ {
			bd.blank[x] = cl == " "
			x++
		}
	}
	for ; x < w; x++ {
		bd.blank[x] = true
	}
	open := func(x int) bool { return bd.blank[x] && (x < kx0 || x >= kx1) }

	row := bd.cells[y*w : (y+1)*w]
	hit := false
	for x := 0; x < w; x++ {
		if open(x) && row[x].tone > 0 {
			hit = true
			break
		}
	}
	if !hit {
		return fg
	}

	p := &bd.pen
	p.b, p.mode = p.b[:0], 0
	var b strings.Builder
	for x := 0; x < w; {
		end := x
		if open(x) {
			for end < w && open(end) {
				c := row[end]
				if c.tone == 0 {
					p.blank()
				} else {
					p.glyph(string(c.ch), bd.tones[c.tone])
				}
				end++
			}
			p.style(0, rgb{}, rgb{})
			b.Write(p.b)
			p.b, p.mode = p.b[:0], 0
		} else {
			for end < w && !open(end) {
				end++
			}
			b.WriteString(ansi.Cut(fg, x, end))
			b.WriteString("\x1b[m") // a cut can leave a style open
		}
		x = end
	}
	return b.String()
}

// backdropRows is the band the picture fills: everything between the header
// and the key bar.
func (m *model) backdropRows() (top, rows int) { return 2, m.height - 4 }

// clearing is the padded rectangle around a page, in screen cells. It spans
// every row of the page's block (Welcome keeps headroom above the wordmark
// for the letters to drop through) and, across, hugs what the page actually
// draws. Nothing of the picture shows inside it.
func clearing(lines []string, left, top int) image.Rectangle {
	x0, x1 := math.MaxInt, -1
	for _, l := range lines {
		plain := ansi.Strip(l)
		t := strings.TrimLeft(plain, " ")
		if t == "" {
			continue
		}
		x0 = min(x0, ansi.StringWidth(plain)-ansi.StringWidth(t))
		x1 = max(x1, ansi.StringWidth(strings.TrimRight(plain, " ")))
	}
	if x1 < 0 {
		return image.Rectangle{}
	}
	return image.Rect(left+x0-backdropPadX, top-backdropPadY, left+x1+backdropPadX, top+len(lines)+backdropPadY)
}

// paintBackdrop draws the picture behind a finished frame.
func (m *model) paintBackdrop(lines []string, knock image.Rectangle) []string {
	if m.backdrop == backdropOff {
		return lines
	}
	top, rows := m.backdropRows()
	if rows < 1 {
		return lines
	}
	tick, t := m.waveClock()
	m.bd.fit(m.width, rows, m.backdrop, m.bgColor(), m.th.dark, tick, t, m.swell.pos, m.glide.pos)
	for y := top; y < top+rows && y < len(lines); y++ {
		kx0, kx1 := 0, 0
		if y >= knock.Min.Y && y < knock.Max.Y {
			kx0, kx1 = knock.Min.X, knock.Max.X
		}
		lines[y] = m.bd.paint(lines[y], y-top, kx0, kx1)
	}
	return lines
}

// bgColor is the terminal's own background when it told us, or a stand-in
// for the theme.
func (m *model) bgColor() rgb {
	if m.bgKnown {
		return m.bg
	}
	if m.th.dark {
		return rgb{0x16, 0x14, 0x1F}
	}
	return rgb{0xFF, 0xFF, 0xFF}
}

// cycleBackdrop steps through subtle, medium and off.
func (m *model) cycleBackdrop() {
	m.backdrop = (m.backdrop + 1) % backdropLevels
	m.say("Backdrop: " + m.backdrop.String() + ". Press b to change.")
}
