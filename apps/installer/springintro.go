package main

import (
	"math"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// The spring intro (a second Welcome intro: --intro spring, or i on Welcome)
//
// Every lit half-block pixel of the Welcome wordmark starts as a particle
// scattered across the window, on two Harmonica springs of its own. They fly
// in, overshoot a little and settle exactly on their own pixel, leaving
// phosphor trails: a buffer of light, one entry per half-block pixel, that
// keeps a little of each frame. A particle that is home is drawn exactly as
// Welcome draws it, so when the last one lands and the trails have faded the
// frame already is Welcome, and the page carries on (the tagline arriving,
// the prompt typing itself in).
// ─────────────────────────────────────────────────────────────────────────────

// introKind is which intro plays before Welcome.
type introKind uint8

const (
	introPulse  introKind = iota // the diagonal colour-grid sweep
	introSpring                  // the wordmark's pixels coalescing on springs
	introKinds
)

func (k introKind) String() string { return [...]string{"pulse", "spring"}[k] }

// parseIntroKind reads --intro.
func parseIntroKind(v string) (introKind, bool) {
	for k := introPulse; k < introKinds; k++ {
		if v == k.String() {
			return k, true
		}
	}
	return introPulse, false
}

const (
	springFrames  = 120              // 2 s at 60 fps, after the sweep
	springStart   = introFrames - 22 // the particles launch as the sweep's trailing edge leaves
	springSnapAt  = 92               // by now every particle is made to land
	springDecay   = 0.78
	springVisible = 0.03 // light below this is not drawn
)

// mote is one pixel of the wordmark on its way home.
type mote struct {
	x, y   spring // in half-block pixels: x is a column, y is half a row
	cx, py int    // its pixel in the wordmark
	home   bool
}

type springState struct {
	motes []mote
	acc   []float32 // r, g, b, alpha per half-block pixel of the window
	w, h  int       // the window, in cells
}

// introTotal is how many frames the current intro lasts.
func (m *model) introTotal() int {
	if m.intro.kind == introSpring {
		return springStart + springFrames
	}
	return introFrames
}

// startSpring scatters the wordmark's pixels around the window.
func (m *model) startSpring() {
	sp := &m.intro.spring
	sp.motes = sp.motes[:0]
	sp.acc = nil
	cells := wordmarkCells(brandWordmark, wordmarkRows)
	i := 0
	for row, line := range cells {
		for cx, r := range line {
			for half := 0; half < 2; half++ {
				lit := r == '█' || (half == 0 && r == '▀') || (half == 1 && r == '▄')
				if !lit {
					continue
				}
				h := hash32(uint32(i)*0x9e3779b9 + 0x7f4a7c15)
				span := func(sh uint, lo, hi float64) float64 { return lo + (hi-lo)*float64((h>>sh)&0xff)/255 }
				mo := mote{cx: cx, py: row*2 + half}
				mo.x = newSpring(span(0, 4.6, 8), span(8, 0.55, 0.85))
				mo.y = newSpring(span(16, 4.6, 8), span(24, 0.55, 0.85))
				sp.motes = append(sp.motes, mo)
				i++
			}
		}
	}
	sp.w, sp.h = 0, 0 // placed on the first frame that knows the window
}

// placeSpring sets every particle's home for the window and, the first time,
// where it starts.
func (m *model) placeSpring() bool {
	sp := &m.intro.spring
	x0, y0, ok := m.welcomeMark()
	if !ok || m.width == 0 {
		return false
	}
	W, H := float64(m.width), float64(2*m.height)
	fresh := sp.w == 0
	if sp.w != m.width || sp.h != m.height {
		sp.w, sp.h = m.width, m.height
		sp.acc = make([]float32, 4*m.width*2*m.height)
	}
	for i := range sp.motes {
		mo := &sp.motes[i]
		mo.x.target, mo.y.target = float64(x0+mo.cx), float64(2*y0+mo.py)
		if fresh {
			h := hash32(uint32(i)*0x85ebca6b + 0x2545f491)
			a := float64(h&0xffff) / 65535 * 2 * math.Pi
			r := 0.55 + 0.45*float64(h>>16&0xff)/255
			mo.x.set(W/2 + math.Cos(a)*W*0.7*r)
			mo.y.set(H/2 + math.Sin(a)*H*0.9*r)
			mo.x.target, mo.y.target = float64(x0+mo.cx), float64(2*y0+mo.py)
			mo.home = false
		}
	}
	return true
}

// advanceSpring moves the particles one frame and lets the trails fade.
func (m *model) advanceSpring() {
	sp := &m.intro.spring
	if !m.placeSpring() {
		return
	}
	for i := range sp.acc {
		sp.acc[i] *= springDecay
	}
	pw, ph := m.width, 2*m.height
	splat := func(x, y float64, c rgb, a float64) {
		x0, y0 := math.Floor(x), math.Floor(y)
		fx, fy := x-x0, y-y0
		for dy := 0; dy < 2; dy++ {
			for dx := 0; dx < 2; dx++ {
				xi, yi := int(x0)+dx, int(y0)+dy
				if xi < 0 || yi < 0 || xi >= pw || yi >= ph {
					continue
				}
				wx, wy := 1-fx, 1-fy
				if dx == 1 {
					wx = fx
				}
				if dy == 1 {
					wy = fy
				}
				k := 4 * (yi*pw + xi)
				f := float32(a * wx * wy)
				sp.acc[k] += float32(c.r) * f
				sp.acc[k+1] += float32(c.g) * f
				sp.acc[k+2] += float32(c.b) * f
				sp.acc[k+3] += f
			}
		}
	}
	ww := wordmarkWidth(brandWordmark)
	white := toRGB(m.th.white)
	for i := range sp.motes {
		mo := &sp.motes[i]
		if mo.home {
			continue
		}
		mo.x.step()
		mo.y.step()
		near := math.Abs(mo.x.pos-mo.x.target) < 0.12 && math.Abs(mo.y.pos-mo.y.target) < 0.12 &&
			math.Abs(mo.x.vel) < 1.5 && math.Abs(mo.y.vel) < 1.5
		if near || m.intro.frame-springStart >= springSnapAt {
			mo.x.snap()
			mo.y.snap()
			mo.home = true
			continue
		}
		heat := math.Min(1, math.Hypot(mo.x.vel, mo.y.vel)/90)
		c := toRGB(m.th.brandAt(float64(mo.cx)/float64(max(1, ww-1)))).mix(white, 0.06+0.3*heat)
		splat(mo.x.pos, mo.y.pos, c, 0.3+0.14*heat)
	}
}

// springLines draws one frame of the spring intro over the Welcome page,
// with the wordmark left to the particles.
func (m *model) springLines() []string {
	var under []string
	if m.intro.frame < introFrames {
		under = m.pulseLines() // first the colour grid sweeps through
	} else {
		m.hideMark = true
		under = m.frameLines()
		m.hideMark = false
	}
	sp := &m.intro.spring
	if m.intro.frame < springStart || !m.placeSpring() || len(sp.acc) == 0 {
		return under
	}
	x0, y0, _ := m.welcomeMark()
	ww := wordmarkWidth(brandWordmark)
	w, h := m.width, m.height
	bg := m.bgColor()

	// Which wordmark pixels are home, drawn exactly as Welcome draws them.
	home := make(map[int]bool, len(sp.motes))
	for _, mo := range sp.motes {
		if mo.home {
			home[mo.py*ww+mo.cx] = true
		}
	}
	pixel := func(x, py int) (rgb, bool, bool) { // colour, lit, home
		if cx, my := x-x0, py-2*y0; cx >= 0 && cx < ww && my >= 0 && my < 2*wordmarkRows && home[my*ww+cx] {
			return toRGB(m.th.brandAt(float64(cx) / float64(max(1, ww-1)))), true, true
		}
		k := 4 * (py*w + x)
		a := sp.acc[k+3]
		if a < springVisible {
			return rgb{}, false, false
		}
		c := rgb{uint8(math.Min(255, float64(sp.acc[k]/a))), uint8(math.Min(255, float64(sp.acc[k+1]/a))), uint8(math.Min(255, float64(sp.acc[k+2]/a)))}
		return bg.mix(c, math.Min(1, float64(a))), true, false
	}

	p := &m.intro.pen
	keep := make([]bool, w) // cells of a wide glyph, never split
	// The particles fly between the header and the key bar, which stay clean.
	for y := 2; y < h-2; y++ {
		plain, x := ansi.Strip(under[y]), 0
		for plain != "" && x < w {
			cl, cw := ansi.FirstGraphemeCluster(plain, ansi.GraphemeWidth)
			plain = plain[len(cl):]
			for k := 0; k < cw && x < w; k++ {
				keep[x] = cw > 1
				x++
			}
		}
		for ; x < w; x++ {
			keep[x] = false
		}
		type cell struct {
			r      rune
			fg, bk rgb
			mode   uint8
		}
		var row []cell
		lit := false
		row = make([]cell, w)
		for x := 0; x < w; x++ {
			if keep[x] {
				continue
			}
			tc, tl, tHome := pixel(x, 2*y)
			bc, bl, bHome := pixel(x, 2*y+1)
			switch {
			case tl && bl && tHome && bHome && tc == bc:
				row[x] = cell{'█', tc, rgb{}, 1}
			case tl && bl:
				row[x] = cell{'▀', tc, bc, 3}
			case tl:
				row[x] = cell{'▀', tc, rgb{}, 1}
			case bl:
				row[x] = cell{'▄', bc, rgb{}, 1}
			default:
				continue
			}
			lit = true
		}
		if !lit {
			continue
		}
		var b strings.Builder
		for x := 0; x < w; {
			end := x
			if row[x].mode != 0 {
				p.b, p.mode = p.b[:0], 0
				for end < w && row[end].mode != 0 {
					c := row[end]
					p.style(c.mode, c.fg, c.bk)
					p.b = utf8.AppendRune(p.b, c.r)
					end++
				}
				p.style(0, rgb{}, rgb{})
				b.Write(p.b)
			} else {
				for end < w && row[end].mode == 0 {
					end++
				}
				b.WriteString(ansi.Cut(under[y], x, end))
				b.WriteString("\x1b[m")
			}
			x = end
		}
		under[y] = b.String()
	}
	return under
}
