package main

import (
	"image/color"
	"math"
	"strconv"
	"unicode/utf8"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// The opening pulse
//
// Before Welcome loads, the whole console blooms into the Lip Gloss colour
// grid: hot pink top-left, lemon top-right, violet bottom-left, mint
// bottom-right, blended the way Lip Gloss blends it and laid down in the same
// crisp two-cell tiles. A white-hot crest carries the colour from the top-left
// corner to the bottom-right; the wordmark develops on the tiles in its wake.
// Then a bright rim leaves by the same road and peels the colour away, and
// what it uncovers is the Welcome screen, with the wordmark still glowing.
//
// The pulse is a pure function of its frame counter: nothing here keeps state
// between frames, so it can be skipped, replayed or drawn at any size.
// ─────────────────────────────────────────────────────────────────────────────

const (
	introLeadFrames  = 64 // the leading edge crosses, then its crest and echo run off
	introTrailStart  = 50 // the frame the way out begins, a beat after full bloom
	introTrailFrames = 56
	introFrames      = introTrailStart + introTrailFrames // 106 frames: 1.77 s at 60 fps

	// introWelcomeAtEnd is where the Welcome clock stands as the pulse ends:
	// the wordmark is lit, the tagline is fading in under the departing wave
	// and the call to action starts typing a beat later.
	introWelcomeAtEnd = 46
)

// Distances below are in diagonal units: a cell's distance from the top-left
// corner is x/width + y/height, so the screen runs from 0 to 2 and both edges
// of the wave lie parallel to the other diagonal.
const (
	introJitter = 0.07  // how ragged the two edges are
	introSpark  = 0.22  // sparks racing ahead of the leading edge
	introShade  = 0.075 // the shade ramp at either edge
	introCrest  = 0.09  // how quickly the white-hot crest cools
	introEcho   = 0.46  // a second, fainter ripple this far behind the crest
	introRim    = 0.11  // the bright rim that leads the way out
	introFizz   = 0.14  // sparks left behind as the colour lets go
	introCool   = 0.30  // the wordmark cooling from white to the brand gradient
	introInk    = 0.24  // the wordmark developing on the tiles behind the crest

	introGone = introShade + introFizz // this far behind the rim, a tile is gone

	introHeatSteps = 24 // how finely a tile's glow is graded

	introLeadFrom  = -0.10
	introLeadTo    = 2 + introJitter/2 + introShade + introEcho + 0.16
	introTrailFrom = -(introJitter/2 + introRim) - 0.01
	introTrailTo   = 2 + introJitter/2 + introGone + 0.01
)

// The four corners of the Lip Gloss colour grid.
var (
	introPink   = lipgloss.Color("#F25D94")
	introLemon  = lipgloss.Color("#EDFF82")
	introViolet = lipgloss.Color("#643AFF")
	introMint   = lipgloss.Color("#19E6C4")
)

var (
	introShades = [3]string{"░", "▒", "▓"}
	introSparks = [8]string{"·", "▪", "✦", "·", "◆", "•", "·", "✧"}
)

type rgb struct{ r, g, b uint8 }

var (
	rgbWhite = rgb{255, 255, 255}
	rgbInk   = rgb{0x16, 0x12, 0x22}
)

func toRGB(c color.Color) rgb {
	r, g, b, _ := c.RGBA()
	return rgb{uint8(r >> 8), uint8(g >> 8), uint8(b >> 8)}
}

// mix blends towards d. f=0 is c, f=1 is d.
func (c rgb) mix(d rgb, f float64) rgb {
	if f <= 0 {
		return c
	}
	if f >= 1 {
		return d
	}
	l := func(a, b uint8) uint8 { return uint8(float64(a) + (float64(b)-float64(a))*f + 0.5) }
	return rgb{l(c.r, d.r), l(c.g, d.g), l(c.b, d.b)}
}

// intro is the pulse's clock, plus what it caches for the current window.
type intro struct {
	on     bool
	frame  int
	kind   introKind   // pulse or spring
	spring springState // the spring intro's particles and trails

	w, h  int
	dark  bool
	tw    int       // tiles across: each is two cells wide, like Lip Gloss's own grid
	grid  []rgb     // tw*h tile colours
	seed  []uint32  // tw*h, one fixed random number per tile
	ux    []float64 // tw, each tile's share of the diagonal from its column
	brand []rgb     // the wordmark's resting colour, column by column
	mark  [][]rune  // resting half-block wordmark runes
	white rgb       // what the wordmark glows before it settles
	pen   pen
}

// blendN is lipgloss.Blend1D for any count, including the tiny ones it
// answers with fewer colours than asked for.
func blendN(n int, a, b color.Color) []color.Color {
	switch {
	case n <= 1:
		return []color.Color{a}
	case n == 2:
		return []color.Color{a, b}
	}
	return lipgloss.Blend1D(n, a, b)
}

func hash32(x uint32) uint32 {
	x ^= x >> 16
	x *= 0x7feb352d
	x ^= x >> 15
	x *= 0x846ca68b
	x ^= x >> 16
	return x
}

// fit builds the colour grid for a window. It runs once per size and theme;
// every frame after that only reads it.
func (in *intro) fit(w, h int, th theme) {
	if in.w == w && in.h == h && in.dark == th.dark && in.grid != nil {
		return
	}
	in.w, in.h, in.dark = w, h, th.dark
	in.tw = (w + 1) / 2
	in.grid = make([]rgb, in.tw*h)
	in.seed = make([]uint32, in.tw*h)
	in.ux = make([]float64, in.tw)

	// The same recipe as the Lip Gloss example: blend the top edge and the
	// bottom edge, then blend each column between them.
	top := blendN(in.tw, introPink, introLemon)
	bottom := blendN(in.tw, introViolet, introMint)
	for tx := 0; tx < in.tw; tx++ {
		in.ux[tx] = math.Min(float64(2*tx+1), float64(w)-0.5) / float64(w)
		for y, c := range blendN(h, top[tx], bottom[tx]) {
			in.grid[y*in.tw+tx] = toRGB(c)
			in.seed[y*in.tw+tx] = hash32(uint32(tx)*0x9e3779b9 ^ uint32(y)*0x85ebca6b ^ 0x5bd1e995)
		}
	}

	ww := wordmarkWidth(brandWordmark)
	in.brand = make([]rgb, ww)
	for cx := range in.brand {
		in.brand[cx] = toRGB(th.brandAt(float64(cx) / float64(max(1, ww-1))))
	}
	in.mark = wordmarkCells(brandWordmark, wordmarkRows)
	in.white = toRGB(th.white)
}

// introFronts places the two edges of the wave for a frame. The leading edge
// launches fast and glides in; the way out starts gently and whips away.
func introFronts(frame int) (lead, trail float64) {
	t := math.Max(0, math.Min(1, float64(frame)/introLeadFrames))
	k := 1 - t
	lead = introLeadFrom + (0.7*t+0.3*(1-k*k*k))*(introLeadTo-introLeadFrom)

	t = math.Max(0, math.Min(1, float64(frame-introTrailStart)/introTrailFrames))
	trail = introTrailFrom + (0.45*t+0.55*t*t*t)*(introTrailTo-introTrailFrom)
	return lead, trail
}

// introWake is how hot a wordmark cell still glows after the rim has passed
// it: 1 as it is uncovered, cooling to 0, the resting brand gradient.
func introWake(trail float64, x, y, w, h int) float64 {
	b := trail - (float64(x)+0.5)/float64(w) - (float64(y)+0.5)/float64(h)
	return math.Max(0, math.Min(1, 1-b/introCool))
}

// ─────────────────────────────────────────────────────────────────────────────
// Clock
// ─────────────────────────────────────────────────────────────────────────────

// introShowing reports whether the pulse owns the screen right now.
func (m *model) introShowing() bool { return m.intro.on && m.step == stepWelcome }

// startIntro plays the pulse from the top. With motion off there is no pulse.
func (m *model) startIntro() {
	if m.noMotion {
		return
	}
	m.intro.on, m.intro.frame = true, 0
	m.welcomeFrame = 0
	if m.intro.kind == introSpring {
		m.startSpring()
	}
	m.ctaArrow.set(ctaArrowPark)
	for i := range m.letters {
		m.letters[i].set(letterPark)
	}
}

func (m *model) advanceIntro() {
	if m.width == 0 {
		return // wait for the window: the first frame belongs to the top-left corner
	}
	m.intro.frame++
	total := m.introTotal()
	if m.intro.kind == introSpring && m.intro.frame >= springStart {
		m.advanceSpring()
	}
	m.welcomeFrame = max(0, introWelcomeAtEnd-(total-m.intro.frame))
	if m.intro.frame >= total {
		m.intro.on = false
		for i := range m.letters {
			m.letters[i].set(0) // wordmark is already seated in place
		}
	}
}

// skipIntro lands on Welcome at once. If the wave has already started to
// uncover the wordmark, Welcome carries on from there; otherwise it opens the
// way it always has, with its own quick drop-in.
func (m *model) skipIntro() {
	if !m.intro.on {
		return
	}
	m.intro.on = false
	if m.intro.kind == introSpring {
		// The particles land at once: Welcome carries on from the settled wordmark.
		m.welcomeFrame = max(m.welcomeFrame, introWelcomeAtEnd)
		for i := range m.letters {
			m.letters[i].set(0)
		}
		return
	}
	_, trail := introFronts(m.intro.frame)
	at := 1.0 // the middle of the screen
	if x, y, ok := m.welcomeMark(); ok && m.width > 0 && m.height > 0 {
		at = float64(x)/float64(m.width) + float64(y)/float64(m.height)
	}
	if trail > at {
		m.welcomeFrame = introWelcomeAtEnd
		for i := range m.letters {
			m.letters[i].set(0)
		}
	} else {
		m.welcomeFrame = 0
		for i := range m.letters {
			m.letters[i].set(letterPark)
		}
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Drawing
// ─────────────────────────────────────────────────────────────────────────────

// pen writes cells with as few colour changes as it can: a run of cells that
// share a style costs one escape sequence, not one each.
type pen struct {
	b      []byte
	mode   uint8 // bit 0: a foreground is set, bit 1: a background is set
	fg, bg rgb
}

func (p *pen) style(mode uint8, fg, bg rgb) {
	needFg := mode&1 != 0 && (p.mode&1 == 0 || fg != p.fg)
	needBg := mode&2 != 0 && (p.mode&2 == 0 || bg != p.bg)
	drop := p.mode&^mode != 0
	if !needFg && !needBg && !drop {
		return
	}
	p.b = append(p.b, "\x1b["...)
	sep := false
	if drop {
		// Something has to be switched off: start from nothing.
		needFg, needBg = mode&1 != 0, mode&2 != 0
		if needFg || needBg {
			p.b = append(p.b, '0')
			sep = true
		}
	}
	put := func(lead string, c rgb) {
		if sep {
			p.b = append(p.b, ';')
		}
		sep = true
		p.b = append(p.b, lead...)
		p.b = strconv.AppendUint(p.b, uint64(c.r), 10)
		p.b = append(p.b, ';')
		p.b = strconv.AppendUint(p.b, uint64(c.g), 10)
		p.b = append(p.b, ';')
		p.b = strconv.AppendUint(p.b, uint64(c.b), 10)
	}
	if needFg {
		put("38;2;", fg)
	}
	if needBg {
		put("48;2;", bg)
	}
	p.b = append(p.b, 'm')
	p.mode = mode
	if mode&1 != 0 {
		p.fg = fg
	}
	if mode&2 != 0 {
		p.bg = bg
	}
}

func (p *pen) blank()                   { p.style(0, rgb{}, rgb{}); p.b = append(p.b, ' ') }
func (p *pen) glyph(s string, fg rgb)   { p.style(1, fg, rgb{}); p.b = append(p.b, s...) }
func (p *pen) tile(bg rgb)              { p.style(2, rgb{}, bg); p.b = append(p.b, ' ') }
func (p *pen) stamp(r rune, fg, bg rgb) { p.style(3, fg, bg); p.b = utf8.AppendRune(p.b, r) }

// What a tile is doing on this frame.
const (
	tileDark  = iota // the wave has not arrived
	tileSpark        // a spark, ahead of the wave or left behind it
	tileShade        // an edge: the colour arriving or letting go
	tileSolid        // full colour
	tileGone         // the wave has left: Welcome shows here
)

// introLines draws one frame of the pulse: exactly m.height lines, each
// exactly m.width cells.
func (m *model) introLines() []string {
	if m.intro.kind == introSpring {
		return m.springLines()
	}
	return m.pulseLines()
}

// pulseLines draws one frame of the colour-grid sweep. Before the spring
// intro it leaves the wordmark out: no silhouette on the tiles and none
// underneath, since the particles bring it in.
func (m *model) pulseLines() []string {
	in := &m.intro
	w, h := m.width, m.height
	in.fit(w, h, m.th)
	lead, trail := introFronts(in.frame)
	dark := m.th.dark

	// Welcome is only laid out once the way out has uncovered some of it.
	spring := in.kind == introSpring
	var under []string
	if trail >= introGone {
		m.hideMark = spring
		under = m.frameLines()
		m.hideMark = false
	}
	markX, markY, mark := m.welcomeMark()
	mark = mark && !spring
	ww, wh := wordmarkWidth(brandWordmark), wordmarkRows

	tick3 := uint32(in.frame/3) * 0x9e3779b9
	tick2 := uint32(in.frame/2) * 0xc2b2ae35
	p := &in.pen
	lines := make([]string, h)
	for y := 0; y < h; y++ {
		uy := (float64(y) + 0.5) / float64(h)
		row := y * in.tw
		p.b, p.mode = p.b[:0], 0

		// Cells left of xa are certainly uncovered: they come from Welcome.
		xa := 0
		if under != nil {
			lim := trail - introGone - introJitter/2 - uy
			for xa < w && in.ux[xa/2] <= lim {
				xa += 2
			}
			if xa >= w {
				lines[y] = under[y]
				continue
			}
			if xa > 0 {
				p.b = append(p.b, ansi.Truncate(under[y], xa, "")...)
				p.b = append(p.b, "\x1b[m"...)
			}
		}

		var letters []rune
		if mark && y >= markY && y < markY+wh {
			letters = in.mark[y-markY]
		}

		for tx := xa / 2; tx < in.tw; tx++ {
			seed := in.seed[row+tx]
			base := in.grid[row+tx]
			u := in.ux[tx] + uy + (float64(seed&0xffff)/65535-0.5)*introJitter
			a, b := lead-u, trail-u

			kind, glyph := tileDark, ""
			var col rgb
			switch {
			case b >= introGone:
				kind = tileGone
			case b >= introShade:
				// Fizz: a few sparks hang where the colour was, then go out.
				q := 1 - (b-introShade)/introFizz
				if float64(hash32(seed^tick3)&0xff) < q*q*0.5*255 {
					kind, glyph = tileSpark, introSparks[(seed>>20)&7]
					col = base
					if !dark {
						col = base.mix(rgbInk, 0.2)
					}
				} else {
					kind = tileGone
				}
			case b >= 0:
				// Letting go: solid thins out to nothing, still hot from the rim.
				f := b / introShade
				kind, glyph = tileShade, introShades[2-min(2, int(f*3))]
				col = base.mix(rgbWhite, 0.55*(1-f))
				if !dark {
					col = base.mix(rgbInk, 0.12)
				}
			case a >= introShade:
				kind = tileSolid
				d := a - introShade
				heat := 0.92 * math.Exp(-d/introCrest)
				// The crest glitters: here and there a tile burns pure white.
				if heat > 0.08 && float64(hash32(seed^tick2)&0xff) < heat*72 {
					heat = 1
				}
				if e := (d - introEcho) / 0.045; e > -2 && e < 2 {
					heat = math.Max(heat, 0.3*math.Exp(-e*e))
				}
				if b > -introRim {
					r := 1 + b/introRim
					heat = math.Max(heat, 0.95*r*r)
				}
				// Heat moves in small steps and dies out completely, so a tile
				// that has cooled is byte for byte the same on the next frame
				// and the terminal is only sent the two moving edges.
				if heat = math.Round(heat*introHeatSteps) / introHeatSteps; heat > 0 {
					col = base.mix(rgbWhite, heat)
				} else {
					col = base
				}
			case a >= 0:
				// Arriving: the colour thickens out of nothing, already hot.
				kind, glyph = tileShade, introShades[min(2, int(a/introShade*3))]
				col = base.mix(rgbWhite, 0.5)
				if !dark {
					col = base.mix(rgbInk, 0.12)
				}
			case a >= -introSpark:
				q := 1 + a/introSpark
				if float64(hash32(seed^tick3)&0xff) < q*q*0.6*255 {
					kind, glyph = tileSpark, introSparks[(seed>>20)&7]
					col = base.mix(rgbWhite, 0.35)
					if !dark {
						col = base.mix(rgbInk, 0.2)
					}
				}
			}

			for x := max(xa, 2*tx); x < min(w, 2*tx+2); x++ {
				ch := ' '
				if cx := x - markX; len(letters) > 0 && cx >= 0 && cx < ww {
					ch = letters[cx]
				}
				switch {
				case kind == tileSolid && ch != ' ':
					// The wordmark develops on the tiles behind the crest.
					ink := 0.86 * math.Min(1, (a-introShade)/introInk)
					p.stamp(ch, col.mix(rgbInk, ink), col)
				case kind == tileSolid:
					p.tile(col)
				case ch != ' ' && b >= 0:
					// Uncovered, the wordmark glows, then cools to its gradient.
					p.style(1, in.brand[x-markX].mix(in.white, introWake(trail, x, y, w, h)), rgb{})
					p.b = utf8.AppendRune(p.b, ch)
				case kind == tileShade:
					p.glyph(glyph, col)
				case kind == tileSpark && x&1 == int(seed>>24)&1:
					p.glyph(glyph, col)
				default:
					p.blank()
				}
			}
		}
		p.style(0, rgb{}, rgb{})
		lines[y] = string(p.b)
	}
	return lines
}
