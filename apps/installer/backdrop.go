package main

import (
	"image"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// The backdrop (prototype)
//
// Behind every page, ribbons of ASCII in the installer's own violet, pink,
// coral and amber glide through a lot of empty space, the way the Lip Gloss
// layout example sets its dialog on a field of dim characters.
//
// Nothing here is artwork. Each ribbon is a band around a wandering centre
// line, laid out in fractions of the window and measured in square units (a
// cell is about twice as tall as it is wide), so it fits any size. A ribbon
// twists as it travels: face on it is wide and lit, edge on it thins to a
// line, and along a fold facing the viewer a bright ridge catches the light.
// Glyphs sit on every other column, a sparse grid. Quiet edges are a deep
// violet, the body takes the brand gradient as it sweeps across the canvas,
// and the brightest ridges glint coral and amber; every shade is blended from
// the terminal's own background so it reads on black, slate, green or white.
//
// Harmonica springs drive the life in it: a swell and a glide to a new pose on
// every step change, and on Go Live a celebration (two more ribbons, a faster
// rhythm and a sweeping shimmer) opened by a shockwave rolling out from the
// page. r on Go Live sends another.
//
// The page always wins. In the feathered style the ribbons thin out
// (@ to # to + to - to nothing) as they near the page's text and boxes, with a
// clean margin around them; in the framed style they stop at a clean clearing
// drawn with a faint rounded hairline, a pane of glass over the motion. f
// switches style, b the strength (subtle, medium, off).
//
// The field is recomputed at most waveFPS times a second (every frame only
// while a spring is moving it). With motion off it rests on one pose and asks
// for no ticks at all.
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

// haloMode is how the ribbons give way to the page.
type haloMode uint8

const (
	haloFeathered haloMode = iota // they thin out and dissolve around the text
	haloFramed                    // they stop at a clean clearing with a hairline frame
	haloModes
)

func (h haloMode) String() string {
	return [...]string{"feathered", "framed"}[h]
}

const (
	waveFPS      = 20       // how often the ribbons move, at most
	waveStep     = fps / 20 // frames per move
	waveRestT    = 7.3      // the pose the ribbons rest in with motion off, in seconds
	waveBlank    = 0.10     // below this a cell stays empty
	waveHues     = 16       // how finely the brand gradient is graded across the canvas
	backdropPadX = 4        // the framed clearing around a page, in cells
	backdropPadY = 1

	// The feathered halo, in tenths of a column (a row counts as two
	// columns). Within haloHard of the page nothing is drawn; by haloSoft
	// the ribbons are back at full strength.
	haloHard     = 30
	haloSoft     = 130
	haloPortSoft = 70
	haloStep     = 10 // one column
	haloRow      = 20 // one row
	haloDiag     = 22
)

// waveRamp runs from a ribbon's frayed edge to its brightest ridge.
const waveRamp = "-=+*#%@"

// backdrop is the field for one window, plus what it caches to draw it.
type backdrop struct {
	w, rows int
	key     fieldKey
	val     []float32 // rows*w intensities, 0 where nothing is drawn
	hue     []uint8   // rows*w positions along the brand gradient
	layer   loomLayer // the loom's or the rain's cells
	flights []loomFlight

	pal   paletteKey
	tones [waveHues][len(waveRamp)]rgb
	frame rgb    // the framed style's hairline
	blank []bool // h*w: cells the page leaves blank, on the whole screen
	dist  []uint16
	pen   pen
	rowR  []rune // one row's glyphs to draw, 0 to keep the page
	rowC  []rgb
	rowB  []rgb   // a glow behind the glyph
	rowF  []uint8 // rowBg, rowBold
}

type fieldKey struct {
	tick                           int
	swell, glide, celebrate, shock int // hundredths
	style                          backdropStyle
	bursts                         loomBursts
	ambient                        int
	dark                           bool
	geo                            singGeo
	orbit                          loomOrbit
	bg                             rgb
	level                          backdropLevel
}

type paletteKey struct {
	level backdropLevel
	bg    rgb
	dark  bool
}

const (
	rowBg   = 1 << iota // the cell has a glow behind its glyph
	rowBold             // the cell is bold (a rain head)
	rowDim              // the cell is faint/dimmed (a dormant harness)
	rowWide             // the glyph occupies two terminal columns
)

func waveReach(l backdropLevel, dark bool) float64 {
	switch {
	case l == backdropMedium:
		return 0.95
	case dark:
		return 0.80
	default:
		return 0.52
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
	party       bool // only on Go Live, faded in by the celebration
}

// The composition after the reference: a tall fall from the top on the left,
// a thin rising sweep from the bottom left to the top right, a broad swell
// along the bottom and a curl from the top right. Go Live adds a rising
// ribbon from the bottom right and a long sweep across the top.
var waveRibbons = [...]ribbon{
	{ou: 0.30, ov: -0.10, angle: 1.38, long: 1.05, width: 0.07, twist: 0.55, amp: 0.05, freq: 3.1, speed: 0.38, seed: 0.0},
	{ou: 0.02, ov: 0.98, angle: -0.42, long: 2.4, width: 0.05, twist: 0.42, amp: 0.035, freq: 2.2, speed: 0.30, seed: 2.1},
	{ou: 0.04, ov: 0.74, angle: -0.06, long: 2.6, width: 0.07, twist: 0.30, amp: 0.06, freq: 1.7, speed: 0.24, seed: 4.4},
	{ou: 0.97, ov: -0.05, angle: 2.05, long: 0.75, width: 0.055, twist: 0.7, amp: 0.05, freq: 2.8, speed: 0.33, seed: 6.0},
	{ou: 1.02, ov: 0.92, angle: -2.62, long: 1.7, width: 0.07, twist: 0.5, amp: 0.05, freq: 2.4, speed: 0.42, seed: 1.3, party: true},
	{ou: -0.02, ov: 0.10, angle: 0.10, long: 2.7, width: 0.045, twist: 0.6, amp: 0.04, freq: 2.0, speed: 0.36, seed: 3.7, party: true},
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
	weight         float64
}

func (r *ribbon) pose(aspect, t, swell, glide, weight float64) pose {
	p := pose{r: r, ox: r.ou * aspect, oy: r.ov, ca: math.Cos(r.angle), sa: math.Sin(r.angle), weight: weight}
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
	// An even silk ribbon: the twist narrows it edge on but never pinches it
	// to a thread or balloons it face on.
	hw := p.wide * (0.5 + 0.5*face) * (0.88 + 0.12*math.Sin(1.3*r.freq*a+p.ph))
	q := 1 - math.Abs(d-c)/hw
	if q <= 0 {
		return 0
	}
	env := smooth(-0.15, 0.12, a) * (1 - smooth(r.long-0.35, r.long+0.1, a))
	f2 := face * face
	ridge := q * q * q * f2 * f2 * face
	return p.weight * env * (math.Pow(q, 0.7)*(0.28+0.4*face) + 0.32*ridge)
}

// cellHash is a fixed random number per cell, for a frayed, granular edge.
func cellHash(x, y int) float64 {
	return float64(hash32(uint32(x)*0x9e3779b9^uint32(y)*0x85ebca6b^0x27d4eb2f)&0xffff) / 65535
}

// waveMoment is everything that moves the field: the clock and the springs.
type waveMoment struct {
	t, swell, glide, celebrate, shock float64
	secs                              float64 // the real clock, for the ported shaders
	spin, flash                       float64 // the singularity's swirl phase and ring flash
	motes                             []vmote // and the motes spiralling into it
}

// portStrength is how far the ported shaders (rain, black hole) go from the
// background to their own colours: they keep their vivid palettes.
func portStrength(l backdropLevel) float64 {
	if l == backdropMedium {
		return 1
	}
	return 0.85
}

// waveField computes the ribbons' intensity and hue for every cell of a band.
func waveField(val []float32, hue []uint8, w, rows int, mo waveMoment) {
	aspect := float64(w) / (2 * float64(rows))
	var poses [len(waveRibbons)]pose
	n := 0
	for i := range waveRibbons {
		weight := 1.0
		if waveRibbons[i].party {
			weight = mo.celebrate
		}
		if weight > 0.01 {
			poses[n] = waveRibbons[i].pose(aspect, mo.t, mo.swell, mo.glide, weight)
			n++
		}
	}
	// The shockwave: a ring rolling out from the middle of the page, fading
	// as it goes, lighting what it crosses and leaving a faint trace of its own.
	cx, cy := aspect/2, 0.5
	far := math.Hypot(cx, cy) * 1.15
	ringR := mo.shock * far
	ringA := 0.0
	if mo.shock > 0.01 {
		ringA = 1 - smooth(0.7, 1.05, mo.shock)
	}
	drift := 0.015*mo.t + 0.06*mo.celebrate*mo.t
	for y := 0; y < rows; y++ {
		py := (float64(y) + 0.5) / float64(rows)
		for x := 0; x < w; x++ {
			i := y*w + x
			val[i], hue[i] = 0, 0
			if x&1 == 1 {
				continue // a sparse grid: every other column
			}
			px := (float64(x) + 0.5) / (2 * float64(rows))
			v := 0.0
			for k := 0; k < n; k++ {
				if l := poses[k].light(px, py); l > 0 {
					v = 1 - (1-v)*(1-l)
				}
			}
			u := px / aspect
			h := 0.5 - 0.5*math.Cos(2*math.Pi*(0.55*u+0.45*py-drift))
			if ringA > 0 {
				dr := (math.Hypot(px-cx, py-cy) - ringR) / 0.045
				if dr > -3 && dr < 3 {
					ring := ringA * math.Exp(-dr*dr)
					v = math.Max(v*(1+0.7*ring), 0.34*ring)
					h = math.Min(1, h+0.45*ring)
				}
			}
			if v <= 0 {
				continue
			}
			if mo.celebrate > 0.01 {
				// A warm shimmer sweeping across the ribbons.
				v *= 1 + 0.25*mo.celebrate*(0.5+0.5*math.Sin(9*(u-0.2*mo.t)))
			}
			v += (cellHash(x, y) - 0.5) * 0.14
			if v < waveBlank {
				continue
			}
			val[i] = float32(v)
			hue[i] = uint8(math.Min(waveHues-1, h*waveHues))
		}
	}
}

// fit computes the picture for a moment. It only does the work when the
// size, the style or the moment has changed. ambient is how much of the
// rain's steady fall shows (auto mode fades it in on Go Live).
func (bd *backdrop) fit(w, rows, tick int, mo waveMoment, style backdropStyle, b loomBursts, ambient float64, th theme, geo singGeo, orb loomOrbit, bg rgb, level backdropLevel) {
	hd := func(f float64) int { return int(math.Round(f * 100)) }
	key := fieldKey{tick, hd(mo.swell), hd(mo.glide), hd(mo.celebrate), hd(mo.shock), style, b, hd(ambient), th.dark, geo, orb, bg, level}
	if bd.w == w && bd.rows == rows && bd.key == key && bd.val != nil {
		return
	}
	if bd.w != w || bd.rows != rows || bd.val == nil {
		bd.val, bd.hue = make([]float32, w*rows), make([]uint8, w*rows)
	}
	bd.w, bd.rows, bd.key = w, rows, key
	if w < 1 || rows < 1 {
		return
	}
	switch style {
	case styleLoom:
		bd.layer.field(w, rows, mo, b, th, &bd.flights, orb)
	case styleMatrix:
		bd.layer.rain(w, rows, mo.secs, mo.t, ambient, b.party, bg, th.dark, portStrength(level))
	case styleSingularity:
		bd.layer.singularity(w, rows, mo, b.flare, geo, bg, th.dark, portStrength(level))
	default:
		waveField(bd.val, bd.hue, w, rows, mo)
	}
}

// palette grades the ribbon colours: deep violet edges, a body along the
// brand gradient and coral to amber glints, each blended from the background.
func (bd *backdrop) palette(th theme, level backdropLevel, bg rgb) {
	key := paletteKey{level, bg, th.dark}
	if bd.pal == key && bd.tones[0][0] != (rgb{}) {
		return
	}
	bd.pal = key
	reach := waveReach(level, th.dark)
	// The violet to pink half of the brand: coral and amber would cancel
	// into a muddy brown on a green terminal.
	indigo, violet, orchid, pink := rgb{0x5B, 0x45, 0xE0}, rgb{0x9C, 0x8C, 0xFF}, rgb{0xD9, 0x6B, 0xFF}, rgb{0xFF, 0x79, 0xB8}
	if !th.dark {
		indigo, violet, orchid, pink = rgb{0x9A, 0x8C, 0xF0}, rgb{0x5B, 0x45, 0xE0}, rgb{0xA2, 0x3B, 0xD0}, rgb{0xD1, 0x30, 0x7B}
	}
	n := len(waveRamp)
	for hi := 0; hi < waveHues; hi++ {
		h := float64(hi) / float64(waveHues-1)
		edge := indigo.mix(violet, 0.3*h)
		body := violet.mix(orchid, h)
		ridge := orchid.mix(pink, h)
		if th.dark {
			ridge = ridge.mix(rgb{0xFF, 0xFF, 0xFF}, 0.12)
		}

		for k := 0; k < n; k++ {
			f := float64(k) / float64(n-1)
			ink := edge.mix(body, f*2)
			if f > 0.5 {
				ink = body.mix(ridge, (f-0.5)*2)
			}
			bd.tones[hi][k] = bg.mix(ink, reach*(0.45+0.55*f))
		}
	}
	bd.frame = bg.mix(toRGB(th.muted), 0.32)
}

// scan records which cells of each line the page leaves blank.
func (bd *backdrop) scan(lines []string, w int) {
	if len(bd.blank) != w*len(lines) {
		bd.blank = make([]bool, w*len(lines))
		bd.dist = make([]uint16, w*len(lines))
	}
	for y, l := range lines {
		row := bd.blank[y*w : (y+1)*w]
		plain := ansi.Strip(l)
		x := 0
		for x < w && plain != "" {
			cl, cw := ansi.FirstGraphemeCluster(plain, ansi.GraphemeWidth)
			plain = plain[len(cl):]
			for k := 0; k < cw && x < w; k++ {
				row[x] = cl == " "
				x++
			}
		}
		for ; x < w; x++ {
			row[x] = true
		}
	}
}

// feather measures, for every cell, how far it is from the text on screen,
// in tenths of a column with a row worth two columns. On the page's rows
// (top to bottom) it is the span each line covers, so boxes count as solid;
// on the header and the key bar it is only their own runs of text (words a
// short gap apart run together), so a picture flows past them.
func (bd *backdrop) feather(w, h, top, bottom int) {
	const far = math.MaxUint16
	d := bd.dist
	for y := 0; y < h; y++ {
		row := bd.blank[y*w : (y+1)*w]
		x0, x1 := -1, -1
		if y < top || y >= bottom {
			last := -100
			for x := 0; x < w; x++ {
				d[y*w+x] = far
				if !row[x] {
					if x-last <= 3 {
						for k := max(0, last+1); k < x; k++ {
							d[y*w+k] = 0
						}
					}
					d[y*w+x], last = 0, x
				}
			}
			continue
		}
		for x := 0; x < w; x++ {
			if !row[x] {
				if x0 < 0 {
					x0 = x
				}
				x1 = x
			}
		}
		for x := 0; x < w; x++ {
			d[y*w+x] = far
			if x0 >= 0 && x >= x0 && x <= x1 {
				d[y*w+x] = 0
			}
		}
	}
	relax := func(i, j int, c uint16) {
		if d[j] != far && d[j]+c < d[i] {
			d[i] = d[j] + c
		}
	}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			i := y*w + x
			if x > 0 {
				relax(i, i-1, haloStep)
			}
			if y > 0 {
				relax(i, i-w, haloRow)
				if x > 0 {
					relax(i, i-w-1, haloDiag)
				}
				if x < w-1 {
					relax(i, i-w+1, haloDiag)
				}
			}
		}
	}
	for y := h - 1; y >= 0; y-- {
		for x := w - 1; x >= 0; x-- {
			i := y*w + x
			if x < w-1 {
				relax(i, i+1, haloStep)
			}
			if y < h-1 {
				relax(i, i+w, haloRow)
				if x < w-1 {
					relax(i, i+w+1, haloDiag)
				}
				if x > 0 {
					relax(i, i+w-1, haloDiag)
				}
			}
		}
	}
}

// glyph turns an intensity into a ramp glyph and its index, or false.
func waveGlyph(v float64) (byte, int, bool) {
	if v < waveBlank {
		return 0, 0, false
	}
	n := len(waveRamp)
	k := min(n-1, int(math.Min(1, (v-waveBlank)/(0.98-waveBlank))*float64(n)))
	return waveRamp[k], k, true
}

// backdropRows is the band the ribbons fill: everything between the header
// and the key bar.
func (m *model) backdropRows() (top, rows int) { return 0, m.height }

// clearing is the padded rectangle around a page, in screen cells, for the
// framed style. It spans every row of the page's block (Welcome keeps
// headroom above the wordmark for the letters to drop through) and, across,
// hugs what the page actually draws.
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

// framed reports whether this page draws the hairline frame. Go Live's boxes
// already give it structure, so it keeps a plain clearing.
func (m *model) framed() bool { return m.halo == haloFramed && m.step != stepReady }

// picCell is one cell of a picture, ready to draw.
type picCell struct {
	r      rune
	fg, bk rgb
	flags  uint8 // rowBg, rowBold
}

// picture fits a style for this frame into b and returns how to read any
// blank cell of it, already given way to the page (att is how much a cell
// may show).
func (m *model) picture(b *backdrop, style backdropStyle, tick int, mo waveMoment, bursts loomBursts, bg rgb, geo singGeo,
	orb loomOrbit, blank []bool, att func(style backdropStyle, x, y int) float64) func(x, y int) (picCell, bool) {
	w, h := m.width, m.height
	ambient := 1.0
	if style == styleMatrix && m.style == styleAuto {
		ambient = m.celebrate.pos // auto mode: the rain fades in on Go Live
	}
	b.fit(w, h, tick, mo, style, bursts, ambient, m.th, geo, orb, bg, m.backdrop)
	b.palette(m.th, m.backdrop, bg)
	reach := waveReach(m.backdrop, m.th.dark)

	if style == styleWave {
		return func(x, y int) (picCell, bool) {
			i := y*w + x
			v := float64(b.val[i])
			if v == 0 {
				return picCell{}, false
			}
			if v *= att(style, x, y); v == 0 {
				return picCell{}, false
			}
			ch, k, ok := waveGlyph(v)
			if !ok {
				return picCell{}, false
			}
			return picCell{r: rune(ch), fg: b.tones[b.hue[i]][k]}, true
		}
	}

	// A harness and its label show whole or not at all.
	var nodeAtt [loomN]float64
	if style == styleLoom {
		for i := range nodeAtt {
			nodeAtt[i] = 1
		}
		for i, c := range b.layer.cells {
			if c.node >= 0 {
				// A label (including both cells of its wide robot mark) is
				// crisp or absent: only the hard margin or a non-blank page
				// cell hides it.
				a := 0.0
				if blank[i] && att(style, i%w, i/w) > 0 {
					a = 1
				}
				nodeAtt[c.node] = math.Min(nodeAtt[c.node], a)
			}
		}
	}
	return func(x, y int) (picCell, bool) {
		c := b.layer.cells[y*w+x]
		if c.ink <= 0 || c.r == ' ' || c.cont {
			return picCell{}, false
		}
		a := att(style, x, y)
		if c.node >= 0 {
			a = nodeAtt[c.node]
		}
		v := float64(c.ink) * a
		if v < 0.06 {
			return picCell{}, false
		}
		var flags uint8
		if c.dim {
			flags |= rowDim
		}
		if c.wide {
			flags |= rowWide
		}
		if c.exact {
			pc := picCell{r: c.r, fg: bg.mix(c.col, a), flags: flags}
			if c.hasBg {
				pc.bk = bg.mix(c.bg, a)
				pc.flags |= rowBg
			}
			if c.bold {
				pc.flags |= rowBold
			}
			return pc, true
		}
		return picCell{r: c.r, fg: bg.mix(c.col, math.Min(1, (0.3+0.7*reach)*(0.22+0.78*v))), flags: flags}, true
	}
}

// paintBackdrop draws the backdrop behind a finished frame (every line
// exactly m.width cells), across the whole window. knock is the framed
// style's clearing. While the style changes, the old picture fades all the
// way out to the terminal's background, the window rests empty for a breath,
// and only then does the new picture fade in (see xfadeAlpha), so two
// pictures never smear over each other.
func (m *model) paintBackdrop(lines []string, knock image.Rectangle) []string {
	if m.backdrop == backdropOff {
		return lines
	}
	top, rows := m.backdropRows()
	if rows < 1 || len(lines) < top+rows {
		return lines
	}
	w, h, bd := m.width, m.height, &m.bd
	tick, mo := m.waveClock()
	bg := m.bgColor()
	bd.scan(lines, w)
	bd.feather(w, h, 2, h-2) // the header and the key bar are 2 rows each
	feathered := m.halo == haloFeathered
	// att is how much of a picture a blank cell may show: 0 near the page.
	att := func(style backdropStyle, x, y int) float64 {
		d := float64(bd.dist[y*w+x])
		if d < haloHard {
			return 0 // a clean margin around all text
		}
		if !feathered {
			if image.Pt(x, y).In(knock) {
				return 0
			}
			return 1
		}
		soft := float64(haloSoft)
		if style == styleMatrix || style == styleSingularity {
			soft = haloPortSoft // the ported shaders stay crisp right up to the margin
		}
		return smooth(haloHard, soft, d)
	}
	// The black hole has one fixed place per window (never the current
	// page's), so it cannot shrink or shift on any page or while fading out.
	geo := singAnchor(w, h)
	if m.activeStyle() == styleSingularity || (m.xfade < 1 && m.from == styleSingularity) {
		m.singAt = geo
	}
	orb := m.orbitTo(knock.Sub(image.Pt(0, top)))
	cur := m.picture(bd, m.activeStyle(), tick, mo, m.bursts, bg, geo, orb, bd.blank, att)
	if m.activeStyle() == styleLoom {
		m.lastOrbit, m.lastOrbitOK = orb, true
		m.lastGlide = mo.glide
		m.lastCelebrate = mo.celebrate
		m.lastBursts = m.bursts
	}
	var old func(x, y int) (picCell, bool)
	if m.xfade < 1 && m.from != m.activeStyle() {
		oldMo, oldOrb, oldBursts := mo, orb, m.bursts
		if m.from == styleLoom {
			// Keep the outgoing orbit calm at its pre-transition shape and
			// angle so it fades out in place, never expanding or surging
			// while the next page's picture waits to come in.
			oldOrb = m.fromOrbit
			oldMo.glide = m.fromGlide
			oldMo.celebrate = m.fromCelebrate
			oldBursts = m.fromBursts
		}
		old = m.picture(&m.bdOld, m.from, tick, oldMo, oldBursts, bg, geo, oldOrb, bd.blank, att)
	}

	// The framed style's hairline: the clearing's own edges, where they fall
	// inside the window (an edge cut off by the window is not drawn).
	frame := m.framed() && knock.Dx() >= 4 && knock.Dy() >= 3
	frameAt := func(x, y int) rune {
		if !frame || !image.Pt(x, y).In(knock) || y < 2 || y >= h-2 {
			return 0
		}
		l, r, t, b := x == knock.Min.X, x == knock.Max.X-1, y == knock.Min.Y, y == knock.Max.Y-1
		switch {
		case t && l:
			return '╭'
		case t && r:
			return '╮'
		case b && l:
			return '╰'
		case b && r:
			return '╯'
		case t || b:
			return '─'
		case l || r:
			return '│'
		}
		return 0
	}

	if len(bd.rowR) != w {
		bd.rowR, bd.rowC = make([]rune, w), make([]rgb, w)
		bd.rowB, bd.rowF = make([]rgb, w), make([]uint8, w)
	}
	cx, cy := float64(w)/2, float64(h)/2
	for y := top; y < top+rows; y++ {
		blank := bd.blank[y*w : (y+1)*w]
		hit := false
		for x := 0; x < w; x++ {
			bd.rowR[x], bd.rowF[x] = 0, 0
			if !blank[x] {
				continue
			}
			if s := frameAt(x, y); s != 0 {
				bd.rowR[x], bd.rowC[x], hit = s, bd.frame, true
				continue
			}
			c, ok := cur(x, y)
			alpha := 1.0
			if old != nil {
				// Each cell fades at its own moment, the middle of the window
				// first, with a little noise; the old picture is gone from
				// every cell before the new one shows in any.
				rn := math.Hypot((float64(x)-cx)/cx, (float64(y)-cy)/cy) / math.Sqrt2
				outA, inA := xfadeAlpha(m.xfade, 0.75*rn+0.25*cellHash(x, y))
				switch o, okOld := old(x, y); {
				case ok && inA > 0:
					alpha = inA
				case okOld && outA > 0:
					c, ok, alpha = o, true, outA
				default:
					ok = false
				}
			}
			if !ok || alpha < 0.08 {
				continue
			}
			if c.flags&rowWide != 0 {
				if x+1 >= w || !blank[x+1] || frameAt(x+1, y) != 0 || alpha < 0.35 {
					continue
				}
				if alpha < 0.72 {
					c.flags |= rowDim
				}
			}
			if alpha < 1 {
				c.fg, c.bk = bg.mix(c.fg, alpha), bg.mix(c.bk, alpha)
			}
			bd.rowR[x], bd.rowC[x], bd.rowB[x], bd.rowF[x], hit = c.r, c.fg, c.bk, c.flags, true
			if c.flags&rowWide != 0 {
				// Reserve the trailing column so nothing paints over the second half of the glyph.
				bd.rowR[x+1], bd.rowF[x+1] = 0, 0
				x++
			}
		}
		if !hit {
			continue
		}
		p := &bd.pen
		lines[y] = splice(lines[y], func(x int, out []byte) ([]byte, int) {
			if x >= w || bd.rowR[x] == 0 {
				return out, 0
			}
			if bd.rowF[x]&rowBold != 0 {
				out = append(out, "\x1b[1m"...)
			}
			if bd.rowF[x]&rowDim != 0 {
				out = append(out, "\x1b[2m"...)
			}
			p.b, p.mode = out, 0
			if bd.rowF[x]&rowBg != 0 {
				p.style(3, bd.rowC[x], bd.rowB[x])
			} else {
				p.style(1, bd.rowC[x], rgb{})
			}
			p.b = utf8.AppendRune(p.b, bd.rowR[x])
			if bd.rowF[x]&rowWide != 0 {
				return p.b, 2
			}
			return p.b, 1
		})
	}
	return lines
}

// orbitTo eases the loom's orbit towards the shape that frames around (this
// page's clearing) on Harmonica springs, and returns the shape to draw now.
// Changing page inside the loom (Tools, Safety, Apply) therefore breathes the
// orbit, its harnesses and their tendrils to the new size, the way a harness
// connects or disconnects, instead of jumping in one frame. The orbit snaps
// straight to its shape on its first frame, after a resize, with
// --reduced-motion, and whenever the loom is not on screen (including while
// the previous picture is still fading out), so it always fades in already
// settled at the page's own shape.
func (m *model) orbitTo(around image.Rectangle) loomOrbit {
	want := loomOrbitFor(m.width, m.height, around)
	vals := [4]float64{want.cx, want.cy, want.rx, want.ry}
	size := image.Pt(m.width, m.height)
	hidden := m.activeStyle() != styleLoom || (m.xfade < 1 && m.from != styleLoom && m.xfade < xfadeInAt)
	snap := m.noMotion || !m.orbitInit || m.orbitSize != size || hidden
	for i := range m.orbit {
		m.orbit[i].target = vals[i]
		if snap {
			m.orbit[i].snap()
		}
	}
	m.orbitInit, m.orbitSize = true, size
	q := func(v float64) float64 { return math.Round(v*100) / 100 } // a stable cache key once settled
	return loomOrbit{q(m.orbit[0].pos), q(m.orbit[1].pos), q(m.orbit[2].pos), q(m.orbit[3].pos)}
}

// syncLoom keeps the loom's harnesses in step with the Tools switches: on,
// they relay; off (or not on this PC), they sit dormant. Toggling a harness
// drives its Harmonica connection spring smoothly and emits an outward wake
// pulse or inward power-down pulse.
func (m *model) syncLoom() {
	var mask [loomN]bool
	for i, id := range loomIDs {
		mask[i] = !m.clientsKnown || m.selected[id]
	}
	snap := m.noMotion || m.width == 0 || (!m.loomInit && m.clientsKnown)
	if m.clientsKnown {
		m.loomInit = true
	}
	for i := range mask {
		want := 0.0
		if mask[i] {
			want = 1
		}
		if snap {
			m.loomConn[i].set(want)
		} else if mask[i] != m.bursts.active[i] {
			m.loomConn[i].target = want
			if mask[i] {
				m.bursts.wake[i] = m.wavePhase
			} else {
				m.bursts.sleep[i] = m.wavePhase
			}
		} else {
			m.loomConn[i].target = want
		}
		v := math.Max(0, math.Min(1, m.loomConn[i].pos))
		m.bursts.conn[i] = uint8(math.Round(v * 100))
	}
	m.bursts.connReady = true
	m.bursts.active = mask
}

// syncStyle notices the picture changing (a step in auto mode, or v) and
// starts the dissolve from the old one; with motion off it just switches.
func (m *model) syncStyle() {
	a := m.activeStyle()
	if a == m.shown {
		return
	}
	if m.noMotion || m.backdrop == backdropOff || m.width == 0 {
		m.shown, m.from, m.xfade = a, a, 1
		return
	}
	// Freeze the outgoing Loom's last orbit, glide, and calm traffic so it
	// fades out in place (Apply -> Go Live) instead of expanding or surging.
	top, _ := m.backdropRows()
	if m.lastOrbitOK {
		m.fromOrbit = m.lastOrbit
		m.fromGlide = m.lastGlide
		m.fromCelebrate = m.lastCelebrate
		m.fromBursts = m.lastBursts
	} else {
		m.fromOrbit = loomOrbitFor(m.width, m.height, m.knock.Sub(image.Pt(0, top)))
		m.fromGlide = m.glide.pos
		m.fromCelebrate = m.celebrate.pos
		m.fromBursts = m.bursts
	}
	m.fromBursts.party.on = false
	m.fromBursts.step.on = false

	// The outgoing picture keeps its cache; the incoming one gets the other.
	m.from, m.shown, m.xfade = m.shown, a, 0
	m.bd, m.bdOld = m.bdOld, m.bd
}

// xfadeFrames is how long the change between two pictures takes: the old
// one fades out completely by xfadeOutEnd, the window rests empty until
// xfadeInAt, then the new one fades in (fractions of the whole).
const (
	xfadeFrames = 96 // 1.6 s
	xfadeOutEnd = 0.42
	xfadeInAt   = 0.5
)

// xfadeAlpha is how much of the outgoing and the incoming picture a cell
// shows at progress p (0..1) of a picture change. s (0..1) staggers the
// cell: lower fades out first and in first. The two never overlap: outA
// reaches 0 by xfadeOutEnd for every cell, inA stays 0 until xfadeInAt.
func xfadeAlpha(p, s float64) (outA, inA float64) {
	s = math.Max(0, math.Min(1, s))
	o0 := 0.16 * s
	outA = 1 - smooth(o0, o0+(xfadeOutEnd-0.16), p)
	i0 := xfadeInAt + 0.2*s
	inA = smooth(i0, i0+(1-xfadeInAt-0.2), p)
	return outA, inA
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
	m.say("Strength: " + m.backdrop.String() + " (b to change)")
}

// cycleHalo switches between the feathered and the framed style.
func (m *model) cycleHalo() {
	m.halo = (m.halo + 1) % haloModes
	m.say("Frame: " + m.halo.String() + " (press f to compare)")
}

// cycleStyle switches the picture: auto, wave, loom, matrix.
func (m *model) cycleStyle() {
	m.style = (m.style + 1) % backdropStyles
	m.say("Backdrop: " + m.style.title() + " (v to switch · b strength · f frame)")
	if m.activeStyle() == styleMatrix {
		m.surgeWave() // the rain opens with a cascade
	}
}

// waveAlive reports whether the ribbons are moving on their own clock.
func (m *model) waveAlive() bool {
	return !m.noMotion && m.backdrop != backdropOff && m.width >= minWidth && m.height >= minHeight
}

// waveClock is the clock step and moment the ribbons are drawn at.
func (m *model) waveClock() (tick int, mo waveMoment) {
	mo = waveMoment{t: m.wavePhase, swell: m.swell.pos, glide: m.glide.pos, celebrate: m.celebrate.pos, shock: m.shock.pos,
		secs: float64(m.waveT) / fps, spin: m.spinPhase, flash: m.flash, motes: m.inMotes}
	if m.noMotion {
		mo.t, mo.secs, mo.spin = waveRestT, waveRestT, waveRestT*0.6
		return -1, mo
	}
	return m.waveT / waveStep, mo
}

// advanceWave moves the ribbons' clock by n frames. On Go Live the rhythm
// quickens.
func (m *model) advanceWave(n int) {
	m.waveT += n
	m.wavePhase += float64(n) / fps * (1 + 0.6*m.celebrate.pos)
	m.spinPhase += float64(n) / fps * 0.6 * m.holeSpin.pos // the disk turns as fast as it spins
}

type waveTickMsg time.Time

// waveTick wakes the ribbons when nothing else needs frames: a slower beat
// than the 60 fps frame loop, since they only move waveFPS times a second.
func waveTick() tea.Cmd {
	return tea.Tick(time.Second/waveFPS, func(t time.Time) tea.Msg { return waveTickMsg(t) })
}

// kickWave swells the ribbons and glides them to the step's own pose, and
// starts or ends the Go Live celebration.
func (m *model) kickWave() {
	m.celebrate.target = 0
	if m.step == stepReady {
		m.celebrate.target = 1
	}
	if m.noMotion {
		m.celebrate.snap() // at rest, one pose
		return
	}
	m.swell.vel += 2.4
	m.glide.target = 0.9 * float64(m.step)
	m.bursts.step = loomBurst{t: m.wavePhase, src: int(m.step) * 3 % loomN, on: true}
}

// surgeWave sends a celebratory shockwave out from the page and swells the
// ribbons behind it.
func (m *model) surgeWave() {
	if m.noMotion || m.backdrop == backdropOff {
		return
	}
	m.shock.set(0)
	m.shock.target = 1
	m.swell.vel += 3.2
	m.bursts.party = loomBurst{t: m.wavePhase, on: true}
}

// splice rewrites selected cells of a styled line in one pass. cell is asked
// about each single-width cell in turn and returns how many columns it wrote
// (0 to keep the page's cell, 1 for a single-width glyph, 2 for a double-width
// glyph such as the robot mark, which consumes the next blank column so total
// line width stays exact). Afterwards the page's own style is put back so a
// styled blank around a replaced cell keeps its look.
func splice(line string, cell func(x int, out []byte) ([]byte, int)) string {
	out := make([]byte, 0, len(line)+len(line)/2)
	var sgr []byte // the page's style since its last reset
	var state byte
	x, skip := 0, 0
	for rest := line; rest != ""; {
		seq, width, n, st := ansi.DecodeSequence(rest, state, nil)
		state = st
		rest = rest[n:]
		switch {
		case width == 1:
			if skip > 0 {
				skip--
				x++
				continue
			}
			mark := len(out)
			out = append(out, "\x1b[m"...)
			if o, consumed := cell(x, out); consumed > 0 {
				out = append(o, "\x1b[m"...)
				out = append(out, sgr...)
				if consumed > 1 {
					skip = consumed - 1
				}
			} else {
				out = append(out[:mark], seq...)
			}
			x++
		case width > 1:
			out = append(out, seq...)
			x += width
		default:
			if strings.HasPrefix(seq, "\x1b[") && strings.HasSuffix(seq, "m") {
				if seq == "\x1b[m" || seq == "\x1b[0m" {
					sgr = sgr[:0]
				} else {
					sgr = append(sgr, seq...)
				}
			}
			out = append(out, seq...)
		}
	}
	return string(out)
}
