package main

import (
	"image"
	"math"
)

// ─────────────────────────────────────────────────────────────────────────────
// The Harness Loom (a second backdrop, v switches)
//
// The coding harnesses Agent Chat connects sit as quiet nodes on a slow orbit
// around the edge of the window, well away from the page. Packets fly between
// them as comets on braille quadratic Bézier curves (two by four dots per
// cell), bowed outward so they sweep around the constellation rather than
// through the page, with brand gradient heads and fading tails. A packet that
// lands sends out a small ripple and lights its harness. A faint mesh joins
// neighbouring harnesses, and a few dim stars drift behind.
//
// Like the wave it is a pure function of the clock and the springs: packets
// run on fixed schedules worked out from the time, and each burst (a step
// change sends one from a harness to three others, Go Live and r send one
// from every harness at once) is just the moment it started. So it caches,
// pauses and rests on one pose exactly like the wave.
// ─────────────────────────────────────────────────────────────────────────────

// backdropStyle is which picture is behind the page. auto plays the wave,
// the singularity on Sign in and the rain on Go Live.
type backdropStyle uint8

const (
	styleAuto backdropStyle = iota
	styleWave
	styleSingularity
	styleLoom
	styleMatrix
	backdropStyles
)

func (s backdropStyle) String() string {
	return [...]string{"auto", "wave", "singularity", "loom", "matrix"}[s]
}

func (s backdropStyle) title() string {
	return [...]string{"Auto (wave, singularity on Sign in, matrix on Go Live)", "Violet Wave", "Singularity", "Harness Loom", "Matrix Rain"}[s]
}

// parseBackdropStyle reads --backdrop.
func parseBackdropStyle(v string) (backdropStyle, bool) {
	for s := styleAuto; s < backdropStyles; s++ {
		if v == s.String() {
			return s, true
		}
	}
	return styleAuto, false
}

// activeStyle is the picture actually drawn on the current step.
func (m *model) activeStyle() backdropStyle {
	if m.style != styleAuto {
		return m.style
	}
	switch m.step {
	case stepSignIn:
		return styleSingularity
	case stepReady:
		return styleMatrix
	}
	return styleWave
}

// loomHarnesses are the nodes, in orbit order.
var loomHarnesses = [loomN]string{"claude", "codex", "cursor", "gemini", "opencode", "zed", "antigravity"}

const loomN = 7

// loomBurst is a burst of packets that started at t (on the ribbon clock).
type loomBurst struct {
	t   float64
	src int
	on  bool
}

type loomBursts struct{ step, party, flare loomBurst }

// loomCell is one cell of the loom before it meets the page: a braille dot
// pattern or a node glyph or label letter, its full colour and its ink.
type loomCell struct {
	r     rune
	col   rgb
	bg    rgb // a glow behind the glyph, when hasBg
	ink   float32
	node  int8 // the node a dot or label letter belongs to, or -1
	exact bool // col and bg are final colours (the rain, the black hole)
	hasBg bool
	bold  bool
}

// loomLayer accumulates braille dots over a band.
type loomLayer struct {
	w, h  int
	bits  []uint8
	ink   []float32
	col   []rgb
	cells []loomCell
}

var brailleBit = [4][2]uint8{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}

func (l *loomLayer) reset(w, h int) {
	if l.w != w || l.h != h || l.bits == nil {
		l.w, l.h = w, h
		l.bits, l.ink, l.col = make([]uint8, w*h), make([]float32, w*h), make([]rgb, w*h)
		l.cells = make([]loomCell, w*h)
	}
	clear(l.bits)
	clear(l.ink)
	for i := range l.cells {
		l.cells[i] = loomCell{node: -1}
	}
}

// dot sets one sub-pixel (px in [0, 2w), py in [0, 4h)).
func (l *loomLayer) dot(px, py float64, c rgb, ink float64) {
	x, y := int(math.Floor(px)), int(math.Floor(py))
	if x < 0 || y < 0 || x >= l.w*2 || y >= l.h*4 || ink <= 0 {
		return
	}
	i := (y/4)*l.w + x/2
	l.bits[i] |= brailleBit[y%4][x%2]
	if float32(ink) >= l.ink[i] {
		l.ink[i], l.col[i] = float32(ink), c
	}
}

// loomGeom is the constellation laid out for one moment, in sub-pixels.
type loomGeom struct {
	cx, cy, rx, ry float64
	nx, ny         [loomN]float64
}

// squircle bends a unit circle towards a rounded rectangle, so the nodes
// hug the edges of the window.
func squircle(a float64) (float64, float64) {
	c, s := math.Cos(a), math.Sin(a)
	sp := func(v float64) float64 { return math.Copysign(math.Pow(math.Abs(v), 0.55), v) }
	return sp(c), sp(s)
}

// loomLayout places the orbit around the page's clearing (around, in band
// cells): about 14 to 22 columns and 6 to 10 rows outside it, capped so on a
// big screen the harnesses frame the page instead of drifting to the corners,
// never inside the clearing and never off the window.
func loomLayout(w, h int, mo waveMoment, around image.Rectangle) loomGeom {
	cx, cy := float64(w)/2, float64(h)/2
	rx, ry := math.Min(48, float64(w)/2), math.Min(17, float64(h)/2)
	if !around.Empty() {
		cx, cy = float64(around.Min.X+around.Max.X)/2, float64(around.Min.Y+around.Max.Y)/2
		hw, hh := float64(around.Dx())/2, float64(around.Dy())/2
		rx = math.Max(hw+8, math.Min(48, hw+18))
		ry = math.Max(hh+3, math.Min(17, hh+8))
	}
	rx = math.Min(rx, math.Min(cx, float64(w)-cx)-3)    // the dots stay in the window
	ry = math.Min(ry, math.Min(cy, float64(h)-cy)-0.75) // and inside the band
	g := loomGeom{cx: cx * 2, cy: cy * 4, rx: math.Max(4, rx*2), ry: math.Max(4, ry*4)}
	orbit := 0.018*mo.t + 0.4*mo.glide
	for i := 0; i < loomN; i++ {
		a := -math.Pi/2 + float64(i)*2*math.Pi/loomN + orbit
		ux, uy := squircle(a)
		g.nx[i], g.ny[i] = g.cx+ux*g.rx, g.cy+uy*g.ry
	}
	return g
}

// curve is the point at t on the path from node a to node b: a quadratic
// Bézier bowed outward, around the page rather than across it.
func (g *loomGeom) curve(a, b int, t float64) (float64, float64) {
	x0, y0, x2, y2 := g.nx[a], g.ny[a], g.nx[b], g.ny[b]
	mx, my := (x0+x2)/2, (y0+y2)/2
	dx, dy := mx-g.cx, my-g.cy
	r := math.Hypot(dx/g.rx, dy/g.ry) // 0 at the centre, 1 on the orbit
	var cx, cy float64
	if r > 0.35 {
		k := 1.0 + 0.55/r
		cx, cy = g.cx+dx*k, g.cy+dy*k
	} else {
		// Across the middle: swing around one side instead.
		px, py := -(y2 - y0), x2-x0
		n := math.Hypot(px/g.rx, py/g.ry)
		if n == 0 {
			n = 1
		}
		cx, cy = g.cx+px/n*1.5, g.cy+py/n*1.5
	}
	u := 1 - t
	return u*u*x0 + 2*u*t*cx + t*t*x2, u*u*y0 + 2*u*t*cy + t*t*y2
}

// loomFlight is one packet in the air (or just landed).
type loomFlight struct {
	from, to int
	p        float64 // progress along the curve, 0..1 in flight
	age      float64 // seconds since it landed, when p >= 1
	hue      float64
}

const (
	loomStreams    = 4
	loomTravel     = 1.25 // seconds a scheduled packet takes
	loomRippleLife = 1.0  // seconds a landing ripple lasts
)

// loomFlights lists the packets at time t: the steady schedule plus bursts.
func loomFlights(t, celebrate float64, b loomBursts, out []loomFlight) []loomFlight {
	out = out[:0]
	rate := 1 + 0.9*celebrate
	for s := 0; s < loomStreams; s++ {
		period := (2.6 + 0.9*float64(s)) / rate
		travel := loomTravel / math.Sqrt(rate)
		off := float64(s) * 0.77
		slot := math.Floor((t + off) / period)
		for k := slot - 1; k <= slot; k++ {
			start := k*period - off
			h := hash32(uint32(int64(k))*0x9e3779b9 ^ uint32(s+1)*0x85ebca6b)
			from := int(h % loomN)
			to := (from + 1 + int((h>>8)%(loomN-1))) % loomN
			f := loomFlight{from: from, to: to, p: (t - start) / travel, hue: float64((h>>16)&0xff) / 255}
			if f.p >= 1 {
				f.age = (t - start - travel)
			}
			if f.p >= 0 && f.age < loomRippleLife {
				out = append(out, f)
			}
		}
	}
	burst := func(bt loomBurst, pairs [][2]int, stagger, travel float64) {
		if !bt.on {
			return
		}
		for i, pr := range pairs {
			start := bt.t + float64(i)*stagger
			f := loomFlight{from: pr[0], to: pr[1], p: (t - start) / travel, hue: float64(i) / float64(max(1, len(pairs)-1))}
			if f.p >= 1 {
				f.age = t - start - travel
			}
			if f.p >= 0 && f.age < loomRippleLife {
				out = append(out, f)
			}
		}
	}
	if b.step.on {
		s := b.step.src
		burst(b.step, [][2]int{{s, (s + 2) % loomN}, {s, (s + 3) % loomN}, {s, (s + 5) % loomN}}, 0.09, 1.0)
	}
	if b.party.on {
		var pairs [][2]int
		for i := 0; i < loomN; i++ {
			pairs = append(pairs, [2]int{i, (i + 3) % loomN}, [2]int{i, (i + 1) % loomN})
		}
		burst(b.party, pairs, 0.035, 1.15)
	}
	return out
}

// loomField draws the constellation for a moment into the layer's cells.
func (l *loomLayer) field(w, h int, mo waveMoment, b loomBursts, th theme, flights *[]loomFlight, around image.Rectangle) {
	l.reset(w, h)
	if w < 4 || h < 4 {
		return
	}
	g := loomLayout(w, h, mo, around)
	violet := toRGB(th.violet)
	white := toRGB(th.white)
	brand := func(f float64) rgb { return toRGB(th.brandAt(f)) }

	// Dim stars drifting behind everything.
	for i := 0; i < 10+w*h/320; i++ {
		hx := float64(hash32(uint32(i)*0x27d4eb2f)&0xffff) / 65535
		hy := float64(hash32(uint32(i)*0x165667b1)&0xffff) / 65535
		depth := 0.3 + 0.7*float64(hash32(uint32(i)*0x9e3779b9)&0xff)/255
		px := math.Mod(hx*float64(2*w)+mo.t*depth*0.6, float64(2*w))
		tw := 0.5 + 0.5*math.Sin(mo.t*1.3+float64(i))
		l.dot(px, hy*float64(4*h), violet, 0.08+0.14*depth*tw)
	}

	// The mesh: each harness to its neighbours, and fainter, to the next but one.
	mesh := 0.34 + 0.2*mo.celebrate
	for i := 0; i < loomN; i++ {
		for _, j := range [2]int{(i + 1) % loomN, (i + 2) % loomN} {
			step, ink := 3, mesh
			if j == (i+2)%loomN {
				step, ink = 5, mesh*0.55
			}
			n := int(math.Hypot(g.nx[j]-g.nx[i], g.ny[j]-g.ny[i])) + 8
			for k := 0; k <= n; k += step {
				x, y := g.curve(i, j, float64(k)/float64(n))
				l.dot(x, y, violet.mix(brand(0.3), 0.3), ink)
			}
		}
	}

	// Packets: comets in flight, ripples where they landed.
	pulse := [loomN]float64{}
	*flights = loomFlights(mo.t, mo.celebrate, b, *flights)
	for _, f := range *flights {
		hue := math.Mod(f.hue+0.08*mo.t*mo.celebrate, 1)
		c := brand(hue)
		if f.p < 1 {
			pulse[f.from] = math.Max(pulse[f.from], 1-f.p*3)
			for k := 0; k < 22; k++ {
				tt := f.p - float64(k)*0.011
				if tt < 0 {
					break
				}
				x, y := g.curve(f.from, f.to, tt)
				fade := 1 - float64(k)/22
				col := c
				if th.dark {
					col = c.mix(white, 0.45*fade*fade)
				}
				l.dot(x, y, col, math.Pow(fade, 1.1))
				if k == 0 {
					l.dot(x+1, y, col, 1)
					l.dot(x, y+1, col, 1)
					l.dot(x+1, y+1, col, 1)
				}
			}
			continue
		}
		a := f.age / loomRippleLife
		pulse[f.to] = math.Max(pulse[f.to], 1-a)
		r := 2 + a*13
		n := int(r*5) + 10
		for k := 0; k < n; k++ {
			ang := float64(k) / float64(n) * 2 * math.Pi
			l.dot(g.nx[f.to]+math.Cos(ang)*r, g.ny[f.to]+math.Sin(ang)*r, c, 0.75*(1-a))
		}
	}

	// Braille dots into cells.
	for i, bits := range l.bits {
		if bits != 0 {
			l.cells[i] = loomCell{r: rune(0x2800 + int(bits)), col: l.col[i], ink: l.ink[i], node: -1}
		}
	}

	// The harnesses: a dot and a quiet label that light up with traffic.
	muted, text := toRGB(th.muted), toRGB(th.text)
	for i, name := range loomHarnesses {
		x, y := int(g.nx[i]/2), int(g.ny[i]/4)
		x, y = max(0, min(w-1, x)), max(0, min(h-1, y))
		hue := brand(float64(i) / float64(loomN-1))
		p := pulse[i]
		dotCol := hue.mix(white, 0.5*p)
		if !th.dark {
			dotCol = hue
		}
		put := func(x int, r rune, c rgb, ink float64) {
			if x >= 0 && x < w {
				l.cells[y*w+x] = loomCell{r: r, col: c, ink: float32(ink), node: int8(i)}
			}
		}
		glyph := '•'
		if p > 0.25 {
			glyph = '●'
		}
		put(x, glyph, dotCol, 0.6+0.4*p)
		lbl := []rune(name)
		lx := x + 2
		if g.nx[i] > g.cx {
			lx = x - 1 - len(lbl)
		}
		lx = max(0, min(w-len(lbl), lx))
		if lx <= x && x < lx+len(lbl) { // a narrow window: keep the dot clear
			lx = x + 2
		}
		for k, r := range lbl {
			put(lx+k, r, muted.mix(text, 0.2+0.6*p).mix(hue, 0.3*p), 0.62+0.38*p)
		}
		// One clear cell around the label, so dots never touch the letters.
		for _, cx := range []int{lx - 1, lx + len(lbl)} {
			if cx >= 0 && cx < w && cx != x && l.cells[y*w+cx].node < 0 {
				l.cells[y*w+cx] = loomCell{r: ' ', node: int8(i)}
			}
		}
	}
}
