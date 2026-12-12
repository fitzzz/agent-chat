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

// backdropStyle is which picture is behind the page. auto plays the wave on
// Welcome, the singularity on Sign in, the loom on Tools, Safety and Apply,
// and the rain on Go Live.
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
	return [...]string{"Auto (wave, singularity, loom, matrix)", "Violet Wave", "Singularity", "Harness Loom", "Matrix Rain"}[s]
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
	case stepWelcome:
		return styleWave
	case stepSignIn:
		return styleSingularity
	case stepReady:
		return styleMatrix
	}
	return styleLoom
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

type loomBursts struct {
	step, party, flare loomBurst
	active             [loomN]bool    // the harnesses switched on (on Tools), the only ones that relay
	conn               [loomN]uint8   // smooth connection progress per harness, 0..100
	connReady          bool           // true when conn is populated from m.loomConn springs
	wake               [loomN]float64 // when each was last switched on, for its wake-up pulse
	sleep              [loomN]float64 // when each was last switched off, for its power-down pulse
}

// loomIDs are the CLI's ids for the nodes, in the same order.
var loomIDs = [loomN]string{"claude", "codex", "cursor", "gemini", "opencode", "zed", "agy"}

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
	dim   bool // faint/muted styling (dormant harnesses)
	wide  bool // two-cell-wide glyph (the robot mark)
	cont  bool // trailing half of a wide glyph, reserved so nothing overlaps it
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

// loomOrbit is the orbit's shape in cells: its centre and its two radii.
// Harmonica springs carry it from one page's clearing to the next (see
// model.orbitTo), so the orbit, its harnesses and their tendrils breathe to a
// new size instead of snapping.
type loomOrbit struct{ cx, cy, rx, ry float64 }

// loomOrbitFor places the orbit around the page's clearing (around, in band
// cells): about 14 to 22 columns and 6 to 10 rows outside it, capped so on a
// big screen the harnesses frame the page instead of drifting to the corners,
// never inside the clearing and never off the window.
func loomOrbitFor(w, h int, around image.Rectangle) loomOrbit {
	cx, cy := float64(w)/2, float64(h)/2
	rx, ry := math.Min(48, float64(w)/2), math.Min(17, float64(h)/2)
	if !around.Empty() {
		cx, cy = float64(around.Min.X+around.Max.X)/2, float64(around.Min.Y+around.Max.Y)/2
		hw, hh := float64(around.Dx())/2, float64(around.Dy())/2
		rx = math.Max(hw+8, math.Min(48, hw+18))
		ry = math.Max(hh+3, math.Min(17, hh+8))
	}
	rx = math.Min(rx, math.Min(cx, float64(w)-cx)-3)   // the dots stay in the window
	ry = math.Min(ry, math.Min(cy, float64(h)-cy)-3.5) // and clear of the header and key bar, whose text margins would hide a label
	return loomOrbit{cx, cy, rx, ry}
}

// loomLayout places the orbit around a page's clearing at once (no spring).
func loomLayout(w, h int, mo waveMoment, around image.Rectangle) loomGeom {
	return loomLayoutAt(loomOrbitFor(w, h, around), mo)
}

// loomLayoutAt lays the harnesses out on an orbit of shape o, in sub-cell
// dots (two across and four down a cell).
func loomLayoutAt(o loomOrbit, mo waveMoment) loomGeom {
	g := loomGeom{cx: o.cx * 2, cy: o.cy * 4, rx: math.Max(4, o.rx*2), ry: math.Max(4, o.ry*4)}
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
	loomStreams    = 7
	loomTravel     = 1.25 // seconds a scheduled packet takes
	loomRippleLife = 1.0  // seconds a landing ripple lasts
)

// loomFlights lists the packets at time t: the steady schedule plus bursts,
// only ever between harnesses that are switched on. Stream slots hash onto
// fixed harness indices so toggling one harness never teleports unrelated
// comets already in flight.
func loomFlights(t, celebrate float64, b loomBursts, out []loomFlight) []loomFlight {
	out = out[:0]
	var on []int
	for i, a := range b.active {
		if a {
			on = append(on, i)
		}
	}
	if len(on) < 2 {
		return out // nobody to talk to
	}
	rate := 1 + 0.9*celebrate
	for s := 0; s < loomStreams; s++ {
		period := (2.4 + 0.65*float64(s)) / rate
		travel := loomTravel / math.Sqrt(rate)
		off := float64(s) * 0.77
		slot := math.Floor((t + off) / period)
		for k := slot - 1; k <= slot; k++ {
			start := k*period - off
			h := hash32(uint32(int64(k))*0x9e3779b9 ^ uint32(s+1)*0x85ebca6b)
			fi := int(h % loomN)
			ti := (fi + 1 + int((h>>8)%(loomN-1))) % loomN
			if !b.active[fi] || !b.active[ti] {
				continue
			}
			f := loomFlight{from: fi, to: ti, p: (t - start) / travel, hue: float64((h>>16)&0xff) / 255}
			if f.p >= 1 {
				f.age = (t - start - travel)
			}
			if f.p >= 0 && f.age < loomRippleLife {
				out = append(out, f)
			}
		}
	}
	// When exactly two harnesses are active, keep a gentle direct link alive
	// even if most fixed slots hash onto dormant harnesses.
	if len(on) == 2 {
		period := 3.2 / rate
		travel := loomTravel / math.Sqrt(rate)
		slot := math.Floor(t / period)
		for k := slot - 1; k <= slot; k++ {
			start := k * period
			fi, ti := on[0], on[1]
			if int64(k)&1 != 0 {
				fi, ti = on[1], on[0]
			}
			f := loomFlight{from: fi, to: ti, p: (t - start) / travel, hue: float64(int64(k)&3) / 4}
			if f.p >= 1 {
				f.age = t - start - travel
			}
			if f.p >= 0 && f.age < loomRippleLife {
				out = append(out, f)
			}
		}
	}
	burst := func(bt loomBurst, pairs [][2]int, stagger, travel float64) {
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
	n := uint32(len(on))
	if b.step.on {
		src := int(uint32(b.step.src) % n)
		var pairs [][2]int
		for _, d := range []int{1, 2, 4} {
			if d < len(on) {
				pairs = append(pairs, [2]int{on[src], on[(src+d)%len(on)]})
			}
		}
		burst(b.step, pairs, 0.09, 1.0)
	}
	if b.party.on {
		var pairs [][2]int
		for i := range on {
			pairs = append(pairs, [2]int{on[i], on[(i+len(on)/2)%len(on)]}, [2]int{on[i], on[(i+1)%len(on)]})
		}
		burst(b.party, pairs, 0.035, 1.15)
	}
	return out
}

// loomField draws the constellation for a moment into the layer's cells.
// Harnesses that are switched on glow, are joined by the mesh and trade
// packets; the rest sit dormant, a hollow ring and a faint name, with no
// paths and no traffic.
func (l *loomLayer) field(w, h int, mo waveMoment, b loomBursts, th theme, flights *[]loomFlight, orb loomOrbit) {
	l.reset(w, h)
	if w < 4 || h < 4 {
		return
	}
	g := loomLayoutAt(orb, mo)
	violet, orchid, pink, amber := toRGB(th.violet), rgb{0xD9, 0x6B, 0xFF}, toRGB(th.pink), toRGB(th.amber)
	white := toRGB(th.white)
	if !th.dark {
		orchid = rgb{0xA2, 0x3B, 0xD0}
	}
	tail := func(f float64) rgb { return ramp(f, violet, orchid, pink, amber) } // tail end to head

	// Depth: faint nebula dust where slow noise gathers, and dim stars.
	for y := 0; y < h; y++ {
		for x := 0; x < w; x += 2 {
			n := fbm(float64(x)*0.035+mo.t*0.02, float64(y)*0.09, 2)
			if n > 0.6 && cellHash(x, y) > 0.82 {
				hx := cellHash(x+7, y)
				l.dot(float64(2*x)+hx*2, float64(4*y)+cellHash(x, y+3)*4, violet.mix(orchid, hx), 0.06+0.12*(n-0.6)/0.4)
			}
		}
	}
	for i := 0; i < 10+w*h/320; i++ {
		hx := float64(hash32(uint32(i)*0x27d4eb2f)&0xffff) / 65535
		hy := float64(hash32(uint32(i)*0x165667b1)&0xffff) / 65535
		depth := 0.3 + 0.7*float64(hash32(uint32(i)*0x9e3779b9)&0xff)/255
		px := math.Mod(hx*float64(2*w)+mo.t*depth*0.6, float64(2*w))
		tw := 0.5 + 0.5*math.Sin(mo.t*1.3+float64(i))
		l.dot(px, hy*float64(4*h), violet, 0.08+0.14*depth*tw)
	}

	// Smooth per-harness connection progress (0 = dormant, 1 = fully linked).
	var conn [loomN]float64
	sumConn := 0.0
	for i := 0; i < loomN; i++ {
		if b.connReady {
			conn[i] = float64(b.conn[i]) / 100.0
		} else if b.active[i] {
			conn[i] = 1
		}
		sumConn += conn[i]
	}

	// The mesh: continuous per-pair weights so strands extend out like
	// tendrils when a harness connects, retract cleanly when it disconnects,
	// and bypass arcs fade smoothly in or out with zero single-frame popping.
	mesh := 0.34 + 0.2*mo.celebrate
	arcSeg := func(i, j int, t0, t1, ink float64, step int, glow bool, tipAt float64, tipCol rgb) {
		if ink < 0.015 || t1 <= t0 {
			return
		}
		n := max(1, int(math.Hypot(g.nx[j]-g.nx[i], g.ny[j]-g.ny[i]))*2)
		k0 := max(0, int(math.Floor(t0*float64(n))))
		k1 := min(n, int(math.Ceil(t1*float64(n))))
		for k := k0; k <= k1; k += step {
			t := float64(k) / float64(n)
			x, y := g.curve(i, j, t)
			c := violet.mix(orchid, 0.5+0.5*math.Sin(t*math.Pi*2+mo.t*0.8))
			l.dot(x, y, c, ink)
			if glow {
				x2, y2 := g.curve(i, j, math.Min(1, t+0.004))
				nx, ny := -(y2 - y), x2-x
				if d := math.Hypot(nx, ny); d > 0 {
					l.dot(x+nx/d*1.2, y+ny/d*1.2, c, ink*0.4)
				}
			}
		}
		if tipAt >= 0 && tipAt <= 1 {
			tx, ty := g.curve(i, j, tipAt)
			for _, d := range [][2]float64{{0, 0}, {1, 0}, {0, 1}, {-1, 0}, {0, -1}} {
				l.dot(tx+d[0], ty+d[1], tipCol, math.Min(1, ink*1.9))
			}
		}
	}
	betweenFree := func(i, j int) float64 {
		p := 1.0
		for k := (i + 1) % loomN; k != j; k = (k + 1) % loomN {
			p *= 1 - conn[k]
		}
		return p
	}
	for i := 0; i < loomN; i++ {
		if conn[i] < 0.02 {
			continue
		}
		for d := 1; d < loomN; d++ {
			j := (i + d) % loomN
			if conn[j] < 0.02 {
				continue
			}
			bf := betweenFree(i, j)
			if bf < 0.02 {
				continue
			}
			// Avoid doubling a lone 2-node pair when both directions are unobstructed.
			if j < i && bf > 0.98 && betweenFree(j, i) > 0.98 {
				continue
			}
			ci, cj := conn[i], conn[j]
			switch {
			case ci >= 0.98 && cj >= 0.98:
				arcSeg(i, j, 0, 1, mesh*bf, 1, true, -1, rgb{})
			case ci < 0.98 && cj >= 0.98:
				// Strand extends from j toward i on connect, or retracts away from i on disconnect.
				reach := smooth(0, 1, ci)
				tipCol := orchid.mix(pink, reach)
				if b.active[i] {
					tipCol = amber.mix(white, 0.35)
				}
				arcSeg(i, j, 1-reach, 1, mesh*bf*(0.35+0.65*reach), 1, true, 1-reach, tipCol)
			case cj < 0.98 && ci >= 0.98:
				reach := smooth(0, 1, cj)
				tipCol := orchid.mix(pink, reach)
				if b.active[j] {
					tipCol = amber.mix(white, 0.35)
				}
				arcSeg(i, j, 0, reach, mesh*bf*(0.35+0.65*reach), 1, true, reach, tipCol)
			default:
				arcSeg(i, j, 0, 1, mesh*bf*ci*cj, 1, true, -1, rgb{})
			}
		}
	}
	if chordGate := smooth(3.0, 3.8, sumConn); chordGate > 0.02 {
		for i := 0; i < loomN; i++ {
			if conn[i] < 0.05 {
				continue
			}
			for d := 2; d <= loomN-2; d++ {
				j := (i + d) % loomN
				if conn[j] < 0.05 {
					continue
				}
				wChord := 0.0
				for m := (i + 1) % loomN; m != j; m = (m + 1) % loomN {
					if conn[m] < 0.02 {
						continue
					}
					rest := 1.0
					for k := (i + 1) % loomN; k != j; k = (k + 1) % loomN {
						if k != m {
							rest *= 1 - conn[k]
						}
					}
					wChord += conn[i] * conn[m] * conn[j] * rest
				}
				if wChord > 0.03 {
					arcSeg(i, j, 0, 1, mesh*0.45*wChord*chordGate, 4, false, -1, rgb{})
				}
			}
		}
	}

	// Packets: comets in flight with a tapering tail through the gradient,
	// and layered ripples where they land.
	pulse := [loomN]float64{}
	*flights = loomFlights(mo.t, mo.celebrate, b, *flights)
	ring := func(cx, cy, r, ink float64, c rgb) {
		n := int(r*5) + 12
		for k := 0; k < n; k++ {
			a := float64(k) / float64(n) * 2 * math.Pi
			l.dot(cx+math.Cos(a)*r, cy+math.Sin(a)*r, c, ink)
		}
	}
	for _, f := range *flights {
		hue := math.Mod(f.hue+0.08*mo.t*mo.celebrate, 1)
		scale := math.Min(conn[f.from], conn[f.to])
		if scale < 0.08 {
			continue
		}
		if f.p < 1 {
			pulse[f.from] = math.Max(pulse[f.from], (1-f.p*3)*scale)
			for k := 0; k < 28; k++ {
				tt := f.p - float64(k)*0.009
				if tt < 0 {
					break
				}
				x, y := g.curve(f.from, f.to, tt)
				fade := 1 - float64(k)/28
				col := tail(fade*(0.6+0.4*hue) + 0.4*(1-fade)*hue)
				if th.dark {
					col = col.mix(white, 0.5*fade*fade*fade)
				}
				l.dot(x, y, col, math.Pow(fade, 1.1)*scale)
				if k < 3 { // a bright head
					for _, d := range [][2]float64{{1, 0}, {0, 1}, {1, 1}, {-1, 0}, {0, -1}} {
						l.dot(x+d[0], y+d[1], col, (1-float64(k)*0.25)*scale)
					}
				}
			}
			continue
		}
		a := f.age / loomRippleLife
		pulse[f.to] = math.Max(pulse[f.to], (1-a)*scale)
		c := tail(0.5 + 0.5*hue)
		for k, lag := range [3]float64{0, 0.18, 0.36} {
			if aa := a - lag; aa > 0 {
				ring(g.nx[f.to], g.ny[f.to], 2+aa*14, 0.8*(1-aa)*(1-0.25*float64(k))*scale, c)
			}
		}
	}

	// Wake-up pulses: a harness just switched on rings outward in amber/pink.
	for i := range b.wake {
		if age := mo.t - b.wake[i]; b.active[i] && b.wake[i] != 0 && age >= 0 && age < 1.2 {
			pulse[i] = math.Max(pulse[i], 1-age/1.2)
			for k, lag := range [2]float64{0, 0.25} {
				if aa := (age - lag) / 1.2; aa > 0 {
					ring(g.nx[i], g.ny[i], 2+aa*18, 0.9*(1-aa)*(1-0.3*float64(k)), amber.mix(pink, aa))
				}
			}
		}
	}

	// Power-down pulses: a harness just switched off pulls an inward ring as
	// its strands retract.
	for i := range b.sleep {
		if age := mo.t - b.sleep[i]; !b.active[i] && b.sleep[i] != 0 && age >= 0 && age < 0.7 {
			aa := age / 0.7
			for k, lag := range [2]float64{0, 0.2} {
				if u := aa - lag; u > 0 && u < 1 {
					r := 16*(1-u) + 2
					ring(g.nx[i], g.ny[i], r, 0.65*(1-u)*(1-0.3*float64(k)), orchid.mix(violet, u))
				}
			}
		}
	}

	// A soft halo round every connected harness, scaling smoothly with conn[i].
	for i := 0; i < loomN; i++ {
		if conn[i] < 0.04 {
			continue
		}
		hr := 2.6 + 0.8*conn[i] + 0.6*conn[i]*math.Sin(mo.t*2+float64(i)) + 2*pulse[i]
		ring(g.nx[i], g.ny[i], hr, conn[i]*(0.22+0.4*pulse[i]), tail(float64(i)/float64(loomN-1)))
	}

	// Braille dots into cells.
	for i, bits := range l.bits {
		if bits != 0 {
			l.cells[i] = loomCell{r: rune(0x2800 + int(bits)), col: l.col[i], ink: l.ink[i], node: -1}
		}
	}

	// The harnesses: each node wears the two-cell robot mark and its name,
	// smoothly brightening on connect and dimming when dormant.
	muted, text := toRGB(th.muted), toRGB(th.text)
	for i, name := range loomHarnesses {
		x := max(0, min(w-2, int(math.Round(g.nx[i]/2))-1))
		y := max(0, min(h-1, int(g.ny[i]/4)))
		hue := tail(float64(i) / float64(loomN-1))
		p := pulse[i]
		ci := conn[i]
		dormant := ci < 0.5
		put := func(cx int, r rune, c rgb, ink float64, dim bool) {
			if cx >= 0 && cx < w {
				l.cells[y*w+cx] = loomCell{r: r, col: c, ink: float32(ink), node: int8(i), dim: dim}
			}
		}
		lbl := []rune(name)
		lx := x + 3 // robot sits in [x, x+1], one clear gap at x+2
		if g.nx[i] > g.cx {
			lx = x - 1 - len(lbl)
		}
		lx = max(0, min(w-len(lbl), lx))
		if lx <= x+1 && x < lx+len(lbl) { // narrow window: keep the robot clear
			if x+3+len(lbl) <= w {
				lx = x + 3
			} else if x-1-len(lbl) >= 0 {
				lx = x - 1 - len(lbl)
			}
		}
		robotCol := muted.mix(hue.mix(white, 0.35+0.5*p), ci)
		if !th.dark {
			robotCol = muted.mix(hue, ci)
		}
		robotInk := 0.45 + (0.45+0.1*p)*ci
		l.cells[y*w+x] = loomCell{r: '🤖', col: robotCol, ink: float32(robotInk), node: int8(i), dim: dormant, wide: true}
		l.cells[y*w+x+1] = loomCell{r: ' ', col: robotCol, ink: 0, node: int8(i), cont: true}

		litLabel := muted.mix(text, 0.55+0.45*p).mix(hue, 0.25*p)
		labelCol := muted.mix(litLabel, ci)
		labelInk := 0.34 + (0.46+0.2*p)*ci
		for k, r := range lbl {
			put(lx+k, r, labelCol, labelInk, dormant)
		}
		// One clear cell around the label and robot, so dots never touch them.
		for _, cx := range []int{lx - 1, lx + len(lbl), x - 1, x + 2} {
			if cx >= 0 && cx < w && cx != x && cx != x+1 && l.cells[y*w+cx].node < 0 {
				l.cells[y*w+cx] = loomCell{r: ' ', node: int8(i)}
			}
		}
	}
}
