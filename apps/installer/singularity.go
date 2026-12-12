package main

import (
	"image"
	"math"
)

// ─────────────────────────────────────────────────────────────────────────────
// The singularity (a backdrop, and the one Sign in plays by default)
//
// A faithful port of the black hole shader from charm-lab's Singularity
// Sign-in (fable-5-2-medium, singularity.go): a circular event-horizon
// shadow; a tilted accretion disk that passes in front of the shadow's lower
// half, with a logarithmic spiral swirl, its texture and Doppler beaming on
// the approaching side; a blazing lensed photon ring hugging the shadow; the
// " .·:;+*x%#@" ramp in the hot palette (deep purple, violet, pink, orange,
// yellow, white); and a faint twinkling starfield. When sign-in finishes, the
// ring flashes and a burst of motes flies outward.
//
// Two things change to live behind this installer. Where the original
// painted black, this paints nothing: the shadow is the terminal's own
// background and every glow is blended from it. And the hole sits in the open
// space above the page (scaled to fit there), so the shadow, the ring and the
// disk crossing in front are all in view rather than behind the Sign in card.
// ─────────────────────────────────────────────────────────────────────────────

var singRamp = []rune(" .·:;+*x%#@")

// The hot palette, rim to core.
var singHot = []rgb{{0x1A, 0x0B, 0x33}, {0x6D, 0x3D, 0xF5}, {0xFF, 0x4F, 0xA3}, {0xFF, 0x9A, 0x56}, {0xF7, 0xF3, 0x6B}, {0xFF, 0xFF, 0xFF}}

// singGeo places the hole in band cells: its centre and radius (in columns).
type singGeo struct{ cx, cy, r float64 }

// singPlace puts the hole in the open space above the page block (the
// clearing, in screen cells), as large as the original would make it but no
// larger than that space allows. With no room above, it sits where the
// original puts it, a little above the middle.
func singPlace(w, rows, top int, knock image.Rectangle) singGeo {
	base := math.Min(float64(w)/2, float64(rows)) * 0.23
	g := singGeo{cx: float64(w) / 2, cy: math.Round(float64(rows) * 0.36), r: base}
	if knock.Empty() {
		return g
	}
	// Header text and rule sit at rows 0..top-1 and cast a 2-row feathered
	// halo (rows top and top+1); the page clearing begins at knock.Min.Y and
	// casts a ~1.5-row halo above it. Fit the full upper photon ring
	// (rs <= 1.65 -> 0.825*R rows above cy) and lower disk (~0.90*R rows
	// below cy) cleanly inside that unclipped band.
	yMin := float64(top) + 2.0
	yMax := float64(knock.Min.Y) - 1.5
	clear := yMax - yMin
	if fit := clear / 1.72; clear >= 5.5 && fit >= 3 {
		g.r = math.Min(base, fit)
		g.cy = yMin + clear*0.48
	}
	return g
}

// singAnchor is the black hole's one fixed place for a window: where
// singPlace puts it above the Sign in page, whose height never changes
// (signInRows). Every page, phase and dissolve draws the hole here, so it
// never resizes or shifts: not between choosing, connecting and signed in,
// and not while it fades away as Tools arrives.
func singAnchor(w, h int) singGeo {
	bodyH := h - 4
	rows := min(signInRows, max(0, bodyH))
	top := 2 + signInTop(bodyH, rows) - backdropPadY // the Sign in clearing's top edge, as clearing() draws it
	return singPlace(w, h, 2, image.Rect(0, top, w, top+rows+2*backdropPadY))
}

// singularity draws the black hole for a moment into the layer's cells. t is
// the ribbon clock, flare the last sign-in burst on it.
func (l *loomLayer) singularity(w, h int, mo waveMoment, flare loomBurst, g singGeo, bg rgb, dark bool, strength float64) {
	l.reset(w, h)
	if w < 4 || h < 4 || g.r <= 0 {
		return
	}
	cx, cy, R := g.cx, g.cy, g.r
	t := mo.t
	// The original multiplies its clock by the spin spring; here the swirl
	// phase is integrated from it, so winding up speeds the disk smoothly.
	phase, spin := mo.spin, 1.0
	flash, age := math.Min(1, mo.flash), -1.0
	if flare.on {
		age = t - flare.t
	}
	star := rgb{0xEC, 0xEA, 0xF6}
	if !dark {
		star = rgb{0x40, 0x30, 0x70}
	}
	n := float64(len(singRamp) - 1)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			dx, dy := float64(x)-cx, (float64(y)-cy)*2
			rs := math.Hypot(dx, dy) / R
			ey := dy * 2.6
			rd := math.Hypot(dx, ey) / R
			b := 0.0
			front := dy > 0
			inDisk := rd > 1.35 && rd < 9 && (rs > 1 || front) // past rd 9 the disk is below the ramp
			inRing := rs >= 0.97 && rs < 1.7 && !(front && rd > 1.35)
			ang := 0.0
			if inDisk || inRing {
				ang = math.Atan2(ey, dx)
			}
			if inDisk {
				fall := 1.9 * math.Exp(-(rd-1.35)/1.7)
				sw := ang + phase*spin*2.2/math.Sqrt(rd) + math.Log(rd)*3
				tex := 0.55 + 0.30*math.Sin(sw*3) + 0.15*math.Sin(sw*7+rd*5)
				// Doppler beaming: the approaching side burns brighter.
				b = fall * tex * (1 + 0.3*math.Cos(ang))
				b *= math.Max(0, math.Min(1, (rd-1.35)*4))
			}
			// The lensed photon ring hugging the shadow.
			if inRing {
				ring := 1.25 * math.Exp(-(rs-0.97)*5) * (0.75 + 0.25*math.Sin(ang*5-phase*3) + flash)
				b = math.Max(b, ring)
			}
			i := y*w + x
			switch {
			case b > 0.03:
				b = math.Floor(math.Max(0, math.Min(1, b))*n) / n
				col := ramp(b, singHot...)
				l.cells[i] = loomCell{
					r: singRamp[int(b*n)], col: bg.mix(col, strength), bg: bg.mix(col, (0.16+0.1*flash)*strength),
					ink: 1, node: -1, exact: true, hasBg: true,
				}
			case rs > 1.1:
				if hv := hashNoise(x, y); hv > 0.972 {
					tw := 0.15 + 0.35*(0.5+0.5*math.Sin(t*(1+hv*2)+hv*80))
					l.cells[i] = loomCell{r: '·', col: bg.mix(star, tw*strength), ink: 1, node: -1, exact: true}
				}
			}
		}
	}
	// Motes spiralling in, faster as the hole spins up.
	for _, p := range mo.motes {
		x, y := cx+p.r*R*math.Cos(p.a), cy+p.r*R*math.Sin(p.a)/5.2
		if math.Sin(p.a) < 0 && math.Hypot(x-cx, (y-cy)*2) < R {
			continue // behind the hole
		}
		xi, yi := int(x), int(y)
		if xi < 0 || xi >= w || yi < 0 || yi >= h {
			continue
		}
		ch := '*'
		if p.r > 3 {
			ch = '·'
		}
		l.cells[yi*w+xi] = loomCell{r: ch, col: bg.mix(p.col, strength), ink: 1, node: -1, exact: true}
	}
	// The welcome burst: motes flying outward from the ring.
	if age >= 0 {
		for k := 0; k < 140; k++ {
			hk := hash32(uint32(k)*0x9e3779b9 + 0x2545f491)
			r0 := 1 + 2*float64(hk&0xff)/255
			a := 2*math.Pi*float64((hk>>8)&0xffff)/65535 + age*0.8
			r := (r0+3.125)*math.Exp(0.8*age) - 3.125 // dr/dt = 2.5 + 0.8 r
			if r >= 12 {
				continue
			}
			x, y := int(cx+r*R*math.Cos(a)), int(cy+r*R*math.Sin(a)/5.2)
			if x < 0 || x >= w || y < 0 || y >= h {
				continue
			}
			ch := '*'
			if r > 3 {
				ch = '·'
			}
			col := ramp(float64(hk>>24)/255, singHot[4], singHot[2], rgb{0x22, 0xE3, 0xD3})
			l.cells[y*w+x] = loomCell{r: ch, col: bg.mix(col, strength), ink: 1, node: -1, exact: true}
		}
	}
}

// vmote is a mote spiralling into the hole: its radius (in hole radii),
// angle and colour.
type vmote struct {
	r, a float64
	col  rgb
}

// flareWave greets a fresh sign-in, the original's "singularity" moment: the
// spin winds up to full, the ring flashes, motes burst outward and more are
// pulled in.
func (m *model) flareWave() {
	if m.noMotion || m.backdrop == backdropOff {
		return
	}
	m.bursts.flare = loomBurst{t: m.wavePhase, on: true}
	m.swell.vel += 2.4
	m.flash = 1
	m.holeSpin.target, m.spinHot = 5, 3*fps
	for i := 0; i < 26; i++ {
		m.spawnMote(uint32(m.frame*31 + i))
	}
}

// spawnMote drops a mote in at the edge of the disk.
func (m *model) spawnMote(seed uint32) {
	h := hash32(seed*0x9e3779b9 + 0x7f4a7c15)
	m.inMotes = append(m.inMotes, vmote{
		r:   5 + 3*float64(h&0xff)/255,
		a:   2 * math.Pi * float64((h>>8)&0xffff) / 65535,
		col: ramp(float64(h>>24)/255, rgb{0x22, 0xE3, 0xD3}, rgb{0xEC, 0xEA, 0xF6}, rgb{0xF7, 0xF3, 0x6B}),
	})
}

// advanceSingularity moves the spin, the flash and the motes one frame, as
// the original does: calm before sign-in, winding up while the browser does
// its part, the full spin once signed in, then settling to a lively turn.
func (m *model) advanceSingularity() {
	const dt = 1.0 / fps
	target := 1.0
	switch {
	case m.step != stepSignIn:
	case m.signPhase == signConnecting || m.signPhase == signLoading:
		m.spinUp++
		target = 1.8 + 1.2*smooth(0, 8*fps, float64(m.spinUp))
	case m.signPhase == signDone && m.spinHot > 0:
		m.spinHot--
		target = 5
	case m.signPhase == signDone:
		target = 2.4
	}
	if m.signPhase != signConnecting && m.signPhase != signLoading {
		m.spinUp = 0
	}
	m.holeSpin.target = target
	m.flash = math.Max(0, m.flash-dt*1.5)
	if m.step == stepSignIn && m.activeStyle() == styleSingularity && m.holeSpin.pos > 1.4 &&
		float64(hash32(uint32(m.frame)*0x85ebca6b)&0xff)/255 < (m.holeSpin.pos-1)*0.06 {
		m.spawnMote(uint32(m.frame))
	}
	live := m.inMotes[:0]
	for _, p := range m.inMotes {
		p.a += dt * m.holeSpin.pos * 3 / math.Max(0.6, p.r)
		p.r -= dt * (0.5 + 1.6/math.Max(0.5, p.r))
		if p.r < 1 {
			m.flash = math.Min(1, m.flash+0.12)
			continue
		}
		live = append(live, p)
	}
	if len(live) > 400 {
		live = live[len(live)-400:]
	}
	m.inMotes = live
}
