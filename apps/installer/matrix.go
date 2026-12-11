package main

import "math"

// ─────────────────────────────────────────────────────────────────────────────
// Matrix rain (a backdrop, and the one Go Live plays by default)
//
// A faithful port of the "Glyph Rain" shader from charm-lab (opus-5-5-high,
// aurora.go drawRain), with only its glyphs swapped for authentic Matrix rain:
// half-width katakana, digits and a few symbols, each one cell wide. Streams
// fall on every other column (x = i*2), each 6 to 24 cells long at 0.15 to 0.60
// rows a frame; a head is bold white, its tail runs hot pink, orchid, indigo
// and fades towards the background, and glyphs mutate as they fall exactly as
// the original does. Behind the streams a dim violet glyph wall shimmers on
// the same columns. Where the original painted its own near-black, this paints
// nothing at all: every colour fades into the terminal's own background.
//
// The original moves each stream with a random generator; here a stream keeps
// its speed and length and takes a fresh seed every pass, so the rain is a
// pure function of the clock like every other backdrop. Arriving on Go Live
// (and r there) a curtain of drops falls in from the top, opening from the
// middle, while the steady rain fades in behind it.
// ─────────────────────────────────────────────────────────────────────────────

// matrixGlyphs are the rain's characters. Each is one cell wide (a test
// checks), so the columns never drift.
var matrixGlyphs = []rune("ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝ0123456789:.\"*+-<>|_")

// The Glyph Rain palette: hot pink, orchid, indigo; and the wall's ink.
var (
	rainPink   = rgb{0xFF, 0x5F, 0xAF}
	rainOrchid = rgb{0xB0, 0x4C, 0xD8}
	rainIndigo = rgb{0x6B, 0x50, 0xFF}
	rainWallA  = rgb{0x07, 0x06, 0x0D}
	rainWallB  = rgb{0x14, 0x0E, 0x22}
	rainWallC  = rgb{0x2A, 0x21, 0x40}
)

// ramp samples a multi-stop gradient at t in [0, 1].
func ramp(t float64, stops ...rgb) rgb {
	t = math.Max(0, math.Min(1, t)) * float64(len(stops)-1)
	i := min(int(t), len(stops)-2)
	return stops[i].mix(stops[i+1], t-float64(i))
}

// valueNoise and fbm are the original's deterministic noise.
func hashNoise(x, y int) float64 {
	h := uint32(x)*374761393 + uint32(y)*668265263
	h = (h ^ (h >> 13)) * 1274126177
	h ^= h >> 16
	return float64(h&0xffffff) / float64(0xffffff)
}

func valueNoise(x, y float64) float64 {
	xi, yi := math.Floor(x), math.Floor(y)
	xf, yf := x-xi, y-yi
	ix, iy := int(xi), int(yi)
	a, b := hashNoise(ix, iy), hashNoise(ix+1, iy)
	c, d := hashNoise(ix, iy+1), hashNoise(ix+1, iy+1)
	u, v := xf*xf*(3-2*xf), yf*yf*(3-2*yf)
	return a + (b-a)*u + (c-a)*v + (a-b-c+d)*u*v
}

func fbm(x, y float64, oct int) float64 {
	s, amp, f, norm := 0.0, 0.5, 1.0, 0.0
	for i := 0; i < oct; i++ {
		s += amp * valueNoise(x*f, y*f)
		norm += amp
		amp *= 0.5
		f *= 2.03
	}
	return s / norm
}

// rainSpeed is the original's frame step with its speed control at rest.
const rainSpeed = 0.4 + 0.5*1.4

// rain draws the Glyph Rain for a moment into the layer's cells. secs is the
// real clock, ambient how much of the steady rain shows (auto fades it in on
// Go Live), party the arrival curtain (on the ribbon clock t), bg the
// terminal's background, and strength how far towards full colour it goes.
func (l *loomLayer) rain(w, h int, secs, t, ambient float64, party loomBurst, bg rgb, dark bool, strength float64) {
	l.reset(w, h)
	if w < 2 || h < 2 {
		return
	}
	white := rgb{0xFF, 0xFF, 0xFF}
	wallInk := rainWallC
	if !dark {
		white, wallInk = rgb{0x2A, 0x12, 0x60}, rgb{0xC8, 0xBE, 0xEA}
	}
	put := func(x, y int, r rune, c rgb, bold bool) {
		if y >= 0 && y < h {
			l.cells[y*w+x] = loomCell{r: r, col: c, ink: 1, node: -1, exact: true, bold: bold}
		}
	}

	// The faint glyph wall, on the same columns as the streams.
	for y := 0; y < h; y++ {
		for x := 0; x+1 < w; x += 2 {
			n := fbm(float64(x)*0.05, float64(y)*0.1+secs*0.1, 2)
			n = math.Round(n*8) / 8 // a few steps of shimmer, so the terminal is sent less
			// The original's wall: a dim violet glyph a small step above its
			// near-black ground. Here the ground is the terminal's own, so the
			// same violet is blended up from it, shimmering with the noise.
			ink := rainWallA.mix(rainWallB, n).mix(wallInk, 0.6).mix(rgb{0x4A, 0x3A, 0x78}, 0.5)
			step := 0.28 + 0.22*n
			if !dark {
				ink, step = wallInk.mix(rgb{0x9A, 0x8C, 0xD8}, n*0.5), 0.35+0.25*n
			}
			put(x, y, matrixGlyphs[(x/2+y*3)%2], bg.mix(ink, step*strength), false)
		}
	}

	stream := func(x int, head float64, length, seed int, fade float64, bright bool) {
		hy := int(math.Floor(head))
		for k := 0; k < length; k++ {
			y := hy - k
			if y < 0 || y >= h {
				continue
			}
			gl := matrixGlyphs[(seed+y*7+int(secs*4)*(k%3))%len(matrixGlyphs)]
			var fg rgb
			if k == 0 {
				fg = white
			} else {
				fg = ramp(float64(k)/float64(length), rainPink, rainOrchid, rainIndigo)
				fg = fg.mix(bg, float64(k)/float64(length)*0.85)
			}
			if bright && k > 0 && k < 3 {
				fg = fg.mix(white, 0.3)
			}
			put(x, y, gl, bg.mix(fg, fade*strength), k == 0)
		}
	}

	H := float64(h)
	for i := 0; ; i++ {
		x := i * 2
		if x+1 >= w {
			break
		}
		hs := hash32(uint32(i)*0x9e3779b9 + 0x7f4a7c15)
		speed := (0.15 + 0.45*float64(hs&0xffff)/65535) * rainSpeed * fps // rows a second
		length := 6 + int((hs>>16)%18)
		gap := 10 * float64((hs>>8)&0xff) / 255
		span := H + float64(length) + gap
		pos := secs*speed + float64((hs>>24)&0xff)/255*2*H
		pass := int(pos / span)
		seed := int(hash32(uint32(i)*0x85ebca6b^uint32(pass)*0xc2b2ae35) % 1000)
		if ambient > 0.01 {
			stream(x, math.Mod(pos, span)-gap, length, seed, ambient, false)
		}
		if party.on {
			// The arrival: one bright drop per column, opening from the middle.
			delay := math.Abs(float64(x)-float64(w)/2) / float64(w) * 0.9
			if age := t - party.t - delay; age >= 0 {
				if head := age * H / 1.6; head-float64(length+6) < H {
					stream(x, head, length+6, seed+7, 1, true)
				}
			}
		}
	}
}
