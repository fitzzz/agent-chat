package main

import (
	"bytes"
	_ "embed"
	"image"
	"image/color"
	"image/png"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// The backdrop (prototype)
//
// Behind every page, Hokusai's Great Wave off Kanagawa is drawn in quiet ASCII
// ink, the way the Lip Gloss layout example sets its dialog on a field of dim
// characters. The page itself sits in a clean, padded clearing, and the header
// and the key bar stay clear, so the art never competes with the text.
//
// The picture is not a fixed block of text. greatwave.png is a small grey ink
// map (white is ink, 240 x 240), sculpted offline from the public domain
// print: the halftone is blurred into tone, levelled so the sky and the hollow
// fall to bare paper, traced with its own edges, and given two hand-traced
// strokes (the long back of the wave rising over to the curl, and the inner
// face of the hollow), and Mount Fuji gets a clean snowcap, an inked outline
// and a band of sky so it survives at terminal size. It is embedded in the
// binary: nothing is read from disk or fetched.
// For each window size and theme the map is resampled once, with the cell's
// 2:1 shape taken into account, cropped towards the crest and Fuji, contrast
// stretched over what is actually visible, and sharpened at cell scale. Every
// frame after that only reads the cache.
//
// b cycles the strength (subtle, medium, off) so the trade between readability
// and visibility can be judged live.
// ─────────────────────────────────────────────────────────────────────────────

//go:embed greatwave.png
var greatWavePNG []byte

// inkMap is a decoded ink map: 0 is bare paper, 1 is full ink.
type inkMap struct {
	w, h int
	px   []float64
}

var greatWave = sync.OnceValue(func() inkMap {
	img, err := png.Decode(bytes.NewReader(greatWavePNG))
	if err != nil {
		return inkMap{}
	}
	b := img.Bounds()
	im := inkMap{w: b.Dx(), h: b.Dy(), px: make([]float64, b.Dx()*b.Dy())}
	for y := 0; y < im.h; y++ {
		for x := 0; x < im.w; x++ {
			g := color.GrayModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)).(color.Gray)
			im.px[y*im.w+x] = float64(g.Y) / 255
		}
	}
	return im
})

// at samples the map bilinearly at a point in pixel units.
func (im inkMap) at(x, y float64) float64 {
	x = math.Max(0, math.Min(float64(im.w-1), x-0.5))
	y = math.Max(0, math.Min(float64(im.h-1), y-0.5))
	x0, y0 := int(x), int(y)
	x1, y1 := min(im.w-1, x0+1), min(im.h-1, y0+1)
	fx, fy := x-float64(x0), y-float64(y0)
	top := im.px[y0*im.w+x0]*(1-fx) + im.px[y0*im.w+x1]*fx
	bot := im.px[y1*im.w+x0]*(1-fx) + im.px[y1*im.w+x1]*fx
	return top*(1-fy) + bot*fy
}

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
	cellAspect   = 2.0  // a terminal cell is about twice as tall as it is wide
	waveStretch  = 1.25 // how far the art may squash before it is cropped instead
	waveFocusX   = 0.40 // a tall window keeps the crest and the hollow
	waveFocusY   = 0.42 // a wide window keeps the crest's lip down to Fuji
	waveBlank    = 0.16 // below this much ink a cell is left empty
	waveSharpen  = 0.75 // unsharp amount at cell scale
	backdropPadX = 4    // the clearing around a page, in cells
	backdropPadY = 1
	backdropTone = 7 // shades of ink, so runs of cells share one colour
)

// waveRamp runs from a trace of ink to the densest cell.
const waveRamp = ".:-=+*#%@"

type bcell struct {
	ch   byte
	tone uint8 // 0 is empty
}

// backdrop is the resampled picture for one window, theme and strength.
type backdrop struct {
	w, rows int
	level   backdropLevel
	bg, ink rgb
	cells   []bcell // rows*w
	tones   [backdropTone + 1]rgb
	blank   []bool
	pen     pen
}

// backdropInk is the colour the picture is drawn in: Hokusai's Prussian blue,
// lifted for a dark terminal.
func backdropInk(dark bool) rgb {
	if dark {
		return rgb{0x9C, 0xB4, 0xE0}
	}
	return rgb{0x1F, 0x3A, 0x6B}
}

// backdropReach is how far from the background the faintest and the densest
// ink go, for each strength.
func backdropReach(l backdropLevel, dark bool) (lo, hi float64) {
	switch {
	case l == backdropMedium && dark:
		return 0.12, 0.46
	case l == backdropMedium:
		return 0.10, 0.40
	case dark:
		return 0.06, 0.20
	default:
		return 0.05, 0.18
	}
}

// fit resamples the picture for a window. It runs once per size, theme and
// strength; every frame after that only reads it.
func (bd *backdrop) fit(w, rows int, level backdropLevel, bg rgb, dark bool) {
	ink := backdropInk(dark)
	if bd.w == w && bd.rows == rows && bd.level == level && bd.bg == bg && bd.ink == ink && bd.cells != nil {
		return
	}
	bd.w, bd.rows, bd.level, bd.bg, bd.ink = w, rows, level, bg, ink
	bd.cells = make([]bcell, w*rows)
	bd.blank = make([]bool, w)
	lo, hi := backdropReach(level, dark)
	for i := 1; i <= backdropTone; i++ {
		f := float64(i-1) / float64(backdropTone-1)
		bd.tones[i] = bg.mix(ink, lo+(hi-lo)*f)
	}
	im := greatWave()
	if im.w == 0 || w < 1 || rows < 1 || level == backdropOff {
		return
	}
	v := waveSample(im, w, rows)
	waveEnhance(v, w, rows)
	for i, c := range v {
		bd.cells[i] = waveCell(c)
	}
	// A lone speck of ink in open sky reads as noise, not as the picture.
	for y := 0; y < rows; y++ {
		for x := 0; x < w; x++ {
			if bd.cells[y*w+x].tone == 0 || v[y*w+x] > 0.5 {
				continue
			}
			alone := true
			for dy := -1; dy <= 1 && alone; dy++ {
				for dx := -1; dx <= 1; dx++ {
					xx, yy := x+dx, y+dy
					if (dx != 0 || dy != 0) && xx >= 0 && xx < w && yy >= 0 && yy < rows && v[yy*w+xx] >= waveBlank {
						alone = false
						break
					}
				}
			}
			if alone {
				bd.cells[y*w+x] = bcell{}
			}
		}
	}
}

// waveSample reads the map into a w by rows grid of cells, cropping towards
// the focus only as much as the window's shape needs.
func waveSample(im inkMap, w, rows int) []float64 {
	sw, sh := float64(im.w), float64(im.h)
	aspect := float64(w) / (float64(rows) * cellAspect)
	vw, vh := sw, sh
	if aspect > sw/sh {
		vh = math.Min(sh, sw/aspect*waveStretch)
	} else {
		vw = math.Min(sw, sh*aspect*waveStretch)
	}
	x0 := math.Max(0, math.Min(sw-vw, waveFocusX*sw-vw/2))
	y0 := math.Max(0, math.Min(sh-vh, waveFocusY*sh-vh/2))
	cw, ch := vw/float64(w), vh/float64(rows)

	// A few samples per cell: enough to average a big cell, and harmless
	// when a cell is smaller than a pixel of the map.
	const k = 3
	v := make([]float64, w*rows)
	for y := 0; y < rows; y++ {
		for x := 0; x < w; x++ {
			s := 0.0
			for j := 0; j < k; j++ {
				for i := 0; i < k; i++ {
					s += im.at(x0+(float64(x)+(float64(i)+0.5)/k)*cw, y0+(float64(y)+(float64(j)+0.5)/k)*ch)
				}
			}
			v[y*w+x] = s / (k * k)
		}
	}
	return v
}

// waveEnhance stretches the contrast over what is visible and sharpens it at
// cell scale, so the crest's claws and the trough lines stay distinct.
func waveEnhance(v []float64, w, rows int) {
	sorted := append([]float64(nil), v...)
	sort.Float64s(sorted)
	pct := func(p float64) float64 { return sorted[min(len(sorted)-1, int(p*float64(len(sorted))))] }
	lo, hi := pct(0.05), pct(0.985)
	if hi-lo < 0.05 {
		hi = lo + 0.05
	}
	for i := range v {
		v[i] = math.Max(0, math.Min(1, (v[i]-lo)/(hi-lo)))
	}
	blur := make([]float64, len(v))
	for y := 0; y < rows; y++ {
		for x := 0; x < w; x++ {
			s, n := 0.0, 0.0
			for dy := -1; dy <= 1; dy++ {
				for dx := -1; dx <= 1; dx++ {
					xx, yy := x+dx, y+dy
					if xx >= 0 && xx < w && yy >= 0 && yy < rows {
						s += v[yy*w+xx]
						n++
					}
				}
			}
			blur[y*w+x] = s / n
		}
	}
	for i := range v {
		v[i] = math.Max(0, math.Min(1, v[i]+waveSharpen*(v[i]-blur[i])))
	}
}

// waveCell picks one cell's glyph and shade from its ink.
func waveCell(c float64) bcell {
	if c < waveBlank {
		return bcell{}
	}
	f := (c - waveBlank) / (1 - waveBlank)
	return bcell{
		ch:   waveRamp[min(len(waveRamp)-1, int(f*float64(len(waveRamp))))],
		tone: uint8(1 + math.Round(f*float64(backdropTone-1))),
	}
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
	bg := m.bgColor()
	m.bd.fit(m.width, rows, m.backdrop, bg, m.th.dark)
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
