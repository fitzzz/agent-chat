package main

import (
	"image"
	"image/color"
	"math"
	"math/rand"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/harmonica"
	"github.com/charmbracelet/x/ansi"
)

// Everything that moves in this installer is a Harmonica spring (or, for the
// confetti, a Harmonica projectile) stepped at a steady 60 frames a second.
// The opening pulse in intro.go rides the same frame clock, as a pure function
// of its frame counter.

const fps = 60

var frameDelta = harmonica.FPS(fps)

type frameMsg time.Time

func frameTick() tea.Cmd {
	return tea.Tick(time.Second/fps, func(t time.Time) tea.Msg { return frameMsg(t) })
}

// spring is a tiny convenience wrapper around a harmonica.Spring.
type spring struct {
	pos, vel, target float64
	s                harmonica.Spring
}

// newSpring builds a spring. freq is how fast it moves, damping how much it
// bounces: below 1 overshoots (bouncy), 1 settles as fast as possible.
func newSpring(freq, damping float64) spring {
	return spring{s: harmonica.NewSpring(frameDelta, freq, damping)}
}

func (s *spring) step() { s.pos, s.vel = s.s.Update(s.pos, s.vel, s.target) }

func (s *spring) snap() { s.pos, s.vel = s.target, 0 }

func (s *spring) set(v float64) { s.pos, s.target, s.vel = v, v, 0 }

func (s *spring) settled() bool {
	return math.Abs(s.pos-s.target) < 0.004 && math.Abs(s.vel) < 0.02
}

// ─────────────────────────────────────────────────────────────────────────────
// Sub-cell drawing: eighth blocks let a spring land *between* character cells,
// which is what makes the motion read as smooth instead of steppy.
// ─────────────────────────────────────────────────────────────────────────────

var leftEighths = []string{" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"}

// meter draws a horizontal bar w cells wide filled to v (0..1) with eighth-
// block precision and the brand gradient.
func meter(th theme, w int, v float64) string {
	if w < 1 {
		return ""
	}
	v = math.Max(0, math.Min(1, v))
	eighths := int(math.Round(v * float64(w) * 8))
	var b strings.Builder
	for i := 0; i < w; i++ {
		f := 0.0
		if w > 1 {
			f = float64(i) / float64(w-1)
		}
		n := eighths - i*8
		switch {
		case n >= 8:
			b.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(f)).Render("█"))
		case n <= 0:
			b.WriteString(lipgloss.NewStyle().Foreground(th.line).Render("█"))
		default:
			b.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(f)).Background(th.line).Render(leftEighths[n]))
		}
	}
	return b.String()
}

// pill draws the rainbow switch. On, it reads ━━━● with the track running
// violet to pink to coral and a warm handle at the right. Off, it reads ●━━━
// in the quiet line colour. p is the spring-driven handle position (0..1), so
// the handle slides and the colour pours in as it goes. live=false draws a
// switch that cannot be used.
func pill(th theme, p float64, live bool) string {
	const w = 4
	on := math.Max(0, math.Min(1, p))
	at := int(math.Round(math.Max(-0.2, math.Min(1.2, p)) * float64(w-1)))
	at = max(0, min(w-1, at))
	var b strings.Builder
	for i := 0; i < w; i++ {
		if i == at {
			c := mix(th.faint, th.amber, on)
			if !live {
				c = th.line
			}
			b.WriteString(lipgloss.NewStyle().Foreground(c).Render("●"))
			continue
		}
		c := mix(th.line, th.brandAt(float64(i)/float64(w-1)*0.8), on)
		if !live {
			c = th.line
		}
		b.WriteString(lipgloss.NewStyle().Foreground(c).Render("━"))
	}
	return b.String()
}

// ─────────────────────────────────────────────────────────────────────────────
// Line helpers
// ─────────────────────────────────────────────────────────────────────────────

// padTo pads or trims a styled line to exactly w cells.
func padTo(s string, w int) string {
	sw := ansi.StringWidth(s)
	if sw > w {
		return ansi.Truncate(s, w, "")
	}
	if sw < w {
		return s + strings.Repeat(" ", w-sw)
	}
	return s
}

// shiftLine slides a line horizontally by dx cells inside a w-cell window.
func shiftLine(s string, dx, w int) string {
	switch {
	case dx == 0:
		return padTo(s, w)
	case dx > 0:
		if dx >= w {
			return strings.Repeat(" ", w)
		}
		return padTo(strings.Repeat(" ", dx)+s, w)
	default:
		return padTo(ansi.Cut(padTo(s, w-dx), -dx, w-dx), w)
	}
}

// center places a styled line in the middle of a w-cell row.
func center(s string, w int) string {
	sw := ansi.StringWidth(s)
	if sw >= w {
		return padTo(s, w)
	}
	return padTo(strings.Repeat(" ", (w-sw)/2)+s, w)
}

// clip trims a styled string to w cells with an ellipsis.
func clip(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= w {
		return s
	}
	return ansi.Truncate(s, w, "…")
}

// ─────────────────────────────────────────────────────────────────────────────
// Confetti: Harmonica projectiles under gravity, drawn behind the text and
// behind the boxes, so the page stays readable while it rains.
// ─────────────────────────────────────────────────────────────────────────────

type particle struct {
	p     *harmonica.Projectile
	glyph string
	col   color.Color
	life  int
}

var confettiGlyphs = []string{"▪", "◆", "▴", "✦", "•", "▬", "▾", "✧"}

func (m *model) burst(n int) {
	if m.noMotion || m.width == 0 {
		return
	}
	rng := rand.New(rand.NewSource(int64(m.frame) + 42))
	w, h := float64(m.width), float64(m.height)
	gravity := harmonica.Vector{Y: 26}
	cols := []color.Color{m.th.violet, m.th.pink, m.th.coral, m.th.amber}
	for i := 0; i < n; i++ {
		// two cannons in the bottom corners firing up and inward
		fromLeft := i%2 == 0
		x := 2.0
		vx := 14 + rng.Float64()*46
		if !fromLeft {
			x = w - 3
			vx = -vx
		}
		vy := -(24 + rng.Float64()*30) * math.Min(1.25, math.Max(0.7, h/32))
		pt := harmonica.NewProjectile(frameDelta,
			harmonica.Point{X: x, Y: h - 2},
			harmonica.Vector{X: vx, Y: vy},
			gravity)
		m.confetti = append(m.confetti, particle{
			p:     pt,
			glyph: confettiGlyphs[rng.Intn(len(confettiGlyphs))],
			col:   cols[rng.Intn(len(cols))],
		})
	}
}

func (m *model) stepConfetti() {
	if len(m.confetti) == 0 {
		return
	}
	alive := m.confetti[:0]
	for _, c := range m.confetti {
		pos := c.p.Update()
		c.life++
		if pos.Y < float64(m.height)+1 && c.life < fps*8 {
			alive = append(alive, c)
		}
	}
	m.confetti = alive
}

// behindCard reports whether a screen cell is covered by one of the page's
// boxes. Confetti falls behind those, which keeps them calm and readable.
func (m *model) behindCard(x, y int) bool {
	p := image.Pt(x-m.blockX, y-m.blockY)
	for _, c := range m.cards {
		if p.In(c) {
			return true
		}
	}
	return false
}

// overlayConfetti paints particles only onto blank cells.
func (m *model) overlayConfetti(lines []string) []string {
	if len(m.confetti) == 0 {
		return lines
	}
	type dot struct {
		x     int
		glyph string
	}
	rows := map[int][]dot{}
	for _, c := range m.confetti {
		pos := c.p.Position()
		x, y := int(math.Round(pos.X)), int(math.Round(pos.Y))
		if y < 0 || y >= len(lines) || x < 0 || x >= m.width || m.behindCard(x, y) {
			continue
		}
		rows[y] = append(rows[y], dot{x, lipgloss.NewStyle().Foreground(c.col).Render(c.glyph)})
	}
	for y, dots := range rows {
		line := padTo(lines[y], m.width)
		plain := []rune(ansi.Strip(line))
		if len(plain) != m.width {
			continue // a wide glyph is on this line; leave it untouched
		}
		sort.Slice(dots, func(i, j int) bool { return dots[i].x < dots[j].x })
		var b strings.Builder
		prev := 0
		for _, d := range dots {
			if d.x < prev || plain[d.x] != ' ' {
				continue
			}
			// keep a cell of air around text, so confetti never squeezes
			// between two words or hugs a letter
			if (d.x > 0 && plain[d.x-1] != ' ') || (d.x+1 < len(plain) && plain[d.x+1] != ' ') {
				continue
			}
			b.WriteString(ansi.Cut(line, prev, d.x))
			b.WriteString(d.glyph)
			prev = d.x + 1
		}
		b.WriteString(ansi.Cut(line, prev, m.width))
		lines[y] = b.String()
	}
	return lines
}
