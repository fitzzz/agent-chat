package main

import (
	"fmt"
	"image/color"
	"math"
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// block is one step's page: a stack of lines and the width they share. The
// frame centres it, both ways, between the header and the key bar.
type block struct {
	lines []string
	w     int
	// slideBy rows push the block's lines from slideFrom on down the window
	// (clipped above the key bar), for a part of the page sliding into place.
	slideFrom, slideBy int
}

// View composes the same three regions on every step: header and step tabs,
// the centred page, and the key bar. Confetti is layered on last. The one
// exception is the opening pulse, which takes the whole window, edge to edge.
func (m *model) View() tea.View {
	var v tea.View
	v.AltScreen = true
	if m.updateReview {
		v.WindowTitle = brandName + " Update"
	} else {
		v.WindowTitle = brandName + " Setup"
	}
	if m.width == 0 || m.height == 0 {
		return v
	}
	if m.width < minWidth || m.height < minHeight {
		v.SetContent(m.viewTooSmall())
		return v
	}
	if m.introShowing() {
		v.SetContent(strings.Join(m.introLines(), "\n"))
		return v
	}
	v.SetContent(strings.Join(m.frameLines(), "\n"))
	if m.step == stepApply && m.apply.phase == applyRunning {
		pct := int(math.Max(0, math.Min(1, m.progress.pos)) * 100)
		v.ProgressBar = tea.NewProgressBar(tea.ProgressBarDefault, pct)
	}
	// Keep MouseMode off on every step (including Ready) so native terminal
	// mouse drag-to-highlight and manual copy always work.
	return v
}

func (m *model) frameLines() []string {
	cw, mx := m.column()
	bodyH := m.height - 4

	m.cards = nil
	page := m.viewPage(cw, bodyH)
	if len(page.lines) > bodyH {
		page.lines = page.lines[:bodyH]
	}
	w := max(1, min(page.w, cw))
	left := mx + (cw-w)/2
	top := (bodyH - len(page.lines)) / 2
	if m.step == stepSignIn {
		top = signInTop(bodyH, len(page.lines))
	}
	m.blockX, m.blockY = left, 2+top

	pad := strings.Repeat(" ", left)
	blank := strings.Repeat(" ", m.width)
	lines := make([]string, 0, m.height)
	for _, l := range m.viewHeader(cw) {
		lines = append(lines, padTo(strings.Repeat(" ", mx)+l, m.width))
	}
	body := make([]string, bodyH)
	for i := range body {
		body[i] = blank
	}
	for i, l := range page.lines {
		r := top + i
		if page.slideBy > 0 && i >= page.slideFrom {
			r += page.slideBy
		}
		if r < bodyH {
			body[r] = padTo(pad+padTo(l, w), m.width)
		}
	}
	lines = append(lines, body...)
	for _, l := range m.viewFooter(cw) {
		lines = append(lines, padTo(strings.Repeat(" ", mx)+l, m.width))
	}
	m.knock = clearing(page.lines, left, 2+top)
	return m.paintBackdrop(lines, m.knock)
}

// signInTop is where the Sign in page starts in the body. When vertical room
// allows it sits lower, so the full Singularity (upper photon ring, event
// horizon, and front disk) fits cleanly below the header halo instead of
// clipping into row 2. The black hole is anchored to this same layout
// (singAnchor), so the two can never disagree.
func signInTop(bodyH, rows int) int {
	if bodyH > rows+6 {
		return min(bodyH-rows-3, (bodyH-rows)*3/4)
	}
	return (bodyH - rows) / 2
}

func (m *model) viewTooSmall() string {
	th := m.th
	msg := lipgloss.JoinVertical(lipgloss.Center,
		th.gradientText(brandName, true),
		"",
		th.body.Render("This window is a little small."),
		th.mute.Render("Make it at least 60 × 18 to continue."),
	)
	return lipgloss.Place(m.width, m.height, lipgloss.Center, lipgloss.Center, msg)
}

// ─────────────────────────────────────────────────────────────────────────────
// Header: brand + step tabs with a spring-driven underline that glides and
// stretches from one step to the next.
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) viewHeader(cw int) []string {
	th := m.th
	brand := m.brandLabel()

	tabs, xs, _, ok := m.tabGeometry()
	activeIdx := m.activeTabIndex(tabs)
	var line1 string
	if ok {
		var b strings.Builder
		b.WriteString(padTo(brand, xs[0]))
		for i, tab := range tabs {
			if i > 0 {
				b.WriteString(strings.Repeat(" ", xs[i]-xs[i-1]-lipgloss.Width(tabs[i-1].label)))
			}
			switch {
			case i == activeIdx:
				b.WriteString(th.gradientText(tab.label, true))
			case i < activeIdx:
				b.WriteString(th.mute.Render(tab.label))
			default:
				b.WriteString(th.dim.Render(tab.label))
			}
		}
		line1 = b.String()
	} else {
		right := th.mute.Render(fmt.Sprintf("Step %d of %d · ", activeIdx+1, len(tabs))) + th.gradientText(tabs[activeIdx].label, true)
		gap := max(1, cw-lipgloss.Width(brand)-lipgloss.Width(right))
		line1 = brand + strings.Repeat(" ", gap) + right
	}

	x0 := int(math.Round(m.tabX.pos))
	x1 := int(math.Round(m.tabX.pos + m.tabW.pos))
	if x1 <= x0 {
		x1 = x0 + 1
	}
	var r strings.Builder
	for i := 0; i < cw; i++ {
		if i >= x0 && i < x1 {
			f := float64(i-x0) / float64(max(1, x1-x0-1))
			r.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(f)).Render("━"))
		} else {
			r.WriteString(th.rule.Render("─"))
		}
	}
	return []string{line1, r.String()}
}

// brandLabel is the left end of the header: the mark, the name, Setup, and the version.
// A rehearsal says so, so it can never be mistaken for the real thing.
func (m *model) brandLabel() string {
	th := m.th
	mode := " Setup "
	if m.updateReview {
		mode = " Update "
	}
	s := "🤖 " +
		th.strong.Render(brandName) + th.dim.Render(mode+versionTag)
	if m.demo {
		s += " " + lipgloss.NewStyle().Foreground(th.onAccent).Background(th.amber).Bold(true).Render(" demo ")
	}
	return s
}

// ─────────────────────────────────────────────────────────────────────────────
// Footer: one short-lived hint line, and the keys. Nothing else.
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) viewFooter(cw int) []string {
	th := m.th
	hint := ""
	if m.hint != "" {
		c := mix(th.faint, th.amber, math.Min(1, float64(m.hintFrame)/40))
		hint = lipgloss.NewStyle().Foreground(c).Render(clip(m.hint, cw))
	}
	m.help.SetWidth(cw)
	if cw < 84 {
		m.help.ShortSeparator = " · "
	} else {
		m.help.ShortSeparator = "  ·  "
	}
	keys := m.help.ShortHelpView(m.bindings())
	return []string{center(hint, cw), center(keys, cw)}
}

// ─────────────────────────────────────────────────────────────────────────────
// Shared bits
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) viewPage(cw, bodyH int) block {
	switch m.step {
	case stepWelcome:
		return m.viewWelcome(cw, bodyH)
	case stepSignIn:
		return m.viewSignIn(cw, bodyH)
	case stepTools:
		return m.viewTools(cw, bodyH)
	case stepAttachments:
		return m.viewAttachments(cw, bodyH)
	case stepApply:
		return m.viewApply(cw, bodyH)
	default:
		return m.viewReady(cw, bodyH)
	}
}

func (m *model) spin() string {
	f := spinner.MiniDot.Frames
	return lipgloss.NewStyle().Foreground(m.th.pink).Render(f[(m.frame/5)%len(f)])
}

// arrow is the focus marker: a small gradient chevron, or two blank cells.
func (m *model) arrow(focused bool) string {
	if !focused {
		return "  "
	}
	return lipgloss.NewStyle().Foreground(m.th.violet).Bold(true).Render("❯") + " "
}

// cta is the "press enter" line that closes a page, matching the footer
// hierarchy: bold white hotkey against muted grey surrounding text.
func (m *model) cta(text string) string {
	th := m.th
	before, after, _ := strings.Cut(text, "enter")
	return th.gradientText("→", true) + " " + th.mute.Render(before) + th.keycap.Render("enter") + th.mute.Render(after)
}

// box draws a rounded card with an optional title set into its top edge.
func box(title string, lines []string, w int, border color.Color) []string {
	return boxWith(lipgloss.RoundedBorder(), title, lines, w, border)
}

func boxWith(b lipgloss.Border, title string, lines []string, w int, border color.Color) []string {
	if w < 8 {
		w = 8
	}
	bs := lipgloss.NewStyle().Foreground(border)
	var top string
	if title == "" {
		top = bs.Render(b.TopLeft + strings.Repeat(b.Top, w-2) + b.TopRight)
	} else {
		title = clip(title, w-6)
		fill := max(0, w-5-ansi.StringWidth(title))
		top = bs.Render(b.TopLeft+b.Top+" ") + title + bs.Render(" "+strings.Repeat(b.Top, fill)+b.TopRight)
	}
	out := []string{top}
	for _, l := range lines {
		out = append(out, bs.Render(b.Left)+" "+padTo(l, w-4)+" "+bs.Render(b.Right))
	}
	return append(out, bs.Render(b.BottomLeft+strings.Repeat(b.Bottom, w-2)+b.BottomRight))
}

// gradBox draws a rounded card whose border runs through the brand gradient,
// left to right. It marks the choice in focus.
func gradBox(th theme, lines []string, w int) []string {
	if w < 8 {
		w = 8
	}
	edge := func(l, fill, r string) string {
		var b strings.Builder
		for i := 0; i < w; i++ {
			g := fill
			switch i {
			case 0:
				g = l
			case w - 1:
				g = r
			}
			b.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(float64(i) / float64(w-1))).Render(g))
		}
		return b.String()
	}
	lb := lipgloss.NewStyle().Foreground(th.brandAt(0)).Render("│")
	rb := lipgloss.NewStyle().Foreground(th.brandAt(1)).Render("│")
	out := []string{edge("╭", "─", "╮")}
	for _, l := range lines {
		out = append(out, lb+" "+padTo(l, w-4)+" "+rb)
	}
	return append(out, edge("╰", "─", "╯"))
}

// wrap splits plain text into lines no wider than w.
func wrap(s string, w int) []string {
	if w < 8 {
		w = 8
	}
	return strings.Split(ansi.Wordwrap(s, w, ""), "\n")
}

// popColor turns a 0..1 "just happened" value into a colour flash.
func (m *model) popColor(key string, base color.Color) color.Color {
	if p, ok := m.pops[key]; ok {
		return mix(base, m.th.white, p*0.85)
	}
	return base
}

// heading is the centred title and one-line subtitle that open a page.
func (m *model) heading(title, sub string, w int) []string {
	out := []string{center(m.th.title.Render(title), w)}
	if sub != "" {
		out = append(out, center(m.th.mute.Render(clip(sub, w)), w))
	}
	return append(out, "")
}
