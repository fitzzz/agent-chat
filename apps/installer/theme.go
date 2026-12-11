package main

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

// theme holds the adaptive palette. Two agents talking = two brand hues
// (violet and coral) that blend into one gradient.
type theme struct {
	dark bool

	text, muted, faint, line color.Color
	violet, pink, amber      color.Color
	coral, green, red, white color.Color
	onAccent, surface        color.Color // text on a brand fill, and a quiet chip fill

	brand []color.Color // 64-step violet → pink → amber gradient

	title  lipgloss.Style
	body   lipgloss.Style
	mute   lipgloss.Style
	dim    lipgloss.Style
	rule   lipgloss.Style
	accent lipgloss.Style
	ok     lipgloss.Style
	warn   lipgloss.Style
	bad    lipgloss.Style
	strong lipgloss.Style
	label  lipgloss.Style // small caps section label
	code   lipgloss.Style
	keycap lipgloss.Style
}

func newTheme(dark bool) theme {
	ld := lipgloss.LightDark(dark)
	c := lipgloss.Color
	t := theme{dark: dark}

	t.text = ld(c("#211F2E"), c("#ECEAF6"))
	t.muted = ld(c("#666380"), c("#9D99B8"))
	t.faint = ld(c("#A29FB8"), c("#5F5B7A"))
	t.line = ld(c("#DAD7E8"), c("#34314A"))
	t.violet = ld(c("#5B45E0"), c("#9C8CFF"))
	t.pink = ld(c("#D1307B"), c("#FF79B8"))
	t.amber = ld(c("#B4650F"), c("#FFBE6E"))
	t.green = ld(c("#0E8F5B"), c("#5FE3A6"))
	t.red = ld(c("#C92A3E"), c("#FF7A8A"))
	t.white = ld(c("#000000"), c("#FFFFFF"))

	t.onAccent = ld(c("#FFFFFF"), c("#16141F"))
	t.surface = ld(c("#ECE9F7"), c("#2A2740"))

	// A coral stop keeps the pink → amber leg saturated (a straight blend
	// passes through grey on 256-colour terminals).
	t.coral = ld(c("#C9482F"), c("#FF8F7A"))
	t.brand = lipgloss.Blend1D(64, t.violet, t.pink, t.coral, t.amber)

	n := lipgloss.NewStyle
	t.title = n().Foreground(t.text).Bold(true)
	t.body = n().Foreground(t.text)
	t.mute = n().Foreground(t.muted)
	t.dim = n().Foreground(t.faint)
	t.rule = n().Foreground(t.line)
	t.accent = n().Foreground(t.violet)
	t.ok = n().Foreground(t.green)
	t.warn = n().Foreground(t.amber)
	t.bad = n().Foreground(t.red)
	t.strong = n().Foreground(t.text).Bold(true)
	t.label = n().Foreground(t.muted).Bold(true)
	t.code = n().Foreground(t.pink)
	t.keycap = n().Foreground(t.text).Bold(true)
	return t
}

// brandAt samples the brand gradient at f in [0,1].
func (t theme) brandAt(f float64) color.Color {
	if len(t.brand) == 0 {
		return t.violet
	}
	if f < 0 {
		f = 0
	}
	if f > 1 {
		f = 1
	}
	return t.brand[int(f*float64(len(t.brand)-1)+0.5)]
}

// gradientText paints a string with the brand gradient, one rune at a time.
func (t theme) gradientText(s string, bold bool) string {
	r := []rune(s)
	if len(r) == 0 {
		return ""
	}
	out := ""
	for i, ch := range r {
		f := 0.0
		if len(r) > 1 {
			f = float64(i) / float64(len(r)-1)
		}
		st := lipgloss.NewStyle().Foreground(t.brandAt(f))
		if bold {
			st = st.Bold(true)
		}
		out += st.Render(string(ch))
	}
	return out
}

// mix blends two colours in plain RGB. f=0 → a, f=1 → b.
func mix(a, b color.Color, f float64) color.Color {
	if f <= 0 {
		return a
	}
	if f >= 1 {
		return b
	}
	ar, ag, ab, _ := a.RGBA()
	br, bg, bb, _ := b.RGBA()
	l := func(x, y uint32) uint8 {
		return uint8((float64(x)*(1-f) + float64(y)*f) / 257)
	}
	return color.RGBA{R: l(ar, br), G: l(ag, bg), B: l(ab, bb), A: 255}
}
