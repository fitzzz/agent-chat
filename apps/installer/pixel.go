package main

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

// The wordmark typeface. Every "pixel" is a quarter of a terminal cell (half
// a cell wide, half a cell tall), drawn with the quadrant block characters.
// That doubles the horizontal detail of plain half blocks, which is what
// lets the stems stay an even weight, the corners round off and the N keep a
// true diagonal. Letters still move in half-cell steps as they drop in.

const glyphH = 8 // pixel rows per letter: four terminal rows

const (
	letterGap = 2 // pixels between letters: one cell
	wordGap   = 6 // pixels between words: three cells
)

var pixelFont = map[rune][glyphH]string{
	'A': {
		".##########.",
		"##........##",
		"##........##",
		"##........##",
		"############",
		"##........##",
		"##........##",
		"##........##",
	},
	'G': {
		".##########.",
		"##..........",
		"##..........",
		"##..........",
		"##....######",
		"##........##",
		"##........##",
		".##########.",
	},
	'E': {
		"############",
		"##..........",
		"##..........",
		"#########...",
		"##..........",
		"##..........",
		"##..........",
		"############",
	},
	'N': {
		"###.......##",
		"####......##",
		"##.##.....##",
		"##..##....##",
		"##...##...##",
		"##....##..##",
		"##.....##.##",
		"##......####",
	},
	'T': {
		"############",
		".....##.....",
		".....##.....",
		".....##.....",
		".....##.....",
		".....##.....",
		".....##.....",
		".....##.....",
	},
	'C': {
		".###########",
		"##..........",
		"##..........",
		"##..........",
		"##..........",
		"##..........",
		"##..........",
		".###########",
	},
	'H': {
		"##........##",
		"##........##",
		"##........##",
		"############",
		"##........##",
		"##........##",
		"##........##",
		"##........##",
	},
}

// quadrants maps the four pixels of a cell to its block character. Bit 0 is
// the upper left pixel, bit 1 upper right, bit 2 lower left, bit 3 lower right.
var quadrants = [16]string{
	" ", "▘", "▝", "▀", "▖", "▌", "▞", "▛",
	"▗", "▚", "▐", "▜", "▄", "▙", "▟", "█",
}

// wordmarkPixels is the width of a word in pixels.
func wordmarkPixels(word string) int {
	w, prevLetter := 0, false
	for _, r := range word {
		if r == ' ' {
			w += wordGap
			prevLetter = false
			continue
		}
		if prevLetter {
			w += letterGap
		}
		w += len(pixelFont[r][0])
		prevLetter = true
	}
	return w
}

// wordmarkWidth is how many cells a word needs.
func wordmarkWidth(word string) int { return (wordmarkPixels(word) + 1) / 2 }

// letterCount is the number of drawable letters (spaces excluded).
func letterCount(word string) int {
	n := 0
	for _, r := range word {
		if r != ' ' {
			n++
		}
	}
	return n
}

// renderWordmark draws a word on a canvas `rows` cells tall. offsets holds a
// vertical offset in pixels per letter (negative = above its resting place);
// shimmer is the x position, in cells, of a travelling highlight (negative =
// none).
func renderWordmark(th theme, word string, rows int, offsets []float64, shimmer float64) []string {
	width := wordmarkWidth(word)
	wpx, hpx := width*2, rows*2
	rest := hpx - glyphH // resting top pixel row: letters sit on the floor
	grid := make([][]bool, hpx)
	for i := range grid {
		grid[i] = make([]bool, wpx)
	}

	x, li, prevLetter := 0, 0, false
	for _, r := range word {
		if r == ' ' {
			x += wordGap
			prevLetter = false
			continue
		}
		if prevLetter {
			x += letterGap
		}
		prevLetter = true
		g := pixelFont[r]
		off := 0.0
		if li < len(offsets) {
			off = offsets[li]
		}
		li++
		top := rest + int(math.Round(off))
		for gy := 0; gy < glyphH; gy++ {
			py := top + gy
			if py < 0 || py >= hpx {
				continue
			}
			for gx := 0; gx < len(g[gy]); gx++ {
				if g[gy][gx] == '#' && x+gx < wpx {
					grid[py][x+gx] = true
				}
			}
		}
		x += len(g[0])
	}

	out := make([]string, rows)
	for row := 0; row < rows; row++ {
		var b strings.Builder
		for cx := 0; cx < width; cx++ {
			bits := 0
			if grid[row*2][cx*2] {
				bits |= 1
			}
			if grid[row*2][cx*2+1] {
				bits |= 2
			}
			if grid[row*2+1][cx*2] {
				bits |= 4
			}
			if grid[row*2+1][cx*2+1] {
				bits |= 8
			}
			if bits == 0 {
				b.WriteByte(' ')
				continue
			}
			f := 0.0
			if width > 1 {
				f = float64(cx) / float64(width-1)
			}
			col := th.brandAt(f)
			if shimmer >= 0 {
				d := (float64(cx) - shimmer) / 5
				col = mix(col, th.white, 0.75*math.Exp(-d*d))
			}
			b.WriteString(lipgloss.NewStyle().Foreground(col).Render(quadrants[bits]))
		}
		out[row] = b.String()
	}
	return out
}
