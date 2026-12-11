package main

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

// A bold bitmap typeface. Each "pixel" is half a terminal cell tall, so a
// letter can bounce in half-cell steps: twice as smooth as moving whole rows.

const (
	glyphW       = 6
	glyphH       = 5
	wordmarkRows = 5
)

var pixelFont = map[rune][glyphH]string{
	'A': {".####.", "##..##", "######", "##..##", "##..##"},
	'G': {".#####", "##....", "##.###", "##..##", ".####."},
	'E': {"######", "##....", "#####.", "##....", "######"},
	'N': {"##..##", "###.##", "######", "##.###", "##..##"},
	'T': {"######", "..##..", "..##..", "..##..", "..##.."},
	'C': {".#####", "##....", "##....", "##....", ".#####"},
	'H': {"##..##", "##..##", "######", "##..##", "##..##"},
	'R': {"#####.", "##..##", "#####.", "##.##.", "##..##"},
	'D': {"#####.", "##..##", "##..##", "##..##", "#####."},
	'Y': {"##..##", "##..##", ".####.", "..##..", "..##.."},
	'O': {".####.", "##..##", "##..##", "##..##", ".####."},
	'L': {"##....", "##....", "##....", "##....", "######"},
	'S': {".#####", "##....", ".####.", "....##", "#####."},
}

// wordmarkWidth is how many cells a word needs.
func wordmarkWidth(word string) int {
	w := 0
	for i, r := range word {
		if i > 0 {
			w++
		}
		if r == ' ' {
			w += 2
		} else {
			w += glyphW
		}
	}
	return w
}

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
// shimmer is the x position of a diagonal gloss sweep (negative = none).
func renderWordmark(th theme, word string, rows int, offsets []float64, shimmer float64) []string {
	width := wordmarkWidth(word)
	hpx := rows * 2
	rest := hpx - glyphH // resting top pixel row: letters sit on the floor
	grid := make([][]bool, hpx)
	for i := range grid {
		grid[i] = make([]bool, width)
	}

	x, li := 0, 0
	for i, r := range word {
		if i > 0 {
			x++
		}
		if r == ' ' {
			x += 2
			continue
		}
		g, ok := pixelFont[r]
		off := 0.0
		if li < len(offsets) {
			off = offsets[li]
		}
		li++
		top := rest + int(math.Round(off))
		if ok {
			for gy := 0; gy < glyphH; gy++ {
				py := top + gy
				if py < 0 || py >= hpx {
					continue
				}
				for gx := 0; gx < glyphW; gx++ {
					if g[gy][gx] == '#' {
						grid[py][x+gx] = true
					}
				}
			}
		}
		x += glyphW
	}

	out := make([]string, rows)
	for row := 0; row < rows; row++ {
		var b strings.Builder
		for cx := 0; cx < width; cx++ {
			up, down := grid[row*2][cx], grid[row*2+1][cx]
			if !up && !down {
				b.WriteByte(' ')
				continue
			}
			f := 0.0
			if width > 1 {
				f = float64(cx) / float64(width-1)
			}
			col := th.brandAt(f)
			if shimmer >= 0 {
				// Diagonal gloss sheen sweeping smoothly across the wordmark.
				d := (float64(cx) + float64(row)*1.6 - shimmer) / 5.5
				col = mix(col, th.white, 0.78*math.Exp(-d*d))
			}
			st := lipgloss.NewStyle().Foreground(col)
			switch {
			case up && down:
				b.WriteString(st.Render("█"))
			case up:
				b.WriteString(st.Render("▀"))
			default:
				b.WriteString(st.Render("▄"))
			}
		}
		out[row] = b.String()
	}
	return out
}

// wordmarkCells returns the resting half-block rune grid for a word on a
// canvas `rows` cells tall (' ', '█', '▀', or '▄').
func wordmarkCells(word string, rows int) [][]rune {
	width := wordmarkWidth(word)
	hpx := rows * 2
	rest := hpx - glyphH
	grid := make([][]bool, hpx)
	for i := range grid {
		grid[i] = make([]bool, width)
	}
	x := 0
	for i, r := range word {
		if i > 0 {
			x++
		}
		if r == ' ' {
			x += 2
			continue
		}
		if g, ok := pixelFont[r]; ok {
			for gy := 0; gy < glyphH; gy++ {
				py := rest + gy
				if py < 0 || py >= hpx {
					continue
				}
				for gx := 0; gx < glyphW; gx++ {
					if g[gy][gx] == '#' {
						grid[py][x+gx] = true
					}
				}
			}
		}
		x += glyphW
	}
	out := make([][]rune, rows)
	for row := 0; row < rows; row++ {
		line := make([]rune, width)
		for cx := 0; cx < width; cx++ {
			up, down := grid[row*2][cx], grid[row*2+1][cx]
			switch {
			case up && down:
				line[cx] = '█'
			case up:
				line[cx] = '▀'
			case down:
				line[cx] = '▄'
			default:
				line[cx] = ' '
			}
		}
		out[row] = line
	}
	return out
}

// renderWordmarkGlow draws the resting wordmark with each cell lifted towards
// white by glow(cx, row), 0..1. The opening pulse uses it to leave the
// wordmark glowing behind the departing wave.
func renderWordmarkGlow(th theme, word string, rows int, glow func(cx, row int) float64) []string {
	cells := wordmarkCells(word, rows)
	width := wordmarkWidth(word)
	out := make([]string, rows)
	for row, line := range cells {
		var b strings.Builder
		for cx, r := range line {
			if r == ' ' {
				b.WriteByte(' ')
				continue
			}
			f := 0.0
			if width > 1 {
				f = float64(cx) / float64(width-1)
			}
			col := mix(th.brandAt(f), th.white, glow(cx, row))
			b.WriteString(lipgloss.NewStyle().Foreground(col).Render(string(r)))
		}
		out[row] = b.String()
	}
	return out
}
