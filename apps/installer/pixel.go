package main

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

// wordmarkArt is a negative-space sticker ASCII wordmark for AGENT CHAT,
// inspired by Charm's VHS neofetch art. Every row has the same display width.
var wordmarkArt = []string{
	`     ,qppp,      ,,q@WWWp,,  ,qpWWWWp,,,pqppppp,,,,,,,pq@WWWWWp,  `,
	`   dGGGG#GGGWp,qWGG#GG@GGGWGGGG#GG@GGGGWG#GG@GGGG#GGWGGGG#GG@GGGW `,
	`  @GG[     GGGGWGW        GGG#       GG#}    TGG   $GG}        $G}`,
	" $GGW      $GGGG[    @WW GGGGG    WWWGGG}      G   $GGGWW    WWGG`",
	`]#GG    %   GGGG    G     GWGG       WGG}          $GGGGG    #GGW `,
	`GGG          GGG    TWW   GGGG    WWWGGG}   G      $GGGGG    GGG  `,
	`GGW    WWW   ]GGG         GGGW       GGW}   GG     $G#GGG    GG[  `,
	"`GWWWWGGGGWWWWGGGGGWW#W@WWGGGGWW#W@WWGGGWWWWGGGWWWWGGGGGGWWWWGW   ",
	"  `\"^WGGGGGT      ]GGW   $GG    GGG#GW     GG#GG         GGGW`    ",
	"      ]GGG        GGGG   $GG    GGGGG      ]GGGGp       qGG`      ",
	"      {#G[   WGGG#GGGG          GWGG    $   $GG#GGW   $GG#`       ",
	`      ]GGW   $GGGGGGGG    pp    GGGW         GGGGGW   $GGW        `,
	"       GG#        G#GG   $GG    GGG           GGG#W   $WG`        ",
	`        NGGWW    @GGGG   $GGb  dGGW   @GGGb   GGGGG   GG^         `,
	"          \"NGGGGGW^\"\"^^WW#WW##WW#WW##WW#WW#WW^\"```\"^#^\"           ",
}

func wordmarkWidth() int {
	if len(wordmarkArt) == 0 {
		return 0
	}
	return len(wordmarkArt[0])
}

func wordmarkHeight() int {
	return len(wordmarkArt)
}

// renderWordmark draws the ASCII sticker wordmark with the brand gradient.
// reveal runs 0..1 as a diagonal entrance sweep; shimmer is the x position of
// a travelling highlight (negative = none).
func renderWordmark(th theme, reveal, shimmer float64) []string {
	width := wordmarkWidth()
	rows := wordmarkHeight()
	out := make([]string, rows)

	// Diagonal coordinate spans 0 .. (width - 1) + (rows - 1)*1.4
	maxDiag := float64(width-1) + float64(rows-1)*1.4
	front := reveal*(maxDiag+14) - 2

	for row, line := range wordmarkArt {
		var b strings.Builder
		for cx := 0; cx < width; cx++ {
			ch := line[cx]
			if ch == ' ' {
				b.WriteByte(' ')
				continue
			}
			diag := float64(cx) + float64(row)*1.4
			if reveal < 1 {
				dist := front - diag
				if dist <= 0 {
					b.WriteByte(' ')
					continue
				}
				f := 0.0
				if width > 1 {
					f = float64(cx) / float64(width-1)
				}
				col := th.brandAt(f)
				if dist < 10 {
					t := dist / 10
					// Leading bright spark that settles smoothly into the gradient.
					col = mix(th.white, col, t)
				}
				b.WriteString(lipgloss.NewStyle().Foreground(col).Render(string(ch)))
				continue
			}

			f := 0.0
			if width > 1 {
				f = float64(cx) / float64(width-1)
			}
			col := th.brandAt(f)
			if shimmer >= 0 {
				d := (float64(cx) + float64(row)*1.2 - shimmer) / 5.5
				col = mix(col, th.white, 0.72*math.Exp(-d*d))
			}
			b.WriteString(lipgloss.NewStyle().Foreground(col).Render(string(ch)))
		}
		out[row] = b.String()
	}
	return out
}
