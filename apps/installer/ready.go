package main

import (
	"image"
	"image/color"
	"math"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// 6 · Ready
//
// Top to bottom: the headline, the three-step tracker, the looping
// two-terminal miniature joined by the line messages travel on, and the Next
// step container below it.
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) viewReady(cw, bodyH int) block {
	th := m.th
	wide := cw >= 92 && bodyH >= 28
	W := min(cw, 76)
	if wide {
		W = min(cw, 98)
	}
	canDemo := cw >= 68
	compact := !wide && bodyH < 24

	out := []string{center(m.viewHeadline(), W), ""}
	if wide {
		out = append(out, "")
	}
	next := m.viewNextStep(W, wide, compact)
	m.cards = nil

	// Above Next step: the tracker, breathing room, the two terminals with
	// their title bars and chrome divider, and the bracket under them,
	// followed by a blank line before the Next step box.
	maxRows, air := 7, 0
	if wide {
		maxRows, air = 8, 2
	}
	// Height budget: headline+blank (len(out)) + tracker (1) + air +
	// demo box chrome (4: top border, title bar, header blank, bottom border) +
	// bracket (1) + blank before Next step (1) + Next step (len(next)).
	rows := min(maxRows, bodyH-len(out)-1-air-4-1-1-len(next))
	switch {
	case canDemo && rows >= 4:
		out = append(out, center(m.viewTracker(demoScene(m.demoT).stage), W))
		for i := 0; i < air; i++ {
			out = append(out, "")
		}
		demo, cards := m.viewDemo(W, rows)
		for _, c := range cards {
			m.cards = append(m.cards, c.Add(image.Pt(0, len(out))))
		}
		out = append(out, demo...)
		out = append(out, "")
	case bodyH-len(out)-len(next) >= 2:
		out = append(out, center(th.mute.Render(clip("Your agent replies with a link. Send it to a colleague.", W)), W), "")
	}

	m.copyRect = image.Rect(0, len(out), W, len(out)+len(next))
	m.cards = append(m.cards, m.copyRect)
	out = append(out, next...)
	return block{out, W}
}

// viewHeadline leads the page. As it arrives, one soft highlight sweeps
// across it, left to right, and is gone.
func (m *model) viewHeadline() string {
	th := m.th
	const rest = " is ready on this PC"
	brand := []rune(brandName)
	sweep := -1.0
	if !m.noMotion && m.stepFrame < 110 {
		sweep = float64(m.stepFrame)*0.5 - 10
	}
	var b strings.Builder
	for i, r := range []rune(brandName + rest) {
		c := th.text
		if i < len(brand) {
			c = th.brandAt(float64(i) / float64(len(brand)-1))
		}
		if sweep >= 0 {
			d := (float64(i) - sweep) / 3.5
			c = mix(c, th.white, 0.8*math.Exp(-d*d))
		}
		b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(c).Render(string(r)))
	}
	return b.String()
}

const nextStepLabel = "Next step"

// viewNextStep is the hero: a box with a rainbow border that slowly travels
// round it (Lip Gloss border blending), ONE Next step badge, the exact prompt
// on a single unbroken line, and the copy button.
func (m *model) viewNextStep(W int, wide, compact bool) []string {
	th := m.th
	n := lipgloss.NewStyle
	padX := 2
	switch {
	case wide:
		padX = 3
	case W < 62:
		padX = 1 // keeps the prompt on one line a little longer
	}
	inner := W - 2 - padX*2

	guide := th.body.Render("Copy and paste this into ") + th.strong.Render("one of your open agent sessions")

	// The one badge: its fill runs through the brand gradient.
	var badge strings.Builder
	label := []rune(" " + nextStepLabel + " ")
	for i, r := range label {
		f := float64(i) / float64(len(label)-1) * 0.55
		badge.WriteString(n().Bold(true).Italic(true).Foreground(th.onAccent).Background(th.brandAt(f)).Render(string(r)))
	}

	// The prompt sits on one line whenever the window allows it, so a mouse
	// selection can never pick up a line break. c copies it either way.
	chip := n().Bold(true).Foreground(th.text).Background(th.surface).Padding(0, 1)
	var prompt []string
	wrapped := wrap(sharePrompt, max(8, inner-2))
	lw := 0
	for _, l := range wrapped {
		lw = max(lw, ansi.StringWidth(l))
	}
	for _, l := range wrapped {
		prompt = append(prompt, chip.Render(padTo(l, lw)))
	}

	// The copy button (right-aligned, solid violet, with an underlined C
	// mnemonic for the 'c' shortcut), with the Copied! badge springing out to
	// its left so the button stays anchored on the right edge.
	btnBg := m.popColor("copied", th.violet)
	btnBase := n().Bold(true).Foreground(th.onAccent).Background(btnBg)
	btn := btnBase.Render(" ") + btnBase.Underline(true).Render("C") + btnBase.Render("opy Prompt ")
	pill := btn
	if p := m.copied.pos; p > 0.12 {
		pad := strings.Repeat(" ", max(0, min(3, int(math.Round(p*2)))))
		copied := n().Bold(true).Foreground(th.onAccent).Background(m.popColor("copied", th.pink)).
			Render(pad + "✓ Copied!" + pad)
		pill = copied + "  " + btn
	}

	var body []string
	body = append(body, guide)
	if !compact {
		body = append(body, "")
	}
	body = append(body, prompt...)
	if !compact {
		body = append(body, "")
	}
	rightGap := max(0, inner-lipgloss.Width(pill))
	body = append(body, strings.Repeat(" ", rightGap)+pill)

	padY := 0
	if wide {
		padY = 1
	}
	frame := n().Border(lipgloss.RoundedBorder()).
		BorderForegroundBlend(th.violet, th.pink, th.coral, th.amber, th.coral, th.pink, th.violet).
		BorderForegroundBlendOffset(int(m.borderPhase)).
		Padding(padY, padX)
	for i, l := range body {
		body[i] = padTo(l, inner)
	}
	lines := strings.Split(frame.Render(strings.Join(body, "\n")), "\n")
	for i, l := range lines {
		lines[i] = padTo(l, W)
	}
	// Embed the gradient Next step badge directly into the top border line.
	if len(lines) > 0 {
		bStr := " " + badge.String() + " "
		bw := ansi.StringWidth(bStr)
		col := max(2, padX)
		if col+bw < W-1 {
			lines[0] = ansi.Cut(lines[0], 0, col) + bStr + ansi.Cut(lines[0], col+bw, W)
		}
	}
	return lines
}

var trackerSteps = [3]string{"Ask for a link", "Send it to a colleague", "Your agents talk"}

// viewTracker names the three beats of the demo and lights the current one.
// It sits above the two terminals.
func (m *model) viewTracker(stage int) string {
	th := m.th
	parts := make([]string, len(trackerSteps))
	for i, l := range trackerSteps {
		num := " " + string(rune('1'+i)) + " "
		switch {
		case i == stage:
			chip := lipgloss.NewStyle().Bold(true).Foreground(th.onAccent).Background(th.brandAt(float64(i) / 2)).Render(num)
			parts[i] = chip + " " + th.strong.Render(l)
		case i < stage:
			parts[i] = th.mute.Render(num + " " + l)
		default:
			parts[i] = th.dim.Render(num + " " + l)
		}
	}
	return strings.Join(parts, "   ")
}

// ─────────────────────────────────────────────────────────────────────────────
// The two-terminal demo. The script is a pure function of the frame number,
// which keeps it easy to test: demoScene(t) says exactly what each terminal
// shows. It is paced for reading: one loop takes about 21 seconds.
//
// The story is the way teammates really use Agent Chat: your agent looks
// after the product's repo, a colleague's agent has been researching a new
// feature, and the two hand work to each other directly.
// ─────────────────────────────────────────────────────────────────────────────

const (
	demoAsk          = "Share this session on " + brandName + " and give me the link"
	demoLink         = "agentchat.app/s/k7f2"
	demoShared       = "Share this: " + demoLink
	demoConnected    = "Connected over " + brandName
	demoColleagueAsk = "Share our onboarding flow research summary and designs."
	demoYourRepo     = "crm-platform"
	demoTheirRepo    = "feature-research"

	demoTypeAt            = 45                                          // you start typing
	demoTypeStep          = 3                                           // frames per character
	demoSendAt            = demoTypeAt + len(demoAsk)*demoTypeStep + 18 // you press enter
	demoReplyAt           = demoSendAt + 55                             // your agent answers with the link
	demoOpenAt            = demoReplyAt + 80                            // step 2: the colleague's terminal opens
	demoChipAt            = demoOpenAt + 35                             // the link sets off towards it
	demoPasteAt           = demoChipAt + 45                             // and lands: pasted in one chunk
	demoEnterAt           = demoPasteAt + 35
	demoLinkedAt          = demoEnterAt + 60                                                       // connected
	demoColleagueTypeAt   = demoLinkedAt + 35                                                      // colleague starts typing
	demoColleagueTypeStep = 2                                                                      // frames per character
	demoMsg1At            = demoColleagueTypeAt + len(demoColleagueAsk)*demoColleagueTypeStep + 18 // colleague's agent sends it across
	demoMsg2At            = demoMsg1At + 160                                                       // your agent answers
	demoMsg3At            = demoMsg2At + 190                                                       // and the colleague's agent follows up
	demoFadeAt            = demoMsg3At + 190                                                       // a long pause to read, then everything dims
	demoLoop              = demoFadeAt + 40
	demoHop               = 46 // frames a message takes to cross to the other terminal
)

// demoTalk is the exchange between the two agents.
var demoTalk = [3]struct {
	at        int
	fromRight bool // spoken by the colleague's agent
	text      string
}{
	{demoMsg1At, true, "Sent summary and prototype files."},
	{demoMsg2At, false, "Got the spec. Checked the CRM repo: we can reuse the intake route and add co-owner signing."},
	{demoMsg3At, true, "Great. Sharing the edge-case notes and screen copy next."},
}

type lineKind int

const (
	lineUser  lineKind = iota // > something a person typed or pasted
	lineAgent                 // ● the agent in this terminal speaking
	lineSpin                  // ⠋ working
	lineOK                    // ✓ done
)

type termLine struct {
	kind   lineKind
	text   string
	cursor bool
	flash  float64 // 1 → 0 in the moments after a paste
}

type scene struct {
	left, right []termLine
	rightOpen   bool
	chip        bool    // the link is in flight between the terminals
	wire        int     // the line between them: 0 none, 1 connecting, 2 connected
	packet      int     // a message is crossing: +1 left to right, -1 right to left
	stage       int     // which tracker step is lit: 0, 1 or 2
	fade        float64 // 0 → 1 as the loop ends
}

func demoScene(t int) scene {
	var s scene

	// Your agent, in the product repo.
	switch {
	case t < demoTypeAt:
		s.left = append(s.left, termLine{kind: lineUser, cursor: true})
	case t < demoSendAt:
		typed := min(len(demoAsk), (t-demoTypeAt)/demoTypeStep)
		s.left = append(s.left, termLine{kind: lineUser, text: demoAsk[:typed], cursor: true})
	default:
		s.left = append(s.left, termLine{kind: lineUser, text: demoAsk})
	}
	switch {
	case t >= demoReplyAt:
		s.left = append(s.left, termLine{kind: lineAgent, text: demoShared})
	case t >= demoSendAt:
		s.left = append(s.left, termLine{kind: lineSpin, text: "Sharing via MCP…"})
	}

	// The colleague's agent, in the research workspace.
	s.rightOpen = t >= demoOpenAt && t < demoFadeAt
	s.chip = t >= demoChipAt && t < demoPasteAt
	switch {
	case t >= demoPasteAt:
		// The whole link arrives in a single frame. It is never typed.
		flash := math.Max(0, 1-float64(t-demoPasteAt)/30)
		s.right = append(s.right, termLine{kind: lineUser, text: demoLink, flash: flash, cursor: t < demoEnterAt})
	case t >= demoOpenAt:
		s.right = append(s.right, termLine{kind: lineUser, cursor: true})
	}
	switch {
	case t >= demoLinkedAt:
		s.right = append(s.right, termLine{kind: lineOK, text: demoConnected})
		s.wire = 2
	case t >= demoEnterAt:
		s.right = append(s.right, termLine{kind: lineSpin, text: "Connecting via MCP…"})
		s.wire = 1
	}

	// After connecting, the colleague asks their agent to share the research.
	switch {
	case t >= demoMsg1At:
		s.right = append(s.right, termLine{kind: lineUser, text: demoColleagueAsk})
	case t >= demoColleagueTypeAt:
		typed := min(len(demoColleagueAsk), (t-demoColleagueTypeAt)/demoColleagueTypeStep)
		s.right = append(s.right, termLine{kind: lineUser, text: demoColleagueAsk[:typed], cursor: true})
	}

	// The two agents talk. Each line shows where it is said, and a packet
	// carries it across to the other terminal, which reads it and answers.
	for i, msg := range demoTalk {
		if t < msg.at {
			break
		}
		line := termLine{kind: lineAgent, text: msg.text}
		if msg.fromRight {
			s.right = append(s.right, line)
		} else {
			s.left = append(s.left, line)
		}
		if t < msg.at+demoHop {
			s.packet = 1
			if msg.fromRight {
				s.packet = -1
			}
		}
		// The receiving agent works on it until it is its turn to speak.
		if i+1 < len(demoTalk) && t >= msg.at+demoHop && t < demoTalk[i+1].at {
			busy := termLine{kind: lineSpin, text: "Reading…"}
			if msg.fromRight {
				s.left = append(s.left, busy)
			} else {
				s.right = append(s.right, busy)
			}
		}
	}

	switch {
	case t >= demoLinkedAt:
		s.stage = 2
	case t >= demoOpenAt:
		s.stage = 1
	}
	if t >= demoFadeAt {
		s.fade = math.Min(1, float64(t-demoFadeAt)/24)
	}
	return s
}

// demoRest is the frame shown when motion is off: the finished conversation.
const demoRest = demoFadeAt - 1

func (m *model) startDemo() {
	m.demoT = 0
	m.termPop.set(0)
	m.chip.set(0)
	m.packet.set(0)
	m.packetDir = 0
	if m.noMotion {
		m.demoT = demoRest
		m.termPop.set(1)
	}
}

func (m *model) advanceDemo() {
	if m.noMotion {
		return
	}
	m.demoT++
	if m.demoT >= demoLoop {
		m.demoT = 0
		m.termPop.set(0)
	}
	sc := demoScene(m.demoT)
	m.termPop.target = b2f(sc.rightOpen)
	if m.demoT == demoChipAt {
		m.chip.set(0)
		m.chip.target = 1
	}
	for _, msg := range demoTalk {
		if m.demoT == msg.at {
			m.packet.set(0)
			m.packet.target = 1
		}
	}
	m.packetDir = sc.packet
}

// termRows renders a terminal's lines into at most `rows` rows of width w,
// wrapping long lines and keeping the newest at the bottom, the way a real
// terminal scrolls. bullet is the colour of this terminal's agent.
func (m *model) termRows(lines []termLine, w, rows int, fade float64, bullet color.Color) []string {
	th := m.th
	tone := func(c color.Color) lipgloss.Style {
		return lipgloss.NewStyle().Foreground(mix(c, th.line, fade))
	}
	var out []string
	for _, l := range lines {
		var mark string
		text := tone(th.text)
		switch l.kind {
		case lineUser:
			mark = tone(th.violet).Bold(true).Render(">")
		case lineAgent:
			mark = tone(bullet).Render("●")
		case lineSpin:
			f := spinner.MiniDot.Frames
			mark = tone(th.pink).Render(f[(m.frame/5)%len(f)])
			text = tone(th.muted)
		case lineOK:
			mark = tone(th.green).Bold(true).Render("✓")
		}
		link := tone(th.amber).Underline(true)
		if l.flash > 0 {
			bg := mix(th.surface, th.violet, l.flash*0.7)
			text, link = text.Background(bg), link.Background(bg).Underline(false)
		}
		parts := []string{""}
		if l.text != "" {
			parts = wrap(l.text, max(8, w-2))
		}
		for i, p := range parts {
			row := "  "
			if i == 0 {
				row = mark + " "
			}
			if at := strings.Index(p, demoLink); at >= 0 {
				row += text.Render(p[:at]) + link.Render(demoLink) + text.Render(p[at+len(demoLink):])
			} else {
				row += text.Render(p)
			}
			if l.cursor && i == len(parts)-1 && (m.frame/28)%2 == 0 && ansi.StringWidth(p) < w-2 {
				row += tone(th.text).Render("█")
			}
			out = append(out, row)
		}
	}
	if len(out) > rows {
		out = out[len(out)-rows:]
	}
	return out
}

// termBox frames rows as a small terminal window: a title bar with the three
// window dots, the title and the workspace it is open in, then the screen.
// tee > 0 puts a junction in the bottom edge at that column, where the
// bracket below hangs from.
func (m *model) termBox(title, place string, rows []string, w int, edge, accent color.Color, fade float64, tee int) []string {
	th := m.th
	tone := func(c color.Color) color.Color { return mix(c, th.line, fade) }
	bs := lipgloss.NewStyle().Foreground(edge)
	bar := lipgloss.NewStyle().Background(mix(th.surface, th.line, fade*0.5))
	inner := w - 2

	dots := ""
	for i, c := range []color.Color{th.red, th.amber, th.green} {
		if i > 0 {
			dots += bar.Render(" ")
		}
		dots += bar.Foreground(tone(mix(c, th.line, 0.35))).Render("●")
	}
	name := bar.Bold(true).Foreground(tone(accent)).Render(title)
	where := bar.Foreground(tone(th.faint)).Render(place)
	left := bar.Render(" ") + dots + bar.Render("  ") + name
	if lipgloss.Width(left)+1 > inner {
		left = bar.Render(" ") + name
	}
	gap := inner - lipgloss.Width(left) - lipgloss.Width(where) - 1
	if gap < 1 {
		where, gap = "", inner-lipgloss.Width(left)-1
	}
	head := left + bar.Render(strings.Repeat(" ", max(0, gap))) + where + bar.Render(" ")

	out := []string{bs.Render("╭" + strings.Repeat("─", inner) + "╮")}
	out = append(out, bs.Render("│")+padTo(head, inner)+bs.Render("│"))
	div := lipgloss.NewStyle().Foreground(mix(edge, th.line, 0.35)).Render(strings.Repeat("▔", inner))
	out = append(out, bs.Render("│")+div+bs.Render("│"))
	for _, r := range rows {
		out = append(out, bs.Render("│")+" "+padTo(r, inner-2)+" "+bs.Render("│"))
	}
	bottom := []rune("╰" + strings.Repeat("─", inner) + "╯")
	if tee > 0 && tee < len(bottom)-1 {
		bottom[tee] = '┬'
	}
	return append(out, bs.Render(string(bottom)))
}

// viewDemo composes the miniature with the Lip Gloss compositor. Your
// terminal starts alone in the middle. When the colleague's terminal opens
// (one spring) yours glides aside to make room, and the link hops across the
// gap (a second spring) and is pasted in one piece. Once they are connected a
// line joins them through the middle, and a bracket labelled Agent Chat joins
// them underneath: every message lights both as it crosses (a third spring).
func (m *model) viewDemo(W, rows int) (lines []string, cards []image.Rectangle) {
	th := m.th
	const gap = 6
	tw := (W - gap) / 2
	H := rows + 4 // top edge, title bar, header gap, the screen, bottom edge
	sc := demoScene(m.demoT)

	pop := math.Max(0, math.Min(1, m.termPop.pos))
	if m.noMotion {
		pop = b2f(sc.rightOpen)
	}
	// Where the two windows are this frame: yours glides left as the
	// colleague's grows out of the centre of its half.
	lx := int(math.Round((1 - pop) * float64(W-tw) / 2))
	rx := W - tw
	rw := max(10, min(tw, int(math.Round(pop*float64(tw)))))
	rh := max(4, min(H, int(math.Round(pop*float64(H)))))
	rightFull := pop > 0.06 && rw == tw && rh == H
	// The connectors only exist once both windows are in place.
	joined := sc.wire > 0 && lx == 0 && rightFull
	tee := 0
	if joined {
		tee = tw / 2
	}
	dim := func(c color.Color) color.Color { return mix(c, th.line, sc.fade) }

	// Each title bar names the workspace its agent is in, but only when both
	// bars have room for it: the two windows always match.
	const yourTitle, theirTitle = "Your agent", "Colleague's agent"
	yourPlace, theirPlace := demoYourRepo, demoTheirRepo
	if tw-2 < 9+len(theirTitle)+len(theirPlace)+1 {
		yourPlace, theirPlace = "", ""
	}

	// The packet's position, 0 at your terminal and 1 at the colleague's.
	pk := -1.0
	if sc.packet != 0 && !m.noMotion {
		pk = math.Max(0, math.Min(1, m.packet.pos))
		if sc.packet < 0 {
			pk = 1 - pk
		}
	}

	// Yours.
	leftRows := m.termRows(sc.left, tw-4, rows, sc.fade, th.violet)
	linkRow := len(leftRows) + 2 // the row of the newest line inside the box
	for len(leftRows) < rows {
		leftRows = append(leftRows, "")
	}
	left := m.termBox(yourTitle, yourPlace, leftRows, tw,
		dim(mix(th.line, th.violet, 0.6)), th.violet, sc.fade, tee)
	layers := []*lipgloss.Layer{lipgloss.NewLayer(strings.Join(left, "\n")).X(lx).Y(0)}
	cards = append(cards, image.Rect(lx, 0, lx+tw, H))

	// The colleague's: it grows out of the centre of its half.
	if pop > 0.06 {
		w, h := rw, rh
		edge := dim(mix(th.line, th.pink, 0.6))
		var right []string
		if rightFull {
			rightRows := m.termRows(sc.right, tw-4, rows, sc.fade, th.pink)
			for len(rightRows) < rows {
				rightRows = append(rightRows, "")
			}
			right = m.termBox(theirTitle, theirPlace, rightRows, tw, edge, th.pink, sc.fade, tee)
		} else {
			right = box("", make([]string, h-2), w, edge)
		}
		x, y := rx+(tw-w)/2, (H-h)/2
		layers = append(layers, lipgloss.NewLayer(strings.Join(right, "\n")).X(x).Y(y).Z(1))
		cards = append(cards, image.Rect(x, y, x+w, y+h))
	}

	// The line through the middle: ◆───◆, with a spark for each message.
	mid := 3 + rows/2
	if joined {
		layers = append(layers, lipgloss.NewLayer(m.viewLink(rx-tw, sc, pk)).X(tw).Y(mid).Z(1))
	}

	// The link in flight.
	if sc.chip && !m.noMotion {
		p := math.Max(0, math.Min(1, m.chip.pos))
		x0, y0 := float64(lx+4), float64(linkRow)
		x1, y1 := float64(rx+4), 3.0
		x := x0 + (x1-x0)*p
		y := y0 + (y1-y0)*p - math.Sin(math.Pi*p)
		chip := lipgloss.NewStyle().Bold(true).Foreground(th.onAccent).Background(th.amber).Padding(0, 1).Render(demoLink)
		layers = append(layers, lipgloss.NewLayer(chip).
			X(max(0, min(W-len(demoLink)-2, int(math.Round(x))-1))).
			Y(max(0, min(H-1, int(math.Round(y))))).Z(2))
	}

	// The bracket underneath, hanging from both terminals.
	if joined {
		layers = append(layers, lipgloss.NewLayer(m.viewBridge(rx+1, sc, pk)).X(tw/2).Y(H))
	}

	canvas := lipgloss.NewCanvas(W, H+1).Compose(lipgloss.NewCompositor(layers...))
	out := strings.Split(canvas.Render(), "\n")
	for len(out) < H+1 {
		out = append(out, "")
	}
	out = out[:H+1]
	for i, l := range out {
		out[i] = padTo(l, W)
	}
	return out, cards
}

// viewLink is the transferring connector between the two terminals. While
// they connect it is a faint dashed line. Connected, it is ◆───◆. When a
// message crosses, a bright spark runs along it with a gradient trail and the
// end it is heading for lights up.
func (m *model) viewLink(n int, sc scene, pk float64) string {
	th := m.th
	rest := mix(th.line, th.violet, 0.45)
	var b strings.Builder
	for i := 0; i < n; i++ {
		f := float64(i) / float64(max(1, n-1))
		glyph, c, bold := "─", rest, false
		if sc.wire < 2 {
			glyph, c = "╌", th.line
		} else if i == 0 || i == n-1 {
			glyph, c = "◆", mix(th.line, th.brandAt(f), 0.75)
		}
		if pk >= 0 {
			d := math.Abs(float64(i) - pk*float64(n-1))
			switch {
			case d < 0.5:
				glyph, c, bold = "●", th.white, true
				if i == 0 || i == n-1 {
					glyph = "◆"
				}
			case d < 3.5:
				c = mix(th.brandAt(f), rest, d/3.5)
				if glyph == "─" {
					glyph = "━"
				}
			}
		}
		b.WriteString(lipgloss.NewStyle().Foreground(mix(c, th.line, sc.fade)).Bold(bold).Render(glyph))
	}
	return b.String()
}

// viewBridge is the bracket under the two terminals: ╰──── Agent Chat ────╯.
// It rests in a quiet line colour. When a message travels, a violet to orange
// glow follows it along the bracket and the name lights up.
func (m *model) viewBridge(n int, sc scene, pk float64) string {
	th := m.th
	label := []rune(" " + brandName + " ")
	ls := (n - len(label)) / 2
	rest := mix(th.line, th.violet, 0.3)
	if sc.wire < 2 {
		rest = th.line
	}
	var b strings.Builder
	for i := 0; i < n; i++ {
		f := float64(i) / float64(max(1, n-1))
		glow := 0.0
		if pk >= 0 {
			d := (float64(i) - pk*float64(n-1)) / 7
			glow = math.Exp(-d * d)
		}
		c := mix(rest, th.brandAt(f), glow)
		glyph, bold := "─", false
		switch {
		case i == 0:
			glyph = "╰"
		case i == n-1:
			glyph = "╯"
		case i >= ls && i < ls+len(label) && n > len(label)+4:
			glyph = string(label[i-ls])
			c = mix(th.muted, th.brandAt(f), math.Max(glow, b2f(pk >= 0)*0.6))
			if sc.wire < 2 {
				c = th.faint
			}
			bold = pk >= 0
		case glow > 0.55:
			glyph = "━"
		case sc.wire < 2:
			glyph = "╌"
		}
		b.WriteString(lipgloss.NewStyle().Foreground(mix(c, th.line, sc.fade)).Bold(bold).Render(glyph))
	}
	return b.String()
}
