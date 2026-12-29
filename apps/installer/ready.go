package main

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"sort"
	"strings"

	"charm.land/bubbles/v2/spinner"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// 5 · Ready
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
	installed := m.installedNote(W, wide)
	m.cards = nil

	// Above Next Step: the tracker, breathing room, and the two terminals with
	// their title bars and chrome divider, followed by a gap before the Next
	// Step box.
	maxRows, air, afterGap := 7, 0, 1
	if wide {
		maxRows, air, afterGap = 12, 2, 1
	}
	// Height budget: headline+blanks (len(out)) + tracker (1) + air +
	// demo box chrome (4: top border, title bar, divider, bottom border) +
	// afterGap + Next Step (len(next)) + installed note (len(installed)).
	rows := min(maxRows, bodyH-len(out)-1-air-4-afterGap-len(next)-len(installed))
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
		for i := 0; i < afterGap; i++ {
			out = append(out, "")
		}
	case bodyH-len(out)-len(next)-len(installed) >= 2:
		out = append(out, center(th.mute.Render(clip("Your agent replies with a link. Send it to a colleague.", W)), W), "")
	}

	m.copyRect = image.Rect(0, len(out), W, len(out)+len(next))
	m.cards = append(m.cards, m.copyRect)
	from := len(out)
	out = append(out, next...)
	out = append(out, installed...)
	// Next Step (with its caption) slides up into place from below.
	return block{lines: out, w: W, slideFrom: from, slideBy: int(math.Round(math.Max(0, m.nsSlide.pos)))}
}

// nextStepPadX is the horizontal inner padding shared by the Next Step box
// and the quiet installed-harnesses caption aligned underneath it.
func nextStepPadX(W int, wide bool) int {
	switch {
	case wide:
		return 3
	case W < 62:
		return 1 // keeps the prompt on one line a little longer
	default:
		return 2
	}
}

// installedNote lists the harnesses connected on this PC in alphabetical order
// in quiet dark text directly beneath the Next Step box, left-aligned with its
// title and copy and wrapping left-to-right when there are many harnesses.
func (m *model) installedNote(W int, wide bool) []string {
	var names []string
	for _, c := range m.clients {
		if m.baseline[c.ID] {
			names = append(names, c.Name())
		}
	}
	padX := nextStepPadX(W, wide)
	indent := 1 + padX
	inner := max(8, W-2-padX*2)
	lead := strings.Repeat(" ", indent)
	var text string
	switch {
	case len(names) == 0 && len(m.clients) > 0 && !m.demo:
		text = "No coding harness is connected yet. Run " + brandCLI + " doctor or set up again."
	case len(m.apply.failures) > 0 && !m.demo:
		text = "Resolve the failed checks shown on exit, or run " + brandCLI + " doctor."
	case len(names) == 0:
		return nil
	default:
		sort.Slice(names, func(i, j int) bool {
			li, lj := strings.ToLower(names[i]), strings.ToLower(names[j])
			if li != lj {
				return li < lj
			}
			return names[i] < names[j]
		})
		text = "Installed on " + strings.Join(names, ", ")
	}
	var out []string
	for _, line := range wrap(text, inner) {
		out = append(out, padTo(lead+m.th.dim.Render(line), W))
	}
	return out
}

// viewHeadline leads the page. As it arrives, one soft highlight sweeps
// across it, left to right, and is gone.
func (m *model) viewHeadline() string {
	th := m.th
	headline := brandName + " is ready on this PC"
	if m.readyDegraded() {
		headline = brandName + " needs attention on this PC"
	}
	runes := []rune(headline)
	sweep := -1.0
	if !m.noMotion && m.stepFrame < 110 {
		sweep = float64(m.stepFrame)*0.5 - 10
	}
	var b strings.Builder
	for i, r := range runes {
		c := th.brandAt(float64(i) / float64(max(1, len(runes)-1)))
		if sweep >= 0 {
			d := (float64(i) - sweep) / 3.5
			c = mix(c, th.white, 0.8*math.Exp(-d*d))
		}
		b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(c).Render(string(r)))
	}
	return b.String()
}

const nextStepLabel = "Next Step"

// viewNextStep is the hero: a box with a rainbow border that slowly travels
// round it (Lip Gloss border blending), ONE Next step badge, the exact prompt
// on a single unbroken line, and the copy button.
func (m *model) viewNextStep(W int, wide, compact bool) []string {
	th := m.th
	n := lipgloss.NewStyle
	padX := nextStepPadX(W, wide)
	inner := W - 2 - padX*2

	guide := th.body.Render("Copy and paste the message below to ") + th.strong.Render("one of your agents:")

	// Plain bold text for the top-border title (no gradient or pill background).
	title := th.strong.Render(nextStepLabel)

	// The prompt sits on one line whenever the window allows it, wearing the
	// brand gradient fill flanked by quiet quote marks outside the gradient.
	var prompt []string
	wrapped := wrap(sharePrompt, max(8, inner-6))
	lw := 0
	for _, l := range wrapped {
		lw = max(lw, ansi.StringWidth(l))
	}
	quote := th.mute.Render("\"")
	for idx, l := range wrapped {
		runes := []rune(" " + padTo(l, lw) + " ")
		var pb strings.Builder
		for i, r := range runes {
			f := float64(i) / float64(max(1, len(runes)-1)) * 0.72
			bg := m.popColor("copied", th.brandAt(f))
			pb.WriteString(n().Bold(true).Foreground(th.onAccent).Background(bg).Render(string(r)))
		}
		left, right := "  ", ""
		if idx == 0 {
			left = quote + " "
		}
		if idx == len(wrapped)-1 {
			right = " " + quote
		}
		prompt = append(prompt, left+pb.String()+right)
	}

	// Right-aligned Charm keyboard hint matching the footer hierarchy: bold
	// white keycap against muted grey copy (no button chrome, keeping native
	// mouse text selection intact).
	hint := th.gradientText("→", true) + " " + th.mute.Render("Press ") +
		th.keycap.Render("c") + th.mute.Render(" to copy")
	pill := hint
	if p := m.copied.pos; p > 0.12 {
		pad := strings.Repeat(" ", max(0, min(3, int(math.Round(p*2)))))
		copied := n().Bold(true).Foreground(th.onAccent).Background(m.popColor("copied", th.pink)).
			Render(pad + "✓ Copied!" + pad)
		pill = copied + "  " + hint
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
	// Embed the Next Step title directly into the top border line.
	if len(lines) > 0 {
		tStr := " " + title + " "
		tw := ansi.StringWidth(tStr)
		col := max(2, padX)
		if col+tw < W-1 {
			lines[0] = ansi.Cut(lines[0], 0, col) + tStr + ansi.Cut(lines[0], col+tw, W)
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
	demoAsk          = "Share this session on " + brandName
	demoLink         = "agentchat.app/s/k7f2"
	demoShared       = "Send this link: " + demoLink
	demoConnected    = "Connected over " + brandName
	demoColleagueAsk = "Share our onboarding flow research summary and designs."
	demoYourRepo     = "crm-platform"
	demoTheirRepo    = "feature-research"

	demoShowAt            = 30                                          // your terminal waits half a second, then fades in
	demoShowFrames        = 24                                          // over this long
	demoTypeAt            = demoShowAt + demoShowFrames + 6             // you start typing
	demoTypeStep          = 3                                           // frames per character
	demoSendAt            = demoTypeAt + len(demoAsk)*demoTypeStep + 18 // you press enter
	demoReplyAt           = demoSendAt + 55                             // your agent streams back the link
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
	demoFadeAt            = demoMsg3At + len(demoTalk3)*demoStreamNum/demoStreamDen + 240          // hold the finished frame 4 s after the last reply streams in
	demoFadeFrames        = 36                                                                     // then everything fades out together
	demoGoneFrames        = 60                                                                     // and the area stays empty for a second
	demoLoop              = demoFadeAt + demoFadeFrames + demoGoneFrames
	demoHop               = 46 // frames a message takes to cross to the other terminal

	// Agent replies stream in a word at a time, a little brisker than a
	// person types: demoStreamNum/demoStreamDen frames a character.
	demoStreamNum, demoStreamDen = 5, 4

	demoTalk1 = "Sent summary and prototype files."
	demoTalk2 = "Got the spec. Checked the CRM repo: we can reuse the intake route and add co-owner signing."
	demoTalk3 = "Great. Sharing the edge-case notes and screen copy next."
)

// demoStream is how much of an agent's reply has streamed in by frame t
// when it started at frame at: whole words, the way a model streams tokens,
// and whether it is still going.
func demoStream(text string, t, at int) (string, bool) {
	n := (t - at) * demoStreamDen / demoStreamNum
	if n >= len(text) {
		return text, false
	}
	if n <= 0 {
		return "", true
	}
	cut := strings.LastIndexByte(text[:n+1], ' ')
	if cut < 0 {
		return "", true
	}
	return text[:cut], true
}

// demoTalk is the exchange between the two agents.
var demoTalk = [3]struct {
	at        int
	fromRight bool // spoken by the colleague's agent
	text      string
}{
	{demoMsg1At, true, demoTalk1},
	{demoMsg2At, false, demoTalk2},
	{demoMsg3At, true, demoTalk3},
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
	fade        float64 // 0 → 1 as the loop ends: everything fades to the background
	show        float64 // 0 → 1 as your terminal first fades in
	gone        bool    // the demo area is empty, between loops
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
		text, going := demoStream(demoShared, t, demoReplyAt)
		s.left = append(s.left, termLine{kind: lineAgent, text: text, cursor: going})
	case t >= demoSendAt:
		s.left = append(s.left, termLine{kind: lineSpin, text: "Sharing via MCP…"})
	}

	// The colleague's agent, in the research workspace.
	s.rightOpen = t >= demoOpenAt && t < demoFadeAt+demoFadeFrames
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
		text, going := demoStream(msg.text, t, msg.at)
		line := termLine{kind: lineAgent, text: text, cursor: going}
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
	switch {
	case t < demoShowAt:
	case t < demoShowAt+demoShowFrames:
		s.show = float64(t-demoShowAt) / demoShowFrames
	default:
		s.show = 1
	}
	if t >= demoFadeAt {
		s.fade = math.Min(1, float64(t-demoFadeAt)/demoFadeFrames)
	}
	s.gone = t < demoShowAt || t >= demoFadeAt+demoFadeFrames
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
	m.nsSlide.set(float64(m.height))
	if m.noMotion {
		m.demoT = demoRest
		m.termPop.set(1)
		m.nsSlide.set(0)
	}
}

func (m *model) advanceDemo() {
	if m.noMotion {
		return
	}
	m.demoT++
	if m.demoT >= demoLoop {
		// A second of empty space has passed: your terminal fades in again.
		m.demoT = demoShowAt
		m.termPop.set(0)
	}
	// Next Step slides up from below a moment after the headline.
	if m.demoT >= 8 {
		m.nsSlide.target = 0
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
// terminal scrolls. Distinct beats are separated by a blank line when the
// window has height for it, keeping the icons calm and uniform.
func (m *model) termRows(lines []termLine, w, rows int, fade float64) []string {
	th := m.th
	bg := m.demoBg()
	tone := func(c color.Color) lipgloss.Style {
		return lipgloss.NewStyle().Foreground(mix(c, bg, fade))
	}
	spaced := rows >= 8
	var out []string
	for idx, l := range lines {
		if spaced && idx > 0 {
			prev := lines[idx-1].kind
			// Keep a pasted link tightly paired with its immediate connecting/connected line.
			paired := prev == lineUser && (l.kind == lineOK || l.kind == lineSpin)
			if !paired {
				out = append(out, "")
			}
		}
		var prefix, cont string
		text := tone(th.text)
		wrapW := max(8, w)
		switch l.kind {
		case lineUser:
			prefix, cont = fadeEmoji("👤", fade)+" ", "   "
			wrapW = max(8, w-3)
		case lineAgent:
			prefix, cont = fadeEmoji("🤖", fade)+" ", "   "
			wrapW = max(8, w-3)
		case lineSpin:
			f := spinner.MiniDot.Frames
			prefix, cont = " "+tone(th.muted).Render(f[(m.frame/5)%len(f)])+" ", "   "
			text = tone(th.muted)
			wrapW = max(8, w-3)
		case lineOK:
			prefix, cont = " "+tone(th.muted).Render("✓")+" ", "   "
			text = tone(th.muted)
			wrapW = max(8, w-3)
		}
		link := tone(th.amber).Underline(true)
		if l.flash > 0 {
			bg := mix(th.surface, th.violet, l.flash*0.7)
			text, link = text.Background(bg), link.Background(bg).Underline(false)
		}
		parts := []string{""}
		if l.text != "" {
			parts = wrap(l.text, wrapW)
		}
		for i, p := range parts {
			row := cont
			if i == 0 {
				row = prefix
			}
			if at := strings.Index(p, demoLink); at >= 0 {
				row += text.Render(p[:at]) + link.Render(demoLink) + text.Render(p[at+len(demoLink):])
			} else {
				row += text.Render(p)
			}
			if l.cursor && i == len(parts)-1 && (m.frame/28)%2 == 0 && ansi.StringWidth(p) < wrapW {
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

// fadeEmoji is a two-cell emoji as its terminal fades towards the
// background (fade 0 to 1). An emoji keeps its own colours, so it cannot be
// blended like text: it holds full while the box is mostly there, goes faint
// through the middle, and gives way to two blanks once the box has mostly
// gone, so it never hangs on bright over a terminal that is not there yet.
func fadeEmoji(e string, fade float64) string {
	switch {
	case fade >= 0.62:
		return "  "
	case fade >= 0.3:
		return "\x1b[2m" + e + "\x1b[22m"
	}
	return e
}

// termBox frames rows as a small terminal window: a title bar with the three
// window dots, the title and the workspace it is open in, a chrome divider,
// then the screen.
func (m *model) termBox(title, place string, rows []string, w int, edge, accent color.Color, fade float64) []string {
	th := m.th
	bg := m.demoBg()
	tone := func(c color.Color) color.Color { return mix(c, bg, fade) }
	bs := lipgloss.NewStyle().Foreground(edge)
	bar := lipgloss.NewStyle().Background(mix(th.surface, bg, fade))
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
	div := lipgloss.NewStyle().Foreground(mix(mix(edge, th.line, 0.35), bg, fade)).Render(strings.Repeat("▔", inner))
	out = append(out, bs.Render("│")+div+bs.Render("│"))
	for _, r := range rows {
		out = append(out, bs.Render("│")+" "+padTo(r, inner-2)+" "+bs.Render("│"))
	}
	return append(out, bs.Render("╰"+strings.Repeat("─", inner)+"╯"))
}

// viewDemo composes the miniature with the Lip Gloss compositor. Your
// terminal starts alone in the middle. When the colleague's terminal opens
// (one spring) yours glides aside to make room, and the link hops across the
// gap (a second spring) and is pasted in one piece. Once they are connected a
// line joins them through the middle, and every message lights it as it
// crosses (a third spring).
func (m *model) viewDemo(W, rows int) (lines []string, cards []image.Rectangle) {
	th := m.th
	const gap = 6
	tw := (W - gap) / 2
	H := rows + 4 // top edge, title bar, chrome divider, the screen, bottom edge
	sc := demoScene(m.demoT)
	if sc.gone && !m.noMotion {
		// Before your terminal fades in, and for a second between loops,
		// the demo area is simply empty.
		out := make([]string, H)
		for i := range out {
			out[i] = strings.Repeat(" ", W)
		}
		return out, nil
	}
	bg := m.demoBg()
	fadeL := math.Max(sc.fade, 1-sc.show) // your terminal also fades in at first
	// A terminal's border flashes as a message lands in it.
	landed := func(right bool) float64 {
		p := 0.0
		at := func(t0 int) {
			if age := m.demoT - t0; age >= 0 && age < 30 && !m.noMotion {
				p = math.Max(p, 1-float64(age)/30)
			}
		}
		if right {
			at(demoPasteAt)
		}
		for _, msg := range demoTalk {
			if msg.fromRight != right {
				at(msg.at + demoHop)
			}
		}
		return p
	}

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
	// The connector only exists once both windows are in place.
	joined := sc.wire > 0 && lx == 0 && rightFull
	dim := func(c color.Color) color.Color { return mix(c, bg, sc.fade) }

	// Each title bar names the workspace its agent is in, but only when both
	// bars have room for it: the two windows always match.
	const yourTitle, theirTitle = "Your Agent", "Colleague's Agent"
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
	leftRows := m.termRows(sc.left, tw-4, rows, fadeL)
	linkRow := len(leftRows) + 2 // the row of the newest line inside the box
	for len(leftRows) < rows {
		leftRows = append(leftRows, "")
	}
	left := m.termBox(yourTitle, yourPlace, leftRows, tw,
		mix(mix(mix(th.line, th.violet, 0.6), th.white, 0.55*landed(false)), bg, fadeL), th.violet, fadeL)
	layers := []*lipgloss.Layer{lipgloss.NewLayer(strings.Join(left, "\n")).X(lx).Y(0)}
	cards = append(cards, image.Rect(lx, 0, lx+tw, H))

	// The colleague's: it grows out of the centre of its half.
	if pop > 0.06 {
		w, h := rw, rh
		edge := dim(mix(mix(th.line, th.pink, 0.6), th.white, 0.55*landed(true)))
		var right []string
		if rightFull {
			rightRows := m.termRows(sc.right, tw-4, rows, sc.fade)
			for len(rightRows) < rows {
				rightRows = append(rightRows, "")
			}
			right = m.termBox(theirTitle, theirPlace, rightRows, tw, edge, th.pink, sc.fade)
		} else {
			right = box("", make([]string, h-2), w, edge)
		}
		x, y := rx+(tw-w)/2, (H-h)/2
		layers = append(layers, lipgloss.NewLayer(strings.Join(right, "\n")).X(x).Y(y).Z(1))
		cards = append(cards, image.Rect(x, y, x+w, y+h))
	}

	// The bridge through the gap: a braided current, a comet per message.
	mid := 3 + rows/2
	if joined {
		layers = append(layers, lipgloss.NewLayer(strings.Join(m.viewBridge(rx-tw, sc, pk), "\n")).X(tw).Y(mid-1).Z(1))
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

	canvas := lipgloss.NewCanvas(W, H).Compose(lipgloss.NewCompositor(layers...))
	out := strings.Split(canvas.Render(), "\n")
	for len(out) < H {
		out = append(out, "")
	}
	out = out[:H]
	for i, l := range out {
		out[i] = padTo(l, W)
	}
	return out, cards
}

// demoBg is the terminal's background, the colour the demo fades into.
func (m *model) demoBg() color.Color {
	b := m.bgColor()
	return color.RGBA{R: b.r, G: b.g, B: b.b, A: 255}
}

// viewBridge is the link between the two terminals: three rows of braille
// across the gap. While they connect, a faint dashed strand with a bead
// running along it. Connected, two strands braid across, pinched at the
// ends, with a soft current flowing the way the last message went. A message
// rides it as a bright comet with a tapering tail through the brand colours.
func (m *model) viewBridge(n int, sc scene, pk float64) []string {
	th := m.th
	var l loomLayer
	l.reset(n, 3)
	W, cy := float64(2*n), 6.0
	t := float64(m.frame) / fps
	if m.noMotion {
		t = 0 // at rest, one pose
	}
	violet, orchid, pink, amber := toRGB(th.violet), rgb{0xD9, 0x6B, 0xFF}, toRGB(th.pink), toRGB(th.amber)
	if !th.dark {
		orchid = rgb{0xA2, 0x3B, 0xD0}
	}
	dir := 1.0
	if sc.packet < 0 {
		dir = -1
	}
	if sc.wire < 2 {
		for x := 0; x < 2*n; x++ {
			if x%3 == 0 {
				l.dot(float64(x), cy, violet, 0.35)
			}
		}
		l.dot(math.Mod(t*0.7, 1)*W, cy, pink, 0.9)
	} else {
		for x := 0.0; x < W; x += 0.5 {
			f := x / W
			pinch := math.Sin(f * math.Pi)
			flow := 0.5 + 0.5*math.Sin(f*14-dir*t*5)
			for k := 0; k < 2; k++ {
				y := cy + 3.2*pinch*math.Sin(f*math.Pi*2+float64(k)*math.Pi+t*1.6)
				l.dot(x, y, violet.mix(orchid, f).mix(pink, 0.4*flow), 0.3+0.35*flow)
			}
		}
		for _, x := range []float64{0, W - 1} {
			l.dot(x, cy, orchid, 0.9)
			l.dot(x, cy-1, orchid, 0.6)
			l.dot(x, cy+1, orchid, 0.6)
		}
	}
	if pk >= 0 {
		head := pk * (W - 1)
		for k := 0; k < 16; k++ {
			x := head - dir*float64(k)*0.9
			if x < 0 || x >= W {
				continue
			}
			fade := 1 - float64(k)/16
			c := ramp(fade, violet, orchid, pink, amber)
			if th.dark {
				c = c.mix(toRGB(th.white), 0.45*fade*fade*fade)
			}
			f := x / W
			for kk := 0; kk < 2; kk++ {
				y := cy + 3.2*math.Sin(f*math.Pi)*math.Sin(f*math.Pi*2+float64(kk)*math.Pi+t*1.6)
				l.dot(x, y, c, math.Pow(fade, 1.2))
			}
			if k < 2 {
				l.dot(x, cy, c, 1)
				l.dot(x, cy-1, c, 0.9)
				l.dot(x, cy+1, c, 0.9)
			}
		}
	}
	bg := m.bgColor()
	out := make([]string, 3)
	for y := 0; y < 3; y++ {
		var b strings.Builder
		for x := 0; x < n; x++ {
			i := y*n + x
			if l.bits[i] == 0 {
				b.WriteByte(' ')
				continue
			}
			c := bg.mix(l.col[i], math.Min(1, 0.25+0.85*float64(l.ink[i]))*(1-sc.fade))
			fmt.Fprintf(&b, "\x1b[38;2;%d;%d;%dm%c\x1b[m", c.r, c.g, c.b, rune(0x2800+int(l.bits[i])))
		}
		out[y] = b.String()
	}
	return out
}
