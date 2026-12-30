package main

import (
	"fmt"
	"math"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// ─────────────────────────────────────────────────────────────────────────────
// 1 · Welcome
// ─────────────────────────────────────────────────────────────────────────────

const (
	welcomeTaglineAt = 30
	welcomeCTAAt     = 58
	welcomeTypeStep  = 2 // frames per typed character
	welcomeCTA       = "enter to set up on this computer"
	welcomeTagline   = "Let your AI agents talk to your teammates' agents."

	updateReviewCTA     = "Press Enter to see updates"
	updateReviewTagline = "What's new in " + brandName + "."
)

func (m *model) welcomeCTAText() string {
	if m.updateReview {
		return updateReviewCTA
	}
	return welcomeCTA
}

func (m *model) welcomeTaglineText() string {
	if m.updateReview {
		return updateReviewTagline
	}
	return welcomeTagline
}

// welcomeTyped is how many characters of the call to action are on screen.
func (m *model) welcomeTyped() int {
	n := len([]rune(m.welcomeCTAText()))
	if m.noMotion {
		return n
	}
	return max(0, min(n, (m.welcomeFrame-welcomeCTAAt)/welcomeTypeStep))
}

// welcomeMark is where the big wordmark's top-left cell sits on screen, and
// whether this window has room for it at all. The opening pulse draws the
// wordmark in the same cells, so the two line up exactly.
func (m *model) welcomeMark() (x, y int, ok bool) {
	cw, mx := m.column()
	bodyH := m.height - 4
	ww := wordmarkWidth(brandWordmark)
	if cw < ww || bodyH < 12 {
		return 0, 0, false
	}
	const rows = wordmarkRows + 5 // wordmark, gap, tagline, two gaps, CTA
	return mx + (cw-ww)/2, 2 + (bodyH-rows)/2, true
}

func (m *model) viewWelcome(cw, bodyH int) block {
	th := m.th
	wf := m.welcomeFrame
	if m.noMotion {
		wf += 10000
	}
	var out []string

	ww := wordmarkWidth(brandWordmark)
	if cw >= ww && bodyH >= 12 {
		offs := make([]float64, len(m.letters))
		for i, s := range m.letters {
			offs[i] = -math.Abs(s.pos) // reflect: letters bounce on the floor
		}
		shimmer := -1.0
		if wf > 150 && !m.noMotion {
			if x := float64((wf-150)%360)*1.5 - 14; x < float64(ww)+22 {
				shimmer = x
			}
		}
		mark := renderWordmark(th, brandWordmark, wordmarkRows, offs, shimmer)
		if m.intro.on && m.intro.kind == introPulse {
			// The opening pulse is uncovering the page: the wordmark glows
			// white where the wave has just left and cools as it moves on.
			x0, y0, _ := m.welcomeMark()
			_, trail := introFronts(m.intro.frame)
			mark = renderWordmarkGlow(th, brandWordmark, wordmarkRows, func(cx, row int) float64 {
				return introWake(trail, x0+cx, y0+row, m.width, m.height)
			})
		}
		if m.hideMark {
			// The spring intro draws the wordmark pixel by pixel. Its cells
			// hold an empty braille pattern meanwhile: invisible, but still
			// the page, so the backdrop gives way exactly as it will after.
			mark = mark[:0]
			for _, line := range wordmarkCells(brandWordmark, wordmarkRows) {
				mark = append(mark, strings.Map(func(r rune) rune {
					if r == ' ' {
						return r
					}
					return '\u2800'
				}, string(line)))
			}
		}
		for _, l := range mark {
			out = append(out, center(l, cw))
		}
	} else {
		out = append(out, center(th.gradientText(brandName, true), cw))
	}
	out = append(out, "")

	tag := ""
	if wf >= welcomeTaglineAt {
		f := math.Min(1, float64(wf-welcomeTaglineAt)/22)
		tag = lipgloss.NewStyle().Foreground(mix(th.line, th.text, f)).Render(m.welcomeTaglineText())
	}
	out = append(out, center(tag, cw), "", "")
	out = append(out, center(m.viewWelcomeCTA(), cw))
	return block{lines: out, w: cw}
}

// viewWelcomeCTA types the call to action in, one character at a time, then
// lets the closing chevron spring into place beside it. The line keeps one
// width throughout, so nothing shifts while it types.
func (m *model) viewWelcomeCTA() string {
	th := m.th
	ctaStr := m.welcomeCTAText()
	cta := []rune(ctaStr)
	n := m.welcomeTyped()
	hiStart, hiEnd := 0, 5
	if m.updateReview {
		hiStart, hiEnd = 6, 11 // "Enter" in "Press Enter to see updates"
	}
	const room = ctaArrowPark + 2 // cells kept after the text for the chevron
	var b strings.Builder
	for i := 0; i < n; i++ {
		if i >= hiStart && i < hiEnd {
			b.WriteString(th.accent.Bold(true).Render(string(cta[i])))
		} else {
			b.WriteString(th.mute.Render(string(cta[i])))
		}
	}
	switch {
	case n == 0 && (m.welcomeFrame < welcomeCTAAt && !m.noMotion):
		// nothing yet
	case n < len(cta):
		b.WriteString(lipgloss.NewStyle().Foreground(th.violet).Render("▏"))
	default:
		off := 0
		if !m.noMotion {
			off = min(ctaArrowPark, int(math.Round(math.Abs(m.ctaArrow.pos))))
		}
		warm := 0.5 - 0.5*math.Cos(float64(m.frame)*0.045)
		if m.noMotion {
			warm = 1
		}
		arrow := lipgloss.NewStyle().Bold(true).Foreground(mix(th.violet, th.amber, warm)).Render("›")
		b.WriteString(strings.Repeat(" ", 1+off) + arrow)
	}
	return padTo(b.String(), len(cta)+room)
}

// ─────────────────────────────────────────────────────────────────────────────
// 2 · Sign in
// ─────────────────────────────────────────────────────────────────────────────

// signInRows keeps the page the same height in every phase, so nothing jumps
// when the URL field opens or the connection track appears.
const signInRows = 13

func (m *model) viewSignIn(cw, bodyH int) block {
	th := m.th
	bw := min(cw, 58)
	var out []string

	switch m.signPhase {
	case signLoading:
		out = []string{
			center(th.title.Render("Sign in"), bw),
			center(m.spin()+" "+th.mute.Render("Checking this PC…"), bw),
		}

	case signChoose:
		out = m.heading("Sign in", "Your browser opens to sign in or create an account.", bw)
		out = append(out, "", center(m.cta("Press enter to open your browser"), bw))

	case signConnecting:
		out = []string{
			center(th.title.Render("Sign in"), bw),
			center(m.spin()+" "+th.mute.Render(m.signStatus), bw),
			"",
			center(m.viewWire(bw), bw),
		}
		if m.signManual && m.signURL != "" {
			// No browser could be opened here (a headless or remote
			// machine): show where to go and the code to confirm.
			out = append(out, "", center(th.body.Render("Open this link in any browser:"), bw))
			for _, l := range hardWrap(oneLine(m.signURL), bw) {
				out = append(out, center(th.code.Underline(true).Render(l), bw))
			}
			if m.signCode != "" {
				out = append(out, center(th.mute.Render("Confirm the code ")+th.strong.Render(oneLine(m.signCode)), bw))
			}
		}

	case signError:
		title := "Sign-in did not finish"
		if !m.statusKnown {
			title = "Could not check this PC"
		}
		out = []string{center(th.warn.Bold(true).Render("!")+" "+th.title.Render(title), bw), ""}
		msg := wrap(m.signErr, bw-4)
		if len(msg) > 3 {
			msg = append(msg[:2], clip(strings.Join(msg[2:], " "), bw-4))
		}
		for _, l := range msg {
			out = append(out, shiftLine(center(th.mute.Render(l), bw), int(math.Round(m.shake.pos)), bw))
		}
		out = append(out, "", center(m.cta("Press enter to try again"), bw))

	case signDone:
		tick := lipgloss.NewStyle().Foreground(m.popColor("signin", th.green)).Bold(true).Render("✓")
		out = []string{
			center(tick+" "+th.title.Render("Signed in"), bw),
			"",
		}
		for _, l := range m.viewSignGreeting(bw) {
			out = append(out, center(l, bw))
		}
		// The track has done its job: the greeting and the vortex breathe.
		out = append(out, "", center(m.cta("Press enter to continue"), bw))
	}

	// Every other phase sits in the middle of the same fixed-height page.
	top := max(0, (signInRows-len(out))/2)
	page := make([]string, 0, signInRows)
	for i := 0; i < top; i++ {
		page = append(page, "")
	}
	page = append(page, out...)
	for len(page) < signInRows {
		page = append(page, "")
	}
	return block{lines: page, w: bw}
}

// signGreetingLines builds the two-line signed-in welcome copy, clipping each
// line cleanly for narrow terminals.
func (m *model) signGreetingLines(bw int) [2]string {
	line1 := "Welcome to the singularity."
	if who := strings.TrimSpace(m.signAccount); who != "" {
		line1 = "Welcome to the singularity, " + who + "."
	}
	const line2 = "I hope you're enjoying your stay."
	lim := max(12, bw-10)
	return [2]string{clip(line1, lim), clip(line2, lim)}
}

const (
	signGreetDelay = 10 // frames before the greeting starts typing
	signGreetStep  = 2  // frames per typed rune
)

func (m *model) signGreetTyped(bw int) int {
	ls := m.signGreetingLines(bw)
	total := len([]rune(ls[0])) + len([]rune(ls[1]))
	if m.noMotion {
		return total
	}
	return max(0, min(total, (m.signGreetFrame-signGreetDelay)/signGreetStep))
}

// viewSignGreeting renders the two-line singularity greeting inside a sleek
// Lip Gloss rainbow-bordered plaque, typing one character at a time across
// both lines in the brand gradient while holding a fixed width.
func (m *model) viewSignGreeting(bw int) []string {
	th := m.th
	ls := m.signGreetingLines(bw)
	r0, r1 := []rune(ls[0]), []rune(ls[1])
	width := max(len(r0), len(r1))
	n := m.signGreetTyped(bw)

	// The gradient text sits straight on the terminal's own background,
	// left-aligned inside the rainbow border.
	renderLine := func(runes []rune, typed int, showCursor bool) string {
		var b strings.Builder
		b.WriteString("  ")
		for i := 0; i < typed; i++ {
			f := 0.0
			if len(runes) > 1 {
				f = float64(i) / float64(len(runes)-1)
			}
			b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(th.brandAt(f)).Render(string(runes[i])))
		}
		used := typed
		if showCursor {
			b.WriteString(lipgloss.NewStyle().Foreground(th.violet).Render("▏"))
			used++
		}
		if rem := width - used; rem > 0 {
			b.WriteString(strings.Repeat(" ", rem))
		}
		b.WriteString("  ")
		return b.String()
	}

	n0 := min(n, len(r0))
	n1 := max(0, n-len(r0))
	typing := !m.noMotion && m.signGreetFrame >= signGreetDelay && n < len(r0)+len(r1)
	cur0 := typing && n < len(r0)
	cur1 := typing && n >= len(r0)

	content := renderLine(r0, n0, cur0) + "\n" + renderLine(r1, n1, cur1)
	card := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForegroundBlend(th.violet, th.pink, th.coral, th.amber, th.coral, th.pink, th.violet).
		BorderForegroundBlendOffset(int(m.borderPhase))
	return strings.Split(card.Render(content), "\n")
}

// viewWire draws the line between this PC and Agent Chat. It is not on screen
// until sign-in starts: then it unfolds from the middle on a spring, and a
// dot rides a second spring back and forth along it while the browser does
// its part. Once signed in, the line fills in from both ends. The chevrons
// face inward, onto the line.
func (m *model) viewWire(bw int) string {
	th := m.th
	far := clip(m.signLabel(), 24)
	full := max(8, min(bw-17-lipgloss.Width(far), 30))
	open := m.wireOpen.pos
	if m.noMotion {
		open = 1
	}
	n := int(math.Round(open * float64(full)))
	n = max(0, min(full+2, n))
	label := lipgloss.NewStyle().Foreground(mix(th.line, th.text, math.Min(1, math.Max(0, open)*1.6)))

	var b strings.Builder
	b.WriteString(label.Render("This PC") + " " + lipgloss.NewStyle().Foreground(th.violet).Bold(true).Render("›") + " ")
	p := math.Max(0, math.Min(1, m.wire.pos)) * float64(max(1, n-1))
	half := math.Max(1, float64(n-1)/2)
	for i := 0; i < n; i++ {
		f := float64(i) / float64(max(1, n-1))
		switch m.signPhase {
		case signConnecting:
			d := math.Abs(float64(i) - p)
			switch {
			case d < 0.5:
				b.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(f)).Bold(true).Render("●"))
			case d < 6:
				b.WriteString(lipgloss.NewStyle().Foreground(mix(th.brandAt(f), th.line, d/6)).Render("━"))
			default:
				b.WriteString(th.rule.Render("╌"))
			}
		default:
			edge := math.Min(float64(i), float64(n-1-i)) / half
			if edge <= m.wireFill.pos {
				b.WriteString(lipgloss.NewStyle().Foreground(th.brandAt(f)).Render("━"))
			} else {
				b.WriteString(th.rule.Render("╌"))
			}
		}
	}
	b.WriteString(" " + lipgloss.NewStyle().Foreground(th.amber).Bold(true).Render("‹") + " " + label.Render(far))
	return b.String()
}

// ─────────────────────────────────────────────────────────────────────────────
// 3 · Tools: which harnesses to connect
// ─────────────────────────────────────────────────────────────────────────────

const toolsHeading = "Which harnesses would you like to connect to " + brandName + "?"

func (m *model) viewTools(cw, bodyH int) block {
	th := m.th
	bw := min(cw, max(46, lipgloss.Width(toolsHeading)))
	lw := min(bw, 36) // keep toggles close to harness names under the heading
	head := []string{center(th.title.Render(clip(toolsHeading, bw)), bw), ""}
	if bodyH >= 20 {
		head = append(head, "")
	}

	if !m.clientsKnown {
		body := center(m.spin()+" "+th.mute.Render("Looking for coding harnesses…"), bw)
		if m.clientsErr != "" {
			body = center(th.warn.Render(clip(m.clientsErr, bw)), bw)
		}
		return block{lines: append(head, body), w: bw}
	}

	det, more := m.detected(), m.others()
	rows := m.selectable()
	focusID := ""
	if m.cur < len(rows) {
		focusID = rows[m.cur].ID
	}
	section := func(label, tail string) string {
		l, t := th.label.Render(label), th.dim.Render(tail)
		return l + strings.Repeat(" ", max(1, lw-lipgloss.Width(l)-lipgloss.Width(t))) + t
	}
	line := func(c Client) string {
		on, focused, live := m.selected[c.ID], c.ID == focusID, c.Selectable()
		name := th.mute.Render(c.Name())
		switch {
		case !live:
			name = th.dim.Render(c.Name())
		case focused:
			name = th.strong.Render(c.Name())
		case on:
			name = th.body.Render(c.Name())
		}
		pos := b2f(on)
		if k := m.knobs[c.ID]; k != nil {
			pos = k.pos
		}
		left := m.arrow(focused) + name
		if c.Disabled {
			left += " " + th.dim.Render("(disabled)")
		} else if c.NeedsRepair() {
			left += " " + th.warn.Render("(repair)")
		}
		sw := pill(th, pos, live)
		l := left + strings.Repeat(" ", max(2, lw-lipgloss.Width(left)-lipgloss.Width(sw))) + sw
		if focused {
			l = shiftLine(l, int(math.Round(m.shake.pos)), lw)
		}
		return l
	}

	var list []string
	list = append(list, section("DETECTED ON THIS PC", ""))
	if len(det) == 0 {
		list = append(list, th.mute.Render("  None yet. Install one, then run setup again."))
	}
	for _, c := range det {
		list = append(list, line(c))
	}
	if len(more) > 0 && len(head)+len(list)+2+len(more) <= bodyH {
		list = append(list, "", section("ALSO SUPPORTED", "Not on this PC"))
		for _, c := range more {
			list = append(list, line(c))
		}
	}
	out := head
	pad := strings.Repeat(" ", (bw-lw)/2)
	for _, l := range list {
		out = append(out, pad+padTo(l, lw))
	}
	return block{lines: out, w: bw}
}

// ─────────────────────────────────────────────────────────────────────────────
// 4 · Attachments: single opt-in toggle
// ─────────────────────────────────────────────────────────────────────────────

const attachmentsToggleLabel = "Allow your agent to send file attachments when you ask"

type richSpan struct {
	text  string
	style lipgloss.Style
}

// wrapRich wraps styled text spans into self-contained ANSI lines of at most w
// visual cells so each line composites cleanly over the backdrop.
func wrapRich(w int, spans ...richSpan) []string {
	if w < 8 {
		w = 8
	}
	type token struct {
		word  string
		style lipgloss.Style
		w     int
	}
	var toks []token
	for _, sp := range spans {
		for _, word := range strings.Fields(sp.text) {
			toks = append(toks, token{word: word, style: sp.style, w: lipgloss.Width(word)})
		}
	}
	if len(toks) == 0 {
		return nil
	}
	var lines []string
	var cur strings.Builder
	curW := 0
	for _, tk := range toks {
		if curW > 0 && curW+1+tk.w > w {
			lines = append(lines, cur.String())
			cur.Reset()
			curW = 0
		}
		if curW > 0 {
			cur.WriteByte(' ')
			curW++
		}
		cur.WriteString(tk.style.Render(tk.word))
		curW += tk.w
	}
	if curW > 0 {
		lines = append(lines, cur.String())
	}
	return lines
}

func (m *model) viewAttachments(cw, bodyH int) block {
	th := m.th
	bw := min(cw, 66)

	var out []string
	out = append(out, center(th.title.Render("Attachments"), bw), "")

	pos := b2f(m.attachmentsEnabled)
	if !m.noMotion {
		pos = m.attachKnob.pos
	}
	sw := pill(th, pos, true)
	stateText := th.dim.Render("Off")
	if m.attachmentsEnabled {
		stateText = lipgloss.NewStyle().Foreground(m.popColor("attach", th.green)).Bold(true).Render("On ")
	}
	rightPart := sw + " " + stateText
	rightW := lipgloss.Width(rightPart)
	labelMaxW := max(16, bw-2-2-rightW)
	labelLines := wrap(attachmentsToggleLabel, labelMaxW)
	for i, l := range labelLines {
		if i == 0 {
			left := m.arrow(true) + th.strong.Render(l)
			gap := max(2, bw-lipgloss.Width(left)-rightW)
			out = append(out, left+strings.Repeat(" ", gap)+rightPart)
		} else {
			out = append(out, "  "+th.strong.Render(l))
		}
	}

	out = append(out, "")
	proseW := max(20, bw-2)
	para1 := wrapRich(proseW,
		richSpan{"Files are end-to-end encrypted through the " + brandName + " relay and", th.mute},
		richSpan{"automatically deleted from the server as soon as all recipients receive them", th.strong},
		richSpan{"(or after 7 days if someone stays offline).", th.mute},
	)
	for _, l := range para1 {
		out = append(out, "  "+l)
	}
	if bodyH >= 18 {
		out = append(out, "")
	}
	para2 := wrapRich(proseW,
		richSpan{"If turned off, your agent cannot send files and will offer to let you turn this setting on later.", th.mute},
	)
	for _, l := range para2 {
		out = append(out, "  "+l)
	}

	ctaText := "Press enter to continue"
	if m.updateReview && m.updateFeatureIdx+1 >= len(m.updateFeatures) {
		ctaText = "Press enter to save"
	}
	out = append(out, "", center(m.cta(ctaText), bw))
	return block{lines: out, w: bw}
}

// ─────────────────────────────────────────────────────────────────────────────
// 5 · Apply
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) viewApply(cw, bodyH int) block {
	th := m.th
	a := &m.apply
	bw := min(cw, 74)
	title := "Setting up " + brandName
	if m.updateReview {
		title = "Updating " + brandName
	}
	switch {
	case m.updateReview && a.phase == applyDone:
		if m.attachmentsEnabled {
			title = "All set · Attachments enabled"
		} else {
			title = "All set · Attachments disabled"
		}
	case m.updateReview && a.phase == applyFailed:
		title = "Could not save setting"
	case a.phase == applyDone && a.notes == 0:
		title = "Setup complete"
	case a.phase == applyDone:
		title = "Setup finished, with a note"
	case a.phase == applyFailed:
		title = "Setup needs another try"
	}
	out := []string{center(th.title.Render(title), bw), ""}

	pct := int(math.Round(math.Max(0, math.Min(1, m.progress.pos)) * 100))
	out = append(out, meter(th, bw-5, m.progress.pos)+" "+th.strong.Render(fmt.Sprintf("%3d%%", pct)), "")

	// The list shrinks to fit a short window: wrapped warning text first, then
	// harness rows fold into one line, then fixes.
	room := bodyH - len(out) - 2
	rows := a.rows
	labelLines := func(r applyRow, withWrap bool) []string {
		if withWrap && r.state >= rowWarn && r.detail == "" {
			ls := wrap(r.label, max(8, bw-2))
			if len(ls) > 3 {
				ls = append(ls[:2], clip(strings.Join(ls[2:], " "), max(8, bw-2)))
			}
			return ls
		}
		return []string{clip(r.label, bw-2)}
	}
	lines := func(rs []applyRow, withWrap, withFix bool) int {
		n := 0
		for _, r := range rs {
			n += len(labelLines(r, withWrap))
			if withFix && r.fix != "" && r.state >= rowWarn {
				n++
			}
		}
		return n
	}
	if a.phase == applyFailed {
		room -= 3
	}
	withWrap, withFix := true, true
	switch {
	case lines(rows, true, true) <= room:
	case lines(rows, false, true) <= room:
		withWrap = false
	default:
		rows = foldHarnessRows(rows)
		switch {
		case lines(rows, true, true) <= room:
		case lines(rows, false, true) <= room:
			withWrap = false
		default:
			withWrap, withFix = false, false
		}
	}
	for _, r := range rows {
		if room <= 0 {
			break
		}
		parts := labelLines(r, withWrap)
		first := parts[0]
		detail := ""
		if r.detail != "" {
			detail = th.dim.Render("  " + clip(r.detail, max(0, bw-4-ansi.StringWidth(first))))
		}
		room--
		switch r.state {
		case rowOK:
			tick := lipgloss.NewStyle().Foreground(m.popColor("task:"+r.key, th.green)).Bold(true).Render("✓")
			out = append(out, tick+" "+th.body.Render(first)+detail)
		case rowRunning:
			out = append(out, m.spin()+" "+th.strong.Render(first)+detail)
		case rowWarn:
			out = append(out, th.warn.Bold(true).Render("!")+" "+th.body.Render(first)+detail)
		case rowFail:
			out = append(out, th.bad.Bold(true).Render("✗")+" "+th.body.Render(first)+detail)
		default:
			out = append(out, th.dim.Render("· "+first)+detail)
		}
		for _, cont := range parts[1:] {
			if room <= 0 {
				break
			}
			room--
			out = append(out, "  "+th.body.Render(cont))
		}
		if withFix && r.fix != "" && r.state >= rowWarn && room > 0 {
			room--
			out = append(out, "  "+th.dim.Render("$ ")+th.code.Render(clip(r.fix, bw-4)))
		}
	}
	if a.phase == applyDone && a.restartNote != "" && room >= 2 {
		out = append(out, "", th.dim.Render("· ")+th.mute.Render(clip(a.restartNote, bw-2)))
	}

	// At 100% the page stops here and waits for enter.
	last := ""
	switch a.phase {
	case applyDone:
		if m.updateReview {
			last = center(m.cta("Press enter to finish"), bw)
		} else {
			last = center(m.cta("Press enter to continue"), bw)
		}
	case applyFailed:
		out = append(out, "")
		for _, l := range wrap(a.failure, bw)[:min(2, len(wrap(a.failure, bw)))] {
			out = append(out, shiftLine(th.warn.Render(clip(l, bw)), int(math.Round(m.shake.pos)), bw))
		}
		last = center(m.cta("Press enter to try again"), bw)
	}
	return block{lines: append(out, "", last), w: bw}
}

// foldHarnessRows replaces the per-harness rows with a single summary line,
// keeping any that need attention.
func foldHarnessRows(rows []applyRow) []applyRow {
	var out []applyRow
	n, state, at := 0, rowOK, -1
	for _, r := range rows {
		if !strings.HasPrefix(r.key, "h:") || r.state == rowWarn || r.state == rowFail {
			out = append(out, r)
			continue
		}
		if at < 0 {
			at = len(out)
			out = append(out, applyRow{})
		}
		n++
		if r.state < state {
			state = r.state
		}
	}
	if at >= 0 {
		out[at] = applyRow{key: "h:all", label: plural(n, "coding harness"), state: state}
	}
	return out
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "s") {
		return fmt.Sprintf("%d %ses", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// hardWrap splits a string with no spaces (a URL) into rows of at most w.
func hardWrap(s string, w int) []string {
	if w < 8 {
		w = 8
	}
	r := []rune(s)
	var out []string
	for len(r) > w {
		out = append(out, string(r[:w]))
		r = r[w:]
	}
	return append(out, string(r))
}
