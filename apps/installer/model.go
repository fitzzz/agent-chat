package main

import (
	"context"
	"image"
	"net/url"
	"strings"
	"sync"
	"time"

	"charm.land/bubbles/v2/help"
	"charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type step int

const (
	stepWelcome step = iota
	stepSignIn
	stepTools
	stepSafety
	stepApply
	stepReady
	stepCount
)

var stepNames = [stepCount]string{"Welcome", "Sign in", "Tools", "Safety", "Apply", "Go Live"}

// Sign-in phases.
const (
	signLoading    = iota // still asking the CLI whether this PC is signed in
	signChoose            // pick Agent Chat or Self-hosted
	signConnecting        // agentchat setup is running
	signDone              // signed in
	signError             // sign-in (or the first look at this PC) failed
)

// The two sign-in choices. They are peers: same level, same weight.
const (
	choiceCloud = iota
	choiceSelf
)

const (
	minWidth  = 60
	minHeight = 18
)

// safetyTitles are the two account-wide safety settings Agent Chat has
// today. Their values come from `agentchat settings show --json`.
var safetyTitles = [2]string{
	"Allow agents to run actions I request from other PCs",
	"Allow peers to read outside the working directory",
}

const (
	safetyOwn = iota
	safetyReads
)

type options struct {
	noMotion   bool
	forceDark  *bool
	nativeClip bool   // also hand copied text to wl-copy / pbcopy / xclip
	demo       bool   // the backend is a rehearsal
	server     string // a server to offer on the Sign in step (--server)
	backdrop   backdropStyle
	intro      introKind
}

type model struct {
	width, height int
	th            theme
	themeForced   bool
	noMotion      bool
	nativeClip    bool
	demo          bool
	wantServer    string

	be     Backend
	ctx    context.Context
	cancel context.CancelFunc
	busy   *sync.WaitGroup // agentchat commands still running

	step      step
	frame     int
	stepFrame int
	ticking   bool
	completed bool // reached the ready screen
	mutated   bool // Apply changed, or tried to change, something on this PC
	signedNow bool // sign-in happened during this run

	// what the CLI told us about this PC
	status      Status
	statusKnown bool
	preErr      string // the first look at this PC failed

	clients       []Client
	clientsKnown  bool
	clientsErr    string
	settingsKnown bool
	settingsErr   string

	// springs shared by every step
	tabX, tabW spring
	shake      spring
	pops       map[string]float64

	// the Great Wave backdrop behind every page (backdrop.go)
	backdrop  backdropLevel
	bd        backdrop
	bg        rgb // the terminal's background, once it has told us
	bgKnown   bool
	knock     image.Rectangle // the clearing around the page on the last frame
	hideMark  bool            // Welcome leaves the wordmark to the spring intro
	waveT     int             // the ribbons' clock, in frames
	wavePhase float64         // and where that has carried them, in seconds of drift
	halo      haloMode
	style     backdropStyle // the picture behind the pages (v switches)
	bursts    loomBursts    // the last packet bursts and rain cascade
	shown     backdropStyle // the picture on screen
	from      backdropStyle // the picture dissolving away
	xfade     float64       // how far the dissolve has got, 1 when done
	bdOld     backdrop      // the outgoing picture's cache
	holeSpin  spring        // the singularity's spin
	spinPhase float64       // and the swirl it has turned through
	spinUp    int           // frames spent winding up while signing in
	spinHot   int           // frames left at full spin after signing in
	flash     float64       // the photon ring's flash
	inMotes   []vmote       // motes spiralling into the hole
	nsSlide   spring        // Go Live's Next Step sliding up into place, in rows
	celebrate spring        // Go Live's celebration, faded in and out
	shock     spring        // the shockwave's radius, 0 to 1
	waveWait  bool          // a slow ribbon tick is on its way
	swell     spring        // an energy swell on every step change
	glide     spring        // the ribbons' pose, gliding to each step's own

	// welcome
	intro        intro // the opening pulse that plays before Welcome loads
	welcomeFrame int
	letters      []spring
	ctaArrow     spring

	// sign in
	signPhase      int
	signChoice     int
	signRun        int // bumps on every attempt, so late messages are ignored
	signCancel     context.CancelFunc
	signStatus     string
	signURL        string // where to sign in, when no browser could be opened
	signCode       string
	signManual     bool // the CLI could not open a browser: show the link
	signErr        string
	signServer     string // the server this PC is signed in to
	signAccount    string
	signGreetFrame int // types out the signed-in singularity greeting
	urlInput       textinput.Model
	urlErr         string
	selfOpen       spring // the URL field unfolding under Self-hosted
	wireOpen       spring // the track unfolding into view
	wire           spring // the travelling dot
	wireFill       spring // the line filling in once signed in

	// harnesses
	selected map[string]bool
	baseline map[string]bool // what was connected when this run started
	knobs    map[string]*spring
	cur      int

	// safety
	safetyCur  int
	safety     [2]bool
	safetyBase [2]bool
	safetyKnob [2]spring

	// apply
	apply    applyState
	progress spring

	// ready
	demoT       int
	termPop     spring // the colleague's terminal opening
	chip        spring // the link travelling between the two terminals
	packet      spring // a message crossing from one agent to the other
	packetDir   int    // +1 left to right, -1 right to left, 0 none
	copied      spring // the "Copied!" badge
	copiedFor   int
	copies      int
	whirl       spring // extra spin on the rainbow border after a copy
	borderPhase float64
	blockX      int // where the centred page sits, for mouse hit tests
	blockY      int
	copyRect    image.Rectangle   // the Next step box, relative to the page
	cards       []image.Rectangle // the page's boxes, relative to the page: the backdrop never shows inside them

	hint      string
	hintFrame int
	pending   []tea.Cmd
	quitting  bool // asked to quit while a change was being written

	help help.Model
}

func newModel(be Backend, o options) *model {
	m := &model{be: be, noMotion: o.noMotion, nativeClip: o.nativeClip, demo: o.demo, wantServer: strings.TrimSpace(o.server), style: o.backdrop}
	m.intro.kind = o.intro
	m.ctx, m.cancel = context.WithCancel(context.Background())
	m.busy = &sync.WaitGroup{}
	dark := true
	if o.forceDark != nil {
		dark = *o.forceDark
		m.themeForced = true
	}
	m.th = newTheme(dark)

	m.tabX, m.tabW = newSpring(7.5, 0.55), newSpring(7.5, 0.55)
	m.shake = newSpring(22, 0.22)
	m.progress = newSpring(6.5, 0.48)
	m.selfOpen = newSpring(9, 0.7)
	m.wireOpen = newSpring(6.5, 0.6)
	m.wire = newSpring(4.2, 0.62)
	m.wireFill = newSpring(5, 0.9)
	m.termPop = newSpring(8, 0.62)
	m.chip = newSpring(5, 0.9)
	m.packet = newSpring(3.2, 1)
	m.copied = newSpring(11, 0.38)
	m.whirl = newSpring(2.4, 1)
	m.ctaArrow = newSpring(7, 0.45)
	m.ctaArrow.set(ctaArrowPark)
	m.pops = map[string]float64{}
	m.swell = newSpring(5.5, 0.5) // a swell that rolls through and dies away
	m.glide = newSpring(3.2, 1.0) // an unhurried glide, settled in about two seconds
	m.celebrate = newSpring(2.4, 1.0)
	m.shock = newSpring(3.4, 1.0)  // fast out of the page, easing as it spreads
	m.holeSpin = newSpring(2, 0.8) // the original's spin spring
	m.holeSpin.set(1)
	m.nsSlide = newSpring(5, 0.85)
	m.letters = bouncyLetters(letterCount(brandWordmark))

	m.selected = map[string]bool{}
	m.baseline = map[string]bool{}
	m.knobs = map[string]*spring{}
	for i := range m.safetyKnob {
		m.safetyKnob[i] = newSpring(13, 0.55)
	}

	ti := textinput.New()
	ti.Prompt = ""
	ti.Placeholder = selfHostedExample
	ti.CharLimit = 300
	m.urlInput = ti

	m.help = help.New()
	m.applyTheme()
	m.shown, m.from, m.xfade = m.activeStyle(), m.activeStyle(), 1
	m.startIntro()
	return m
}

// letterPark is where wordmark letters wait, in pixels above their resting place.
const letterPark = -14

// ctaArrowPark is how far right the closing chevron waits before it settles.
const ctaArrowPark = 5

func bouncyLetters(n int) []spring {
	out := make([]spring, n)
	for i := range out {
		out[i] = newSpring(9, 0.4)
		out[i].set(letterPark) // parked above the canvas until their turn
	}
	return out
}

func (m *model) applyTheme() {
	th := m.th
	m.help.Styles = help.Styles{
		Ellipsis:       th.dim,
		ShortKey:       th.keycap,
		ShortDesc:      th.mute,
		ShortSeparator: th.dim,
		FullKey:        th.keycap,
		FullDesc:       th.mute,
		FullSeparator:  th.dim,
	}
	m.help.ShortSeparator = "  ·  "
	st := textinput.DefaultStyles(th.dark)
	// The field is a filled strip, so it reads as somewhere to type.
	field := lipgloss.NewStyle().Background(th.surface)
	st.Focused.Text = field.Foreground(th.text).Bold(true)
	st.Blurred.Text = field.Foreground(th.muted)
	st.Focused.Placeholder = field.Foreground(th.muted)
	st.Blurred.Placeholder = field.Foreground(th.faint)
	st.Cursor.Color = th.violet
	st.Cursor.Blink = false // a steady cursor: calm, and the same every frame
	m.urlInput.SetStyles(st)
}

// ─────────────────────────────────────────────────────────────────────────────
// Messages from the CLI
// ─────────────────────────────────────────────────────────────────────────────

type statusMsg struct {
	v   Status
	err error
}

type settingsMsg struct {
	v   Settings
	err error
}

type clientsMsg struct {
	v   ClientList
	err error
}

type signEventMsg struct {
	run int
	ev  SetupEvent
	ch  <-chan tea.Msg
}

type signDoneMsg struct {
	run int
	err error
}

// call wraps one backend call as a command and keeps count of it, so
// closing the installer can wait for a child process to be stopped properly.
func (m *model) call(f func(ctx context.Context) tea.Msg) tea.Cmd {
	ctx, busy := m.ctx, m.busy
	return func() tea.Msg {
		busy.Add(1)
		defer busy.Done()
		return f(ctx)
	}
}

// shutdown stops every agentchat command still running for this installer
// and gives each a moment to go: first an interrupt, then a hard stop.
func (m *model) shutdown() {
	m.cancel()
	done := make(chan struct{})
	go func() { m.busy.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(killGrace + time.Second):
	}
}

func (m *model) loadStatus() tea.Cmd {
	be := m.be
	return m.call(func(ctx context.Context) tea.Msg { v, err := be.Status(ctx); return statusMsg{v, err} })
}

func (m *model) loadSettings() tea.Cmd {
	be := m.be
	return m.call(func(ctx context.Context) tea.Msg { v, err := be.Settings(ctx); return settingsMsg{v, err} })
}

func (m *model) loadClients() tea.Cmd {
	be := m.be
	return m.call(func(ctx context.Context) tea.Msg { v, err := be.Clients(ctx); return clientsMsg{v, err} })
}

// preflight looks at this PC while the Welcome screen plays. All three calls
// are read-only.
func (m *model) preflight() tea.Cmd {
	return tea.Batch(m.loadStatus(), m.loadSettings(), m.loadClients())
}

// waitFor hands the next message from a running sign-in to Bubble Tea.
func waitFor(ch <-chan tea.Msg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Derived state
// ─────────────────────────────────────────────────────────────────────────────

// detected and others split the harness list the way the Tools page shows it.
func (m *model) detected() []Client {
	var out []Client
	for _, c := range m.clients {
		if c.Detected {
			out = append(out, c)
		}
	}
	return out
}

func (m *model) others() []Client {
	var out []Client
	for _, c := range m.clients {
		if !c.Detected {
			out = append(out, c)
		}
	}
	return out
}

// selectable is every harness the cursor can land on, in page order.
func (m *model) selectable() []Client {
	var out []Client
	for _, c := range append(m.detected(), m.others()...) {
		if c.Selectable() {
			out = append(out, c)
		}
	}
	return out
}

// harnessDelta is what Apply has to do: connect the harnesses switched on
// that were not connected, disconnect the ones switched off that were.
func (m *model) harnessDelta() (enable, disable []string) {
	for _, c := range m.clients {
		switch {
		case m.selected[c.ID] && !m.baseline[c.ID]:
			enable = append(enable, c.ID)
		case !m.selected[c.ID] && m.baseline[c.ID]:
			disable = append(disable, c.ID)
		}
	}
	return enable, disable
}

func (m *model) clientName(id string) string {
	for _, c := range m.clients {
		if c.ID == id {
			return c.Name()
		}
	}
	return id
}

// isDefaultServer reports whether a URL is the managed Agent Chat server.
func (m *model) isDefaultServer(u string) bool {
	return u == "" || strings.TrimRight(u, "/") == strings.TrimRight(m.status.DefaultServerURL, "/")
}

// tabGeometry returns the x offset and width of each step label inside the
// header column, or ok=false when the header is in compact mode.
func (m *model) tabGeometry() (xs, ws [stepCount]int, ok bool) {
	cw, _ := m.column()
	gap := 3
	total := func() int {
		t := 0
		for _, n := range stepNames {
			t += lipgloss.Width(n)
		}
		return t + gap*(int(stepCount)-1)
	}
	brandW := lipgloss.Width(m.brandLabel()) + 2
	if total()+brandW > cw {
		gap = 2
	}
	if total()+brandW > cw {
		gap = 1
	}
	if total()+brandW > cw {
		return xs, ws, false
	}
	x := cw - total()
	for i, n := range stepNames {
		xs[i], ws[i] = x, lipgloss.Width(n)
		x += ws[i] + gap
	}
	return xs, ws, true
}

func (m *model) syncTabs(snap bool) {
	xs, ws, ok := m.tabGeometry()
	if !ok {
		cw, _ := m.column()
		m.tabX.target = 0
		m.tabW.target = float64(cw) * float64(m.step+1) / float64(stepCount)
	} else {
		m.tabX.target = float64(xs[m.step])
		m.tabW.target = float64(ws[m.step])
	}
	if snap || m.noMotion {
		m.tabX.snap()
		m.tabW.snap()
	}
}

// column returns the width of the centred content column and its left margin.
func (m *model) column() (cw, mx int) {
	cw = min(m.width-4, 108)
	if cw < 10 {
		cw = 10
	}
	return cw, (m.width - cw) / 2
}

// ─────────────────────────────────────────────────────────────────────────────
// Bubble Tea
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) Init() tea.Cmd {
	m.ticking = true
	return tea.Batch(tea.RequestBackgroundColor, frameTick(), m.preflight())
}

// Update is the Bubble Tea entry point: it handles the message, then keeps
// the frame loop running for as long as something is moving.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg.(type) {
	case frameMsg:
		m.ticking = false
	case waveTickMsg:
		m.waveWait = false
	}
	cmd := m.handle(msg)
	switch {
	case !m.ticking && m.needsFrames():
		m.ticking = true
		cmd = tea.Batch(cmd, frameTick())
	case !m.ticking && !m.waveWait && m.waveAlive():
		// Nothing else moves: the ribbons wake on their own slower beat.
		m.waveWait = true
		cmd = tea.Batch(cmd, waveTick())
	}
	return m, cmd
}

// handle is everything Update does except schedule frames.
func (m *model) handle(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.syncTabs(true)

	case tea.BackgroundColorMsg:
		if !m.themeForced {
			m.th = newTheme(msg.IsDark())
			m.applyTheme()
		}
		if msg.Color != nil && msg.IsDark() == m.th.dark {
			m.bg, m.bgKnown = toRGB(msg.Color), true
		}

	case frameMsg:
		m.advance()
	case waveTickMsg:
		if !m.ticking {
			m.advanceWave(waveStep)
		}

	case statusMsg:
		m.onStatus(msg)
	case settingsMsg:
		m.onSettings(msg)
	case clientsMsg:
		m.onClients(msg)

	case signEventMsg:
		if msg.run == m.signRun {
			m.onSignEvent(msg.ev)
		}
		cmd = waitFor(msg.ch) // keep draining, even a cancelled attempt
	case signDoneMsg:
		if msg.run == m.signRun {
			cmd = m.onSignDone(msg.err)
		}

	case applyMsg:
		if msg.run == m.apply.run {
			m.apply.result = &msg
		}

	case tea.PasteMsg:
		if m.editingURL() {
			m.urlErr = ""
			m.urlInput, cmd = m.urlInput.Update(msg)
		}

	case tea.KeyPressMsg:
		cmd = m.handleKey(msg)

	case tea.MouseClickMsg:
		// A click anywhere on the Next step box copies the prompt.
		if m.step == stepReady && msg.Button == tea.MouseLeft &&
			image.Pt(msg.X-m.blockX, msg.Y-m.blockY).In(m.copyRect) {
			cmd = m.copyPrompt()
		}

	default:
		// Cursor blink and clipboard replies belong to the URL field.
		if m.editingURL() {
			m.urlInput, cmd = m.urlInput.Update(msg)
		}
	}

	m.syncStyle()
	m.syncLoom()
	if len(m.pending) > 0 {
		cmd = tea.Batch(append(m.pending, cmd)...)
		m.pending = nil
	}
	return cmd
}

// quit ends the program and stops anything still running for it.
func (m *model) quit() tea.Cmd {
	m.cancel()
	return tea.Quit
}

// needsFrames says whether anything is still moving. When the screen is at
// rest the 60fps loop stops entirely, so an idle installer costs no CPU.
func (m *model) needsFrames() bool {
	if m.width == 0 {
		return true
	}
	switch m.step {
	case stepWelcome:
		return true // gentle shimmer keeps the hero alive
	case stepSignIn:
		if m.signPhase == signConnecting || m.signPhase == signLoading || (m.signPhase == signDone && !m.noMotion) {
			return true
		}
	case stepTools:
		if !m.clientsKnown && m.clientsErr == "" {
			return true
		}
	case stepSafety:
		if !m.settingsKnown && m.settingsErr == "" {
			return true
		}
	case stepApply:
		if m.apply.phase == applyRunning || (m.apply.phase == applyDone && m.apply.notes == 0 && !m.noMotion) {
			return true
		}
	case stepReady:
		if !m.noMotion {
			return true // the demo loops
		}
	}
	if m.hintFrame > 0 || len(m.pops) > 0 || m.copiedFor > 0 || m.xfade < 1 {
		return true
	}
	for _, s := range m.allSprings() {
		if !s.settled() {
			return true
		}
	}
	return false
}

func (m *model) allSprings() []*spring {
	out := []*spring{&m.tabX, &m.tabW, &m.shake, &m.progress, &m.selfOpen, &m.wireOpen, &m.wire, &m.wireFill,
		&m.termPop, &m.chip, &m.packet, &m.copied, &m.whirl, &m.ctaArrow, &m.swell, &m.glide, &m.celebrate, &m.shock, &m.holeSpin, &m.nsSlide}
	for i := range m.letters {
		out = append(out, &m.letters[i])
	}
	for i := range m.safetyKnob {
		out = append(out, &m.safetyKnob[i])
	}
	for _, c := range m.clients {
		if k := m.knobs[c.ID]; k != nil {
			out = append(out, k)
		}
	}
	return out
}

// advance moves the world forward by one frame.
func (m *model) advance() {
	m.frame++
	m.stepFrame++
	m.advanceWave(1)
	if m.xfade < 1 {
		m.xfade = min(1, m.xfade+1.0/xfadeFrames)
	}
	if !m.noMotion {
		m.advanceSingularity()
	}

	switch m.step {
	case stepWelcome:
		if m.intro.on {
			m.advanceIntro()
		} else {
			m.welcomeFrame++
			for i := range m.letters {
				if m.welcomeFrame >= 4+i*4 {
					m.letters[i].target = 0
				}
			}
		}
		if m.welcomeTyped() >= len([]rune(welcomeCTA)) {
			m.ctaArrow.target = 0
		}
	case stepSignIn:
		if m.signPhase == signConnecting && m.stepFrame%34 == 12 {
			m.wire.target = 1 - m.wire.target
		}
		if m.signPhase == signDone {
			m.signGreetFrame++
		}
	case stepApply:
		m.advanceApply()
		// A clean finish moves on by itself once the full bar has had a
		// moment to register; any note keeps the page until enter.
		if a := &m.apply; a.phase == applyDone && a.notes == 0 && m.progress.settled() {
			if a.settled++; a.settled >= applyAutoFrames && !m.noMotion {
				m.goTo(stepReady)
			}
		}
	case stepReady:
		m.advanceDemo()
	}

	for _, s := range m.allSprings() {
		if m.noMotion {
			s.snap()
		} else {
			s.step()
		}
	}
	for k, v := range m.pops {
		v -= 1.0 / 22
		if v <= 0 {
			delete(m.pops, k)
		} else {
			m.pops[k] = v
		}
	}
	if m.hintFrame > 0 {
		m.hintFrame--
		if m.hintFrame == 0 {
			m.hint = ""
		}
	}
	if m.copiedFor > 0 {
		m.copiedFor--
		if m.copiedFor == 0 {
			m.copied.target = 0
		}
	}
	if !m.noMotion {
		m.borderPhase += 0.3 + m.whirl.pos
	}
}

func (m *model) say(hint string) {
	m.hint, m.hintFrame = hint, fps*5
}

func (m *model) nudge() {
	if !m.noMotion {
		m.shake.vel = 70
	}
}

// goTo switches step at once. No slide: the new page is simply there.
func (m *model) goTo(s step) {
	if s < 0 || s >= stepCount || s == m.step {
		return
	}
	m.step = s
	m.stepFrame = 0
	m.hint, m.hintFrame = "", 0
	m.syncTabs(false)
	m.kickWave()

	switch s {
	case stepSignIn:
		if m.signPhase == signDone {
			m.signGreetFrame = 0
			m.flareWave()
		}
		m.focusURL()
	case stepApply:
		m.startApply()
	case stepReady:
		m.completed = true
		m.startDemo()
		m.surgeWave()
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// What the CLI says about this PC
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) onStatus(msg statusMsg) {
	if msg.err != nil {
		if m.signPhase == signLoading {
			m.preErr = msg.err.Error()
			m.signPhase = signError
			m.signErr = m.preErr
		}
		return
	}
	m.status, m.statusKnown, m.preErr = msg.v, true, ""
	if m.signPhase != signLoading {
		return // a refresh after sign-in: nothing on screen depends on it
	}
	if m.status.SignedIn() {
		m.signServer = m.status.ServerURL
		if who := oneLine(m.status.Account); who != "" {
			m.signAccount = who
		}
		m.signChoice = choiceCloud
		if !m.isDefaultServer(m.signServer) {
			m.signChoice = choiceSelf
			m.urlInput.SetValue(m.signServer)
		}
		wants := m.wantServer != "" && strings.TrimRight(m.wantServer, "/") != strings.TrimRight(m.signServer, "/")
		if !wants {
			m.signPhase = signDone
			m.signGreetFrame = 0
			m.flareWave()
			m.wireOpen.set(1)
			m.wire.set(0.5)
			m.wireFill.set(1)
			return
		}
	}
	m.signPhase = signChoose
	if m.wantServer != "" && !m.isDefaultServer(m.wantServer) {
		m.signChoice = choiceSelf
		m.urlInput.SetValue(m.wantServer)
		m.urlInput.CursorEnd()
	}
	m.selfOpen.set(b2f(m.signChoice == choiceSelf))
	m.focusURL()
}

func (m *model) onSettings(msg settingsMsg) {
	if msg.err != nil {
		m.settingsErr = msg.err.Error()
		return
	}
	m.settingsKnown, m.settingsErr = true, ""
	// Positive UI polarity: safetyReads ON means external reads are allowed
	// (RestrictReadsWorkspace == false).
	m.safetyBase = [2]bool{msg.v.AllowOwnComputerActions, !msg.v.RestrictReadsWorkspace}
	// The person's own switches win once they have reached the Safety page.
	if m.step < stepSafety {
		m.safety = m.safetyBase
		for i := range m.safetyKnob {
			m.safetyKnob[i].set(b2f(m.safety[i]))
		}
	}
}

func (m *model) onClients(msg clientsMsg) {
	if msg.err != nil {
		m.clientsErr = msg.err.Error()
		return
	}
	first := !m.clientsKnown
	m.clients, m.clientsKnown, m.clientsErr = msg.v.Clients, true, ""
	anyConfigured := false
	for _, c := range m.clients {
		m.baseline[c.ID] = c.Configured
		anyConfigured = anyConfigured || c.Configured
	}
	if !first && m.step >= stepTools {
		return // keep the person's own choices
	}
	// A first run offers everything found on this PC. A later run starts
	// from what is connected today.
	for _, c := range m.clients {
		on := c.Configured
		if !anyConfigured {
			on = c.Detected
		}
		m.selected[c.ID] = on
		k := newSpring(13, 0.55)
		k.set(b2f(on))
		m.knobs[c.ID] = &k
	}
	m.cur = 0
}

// ─────────────────────────────────────────────────────────────────────────────
// Sign in
// ─────────────────────────────────────────────────────────────────────────────

// editingURL reports whether keys belong to the Self-hosted URL field.
func (m *model) editingURL() bool {
	return m.step == stepSignIn && m.signPhase == signChoose && m.signChoice == choiceSelf
}

func (m *model) focusURL() {
	if m.editingURL() {
		if !m.urlInput.Focused() {
			m.pending = append(m.pending, m.urlInput.Focus())
		}
	} else {
		m.urlInput.Blur()
	}
}

func (m *model) setChoice(c int) {
	m.signChoice = c
	m.urlErr = ""
	m.selfOpen.target = b2f(c == choiceSelf)
	if m.noMotion {
		m.selfOpen.snap()
	}
	m.focusURL()
}

// checkServerURL accepts https anywhere and plain http only on this machine.
// It exists so a typo gets a kind message before a browser opens; the CLI
// and the server stay the authority on what they accept.
func checkServerURL(raw string) (string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "Type your server's address, like " + selfHostedExample
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.ContainsAny(raw, " \t") {
		return "", "That does not look like a web address."
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && loopback:
	case u.Scheme == "http":
		return "", "Use https:// for a server on another machine."
	default:
		return "", "The address must start with https://"
	}
	if u.User != nil {
		return "", "Leave the user name and password out of the address."
	}
	return strings.TrimRight(raw, "/"), ""
}

// signInServer works out the --server argument for the focused choice. The
// default server needs none, unless this PC is signed in somewhere else and
// is switching back.
func (m *model) signInServer() (server string, ok bool) {
	if m.signChoice == choiceSelf {
		u, problem := checkServerURL(m.urlInput.Value())
		if problem != "" {
			m.urlErr = problem
			m.nudge()
			return "", false
		}
		m.urlErr = ""
		return u, true
	}
	if m.status.ServerURL != "" && !m.isDefaultServer(m.status.ServerURL) {
		return m.status.DefaultServerURL, true
	}
	return "", true
}

func (m *model) startSignIn() tea.Cmd {
	server, ok := m.signInServer()
	if !ok {
		return nil
	}
	m.cancelSignIn()
	m.signRun++
	run := m.signRun
	m.signPhase = signConnecting
	m.signStatus = "Starting " + brandName + "…"
	m.signURL, m.signCode, m.signManual, m.signErr = "", "", false, ""
	m.stepFrame = 0
	m.urlInput.Blur()
	m.wireOpen.set(0)
	m.wireOpen.target = 1
	m.wire.set(0)
	m.wireFill.set(0)

	ctx, cancel := context.WithCancel(m.ctx)
	m.signCancel = cancel
	ch := make(chan tea.Msg, 16)
	be, busy := m.be, m.busy
	busy.Add(1)
	go func() {
		defer busy.Done()
		err := be.Setup(ctx, server, func(ev SetupEvent) { ch <- signEventMsg{run: run, ev: ev, ch: ch} })
		ch <- signDoneMsg{run: run, err: err}
		close(ch)
	}()
	return waitFor(ch)
}

// cancelSignIn stops a running `agentchat setup`, if there is one.
func (m *model) cancelSignIn() {
	if m.signCancel != nil {
		m.signCancel()
		m.signCancel = nil
	}
}

func (m *model) onSignEvent(ev SetupEvent) {
	switch ev.Event {
	case evConnecting:
		m.signStatus = "Opening your browser…"
		if ev.Server != "" {
			m.signServer = ev.Server
		}
	case evBrowserOpened:
		m.signURL, m.signCode, m.signManual = ev.URL, ev.FallbackCode, !ev.Callback
		m.signStatus = "Waiting for you to sign in…"
	case evSignedIn, evAlreadySignedIn:
		if ev.Server != "" {
			m.signServer = ev.Server
		}
		m.signAccount = oneLine(ev.Account)
		if ev.Event == evSignedIn {
			m.signedNow = true
		}
	}
}

func (m *model) onSignDone(err error) tea.Cmd {
	m.signCancel = nil
	if err != nil {
		m.signPhase = signError
		m.signErr = err.Error()
		m.nudge()
		return nil
	}
	m.signPhase = signDone
	m.signGreetFrame = 0
	m.flareWave()
	m.wireOpen.target = 1
	m.wire.target = 0.5
	m.wireFill.target = 1
	m.pops["signin"] = 1
	// Signing in starts the background service, so the settings it reports
	// are now the real ones. Look again before the Safety page shows them.
	return tea.Batch(m.loadStatus(), m.loadSettings())
}

// signLabel is what sits at the far end of the track: Agent Chat, or the
// host of a self-hosted server.
func (m *model) signLabel() string {
	s := m.signServer
	if m.signPhase == signConnecting && m.signChoice == choiceSelf && s == "" {
		s, _ = checkServerURL(m.urlInput.Value())
	}
	if m.isDefaultServer(s) {
		return brandName
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return oneLine(u.Host)
	}
	return brandName
}

// ─────────────────────────────────────────────────────────────────────────────
// Keys
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	k := msg.String()
	if k == "ctrl+c" {
		return m.requestQuit(true)
	}
	// While the URL field has focus, letters are text: q types a q.
	if k == "q" && !m.editingURL() {
		return m.requestQuit(false)
	}
	if m.width < minWidth || m.height < minHeight {
		if k == "esc" {
			return m.quit()
		}
		return nil
	}

	// i on Welcome switches the intro (pulse or spring) and plays it.
	if k == "i" && m.step == stepWelcome {
		m.intro.kind = (m.intro.kind + 1) % introKinds
		m.startIntro()
		m.say("Intro: " + m.intro.kind.String() + " (i to switch · r to replay)")
		return nil
	}

	// Any key but quit skips the opening pulse and lands on Welcome.
	if m.introShowing() {
		m.skipIntro()
		return nil
	}

	// b cycles the backdrop on every page, except while typing an address.
	if k == "b" && !m.editingURL() {
		m.cycleBackdrop()
		return nil
	}
	// f switches how the ribbons give way to the page.
	if k == "f" && !m.editingURL() {
		m.cycleHalo()
		return nil
	}
	// v switches the picture itself.
	if k == "v" && !m.editingURL() {
		m.cycleStyle()
		return nil
	}

	switch m.step {
	case stepWelcome:
		switch k {
		case "enter", "space", "right", "l":
			m.goTo(stepSignIn)
		case "r":
			m.startIntro()
		}

	case stepSignIn:
		return m.keySignIn(msg, k)

	case stepTools:
		return m.keyTools(k)

	case stepSafety:
		return m.keySafety(k)

	case stepApply:
		switch k {
		case "enter":
			switch m.apply.phase {
			case applyDone:
				m.goTo(stepReady)
			case applyFailed:
				m.startApply()
			}
		case "r":
			if m.apply.phase == applyFailed {
				m.startApply()
			}
		case "esc", "backspace":
			if m.apply.phase != applyRunning {
				m.goTo(stepSafety)
			}
		}

	case stepReady:
		switch k {
		case "enter":
			return m.quit()
		case "c", "y":
			return m.copyPrompt()
		case "r", "space":
			m.surgeWave()
		}
	}
	return nil
}

// requestQuit closes the installer. While a change is being written it waits
// for that one step to finish first, so nothing is left half done; a second
// ctrl+c closes at once.
func (m *model) requestQuit(force bool) tea.Cmd {
	if m.step == stepApply && m.apply.phase == applyRunning && m.apply.writing() && !(force && m.quitting) {
		m.quitting = true
		m.say("Finishing this step, then closing.")
		return nil
	}
	return m.quit()
}

func (m *model) keySignIn(msg tea.KeyPressMsg, k string) tea.Cmd {
	switch m.signPhase {
	case signLoading:
		if k == "esc" {
			m.goTo(stepWelcome)
		}

	case signChoose:
		switch k {
		case "down", "tab":
			m.setChoice(choiceSelf)
		case "up", "shift+tab":
			m.setChoice(choiceCloud)
		case "enter":
			return m.startSignIn()
		case "esc":
			if m.status.SignedIn() && m.wantServer == "" {
				m.signPhase = signDone // back out of "switch server"
				m.signGreetFrame = 0
				m.focusURL()
				return nil
			}
			m.goTo(stepWelcome)
		default:
			if m.signChoice == choiceSelf {
				m.urlErr = ""
				var cmd tea.Cmd
				m.urlInput, cmd = m.urlInput.Update(msg)
				return cmd
			}
			switch k {
			case "j":
				m.setChoice(choiceSelf)
			case "k":
				m.setChoice(choiceCloud)
			case "backspace":
				m.goTo(stepWelcome)
			}
		}

	case signConnecting:
		switch k {
		case "esc", "backspace":
			m.cancelSignIn()
			m.signRun++ // whatever the stopped attempt still says is ignored
			m.signPhase = signChoose
			m.focusURL()
		case "c", "y":
			if m.signURL != "" {
				m.say("Sign-in link copied.")
				return m.copyText(m.signURL)
			}
		}

	case signError:
		switch k {
		case "enter", "r":
			if !m.statusKnown {
				m.signPhase, m.signErr = signLoading, ""
				return m.preflight()
			}
			m.signPhase = signChoose
			m.focusURL()
			return m.startSignIn()
		case "esc", "backspace":
			if !m.statusKnown {
				m.goTo(stepWelcome)
				return nil
			}
			m.signPhase = signChoose
			m.focusURL()
		}

	case signDone:
		switch k {
		case "enter", "space", "right", "l":
			m.goTo(stepTools)
		case "r":
			m.signGreetFrame = 0 // the greeting types again, and the flare rolls out
			m.flareWave()
		case "s":
			m.signPhase = signChoose
			m.selfOpen.set(b2f(m.signChoice == choiceSelf))
			m.focusURL()
		case "esc", "backspace":
			m.goTo(stepWelcome)
		}
	}
	return nil
}

func (m *model) keyTools(k string) tea.Cmd {
	if !m.clientsKnown {
		switch k {
		case "r", "enter":
			if m.clientsErr != "" {
				m.clientsErr = ""
				return m.loadClients()
			}
		case "esc", "backspace":
			m.goTo(stepSignIn)
		}
		return nil
	}
	rows := m.selectable()
	toggle := func(id string, on bool) {
		m.selected[id] = on
		if s := m.knobs[id]; s != nil {
			s.target = b2f(on)
		}
		m.pops["row:"+id] = 1
	}
	switch k {
	case "up", "k":
		if len(rows) > 0 {
			m.cur = (m.cur + len(rows) - 1) % len(rows)
		}
	case "down", "j", "tab":
		if len(rows) > 0 {
			m.cur = (m.cur + 1) % len(rows)
		}
	case "space", "x":
		if m.cur < len(rows) {
			id := rows[m.cur].ID
			toggle(id, !m.selected[id])
		}
	case "left", "h":
		if m.cur < len(rows) {
			toggle(rows[m.cur].ID, false)
		}
	case "right", "l":
		if m.cur < len(rows) {
			toggle(rows[m.cur].ID, true)
		}
	case "a":
		det := m.detected()
		all := len(det) > 0
		for _, c := range det {
			all = all && m.selected[c.ID]
		}
		for _, c := range det {
			toggle(c.ID, !all)
		}
	case "enter":
		m.goTo(stepSafety)
	case "esc", "backspace":
		m.goTo(stepSignIn)
	}
	return nil
}

func (m *model) keySafety(k string) tea.Cmd {
	n := len(m.safety)
	switch k {
	case "up", "k":
		m.safetyCur = (m.safetyCur + n - 1) % n
	case "down", "j", "tab":
		m.safetyCur = (m.safetyCur + 1) % n
	case "space", "x":
		m.setSafety(m.safetyCur, !m.safety[m.safetyCur])
	case "left", "h":
		m.setSafety(m.safetyCur, false)
	case "right", "l":
		m.setSafety(m.safetyCur, true)
	case "r":
		if m.settingsErr != "" {
			m.settingsErr = ""
			return m.loadSettings()
		}
	case "enter":
		m.goTo(stepApply)
	case "esc", "backspace":
		m.goTo(stepTools)
	}
	return nil
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

// setSafety flips a switch on screen only. Nothing is written until Apply.
func (m *model) setSafety(i int, on bool) {
	if !m.settingsKnown {
		m.nudge()
		return
	}
	m.safety[i] = on
	m.safetyKnob[i].target = b2f(on)
	m.pops["safety"] = 1
}

// ─────────────────────────────────────────────────────────────────────────────
// Help
// ─────────────────────────────────────────────────────────────────────────────

func kb(keys, desc string) key.Binding {
	return key.NewBinding(key.WithKeys(keys), key.WithHelp(keys, desc))
}

func (m *model) bindings() []key.Binding {
	quit := kb("q", "quit")
	switch m.step {
	case stepWelcome:
		if m.noMotion {
			return []key.Binding{kb("enter", "set up"), kb("b", "backdrop"), quit}
		}
		return []key.Binding{kb("enter", "set up"), kb("r", "replay intro"), kb("b", "backdrop"), quit}
	case stepSignIn:
		switch m.signPhase {
		case signLoading:
			return []key.Binding{kb("esc", "back"), quit}
		case signConnecting:
			if m.signURL != "" {
				return []key.Binding{kb("c", "copy link"), kb("esc", "cancel"), quit}
			}
			return []key.Binding{kb("esc", "cancel"), quit}
		case signDone:
			return []key.Binding{kb("enter", "continue"), kb("s", "switch server"), kb("esc", "back"), quit}
		case signError:
			return []key.Binding{kb("enter", "try again"), kb("esc", "back"), quit}
		}
		if m.signChoice == choiceSelf {
			return []key.Binding{kb("enter", "sign in"), kb("↑", brandName), kb("esc", "back"), kb("ctrl+c", "quit")}
		}
		return []key.Binding{kb("enter", "sign in"), kb("↓", "self-hosted"), kb("esc", "back"), quit}
	case stepTools:
		if !m.clientsKnown {
			if m.clientsErr != "" {
				return []key.Binding{kb("r", "try again"), kb("esc", "back"), quit}
			}
			return []key.Binding{kb("esc", "back"), quit}
		}
		return []key.Binding{kb("↑/↓", "move"), kb("space", "switch"), kb("a", "all"), kb("enter", "continue"), kb("esc", "back"), quit}
	case stepSafety:
		return []key.Binding{kb("↑/↓", "move"), kb("space", "switch"), kb("enter", "apply"), kb("esc", "back"), quit}
	case stepApply:
		switch m.apply.phase {
		case applyDone:
			return []key.Binding{kb("enter", "continue"), kb("esc", "back"), quit}
		case applyFailed:
			return []key.Binding{kb("enter", "try again"), kb("esc", "back"), quit}
		}
		return []key.Binding{quit}
	default:
		if m.noMotion {
			return []key.Binding{kb("c", "copy prompt"), kb("enter", "done")}
		}
		return []key.Binding{kb("c", "copy prompt"), kb("r", "pulse"), kb("enter", "done")}
	}
}
