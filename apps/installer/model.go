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
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// defaultAttachmentsEnabled controls the initial state of the Attachments
// opt-in toggle on both fresh installs and --update-review.
const defaultAttachmentsEnabled = true

type step int

const (
	stepWelcome step = iota
	stepSignIn
	stepTools
	stepAttachments
	stepApply
	stepReady
	stepCount
)

var stepNames = [stepCount]string{"Welcome", "Sign in", "Tools", "Attachments", "Apply", "Go Live"}

// Sign-in phases.
const (
	signLoading    = iota // still asking the CLI whether this PC is signed in
	signChoose            // ready to open browser and sign in
	signConnecting        // agentchat setup is running
	signDone              // signed in
	signError             // sign-in (or the first look at this PC) failed
)

const (
	minWidth  = 60
	minHeight = 18
)

type options struct {
	noMotion         bool
	forceDark        *bool
	nativeClip       bool   // also hand copied text to wl-copy / pbcopy / xclip
	demo             bool   // the backend is a rehearsal
	server           string // a server to offer on the Sign in step (--server)
	backdrop         backdropStyle
	intro            introKind
	updateReview     bool            // existing-user feature review flow (--update-review)
	updateFeatures   []UpdateFeature // ordered features to review in --update-review mode
	seenFeaturesPath string          // optional override for seen-features.json (tests)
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

	step           step
	frame          int
	stepFrame      int
	ticking        bool
	completed      bool // reached the ready screen
	mutated        bool // Apply changed, or tried to change, something on this PC
	signedNow      bool // sign-in happened during this run
	serverSwitched bool // server setting changed or old sign-in was cleared during this run

	// what the CLI told us about this PC
	status           Status
	statusKnown      bool
	statusLoading    bool
	statusSeq        int
	initialStatusSet bool
	initialSignedIn  bool
	initialServerURL string
	preErr           string // the first look at this PC failed

	clients      []Client
	clientsKnown bool
	clientsErr   string

	// springs shared by every step
	tabX, tabW spring
	shake      spring
	pops       map[string]float64

	// the Great Wave backdrop behind every page (backdrop.go)
	backdrop      backdropLevel
	bd            backdrop
	bg            rgb // the terminal's background, once it has told us
	bgKnown       bool
	knock         image.Rectangle // the clearing around the page on the last frame
	hideMark      bool            // Welcome leaves the wordmark to the spring intro
	waveT         int             // the ribbons' clock, in frames
	wavePhase     float64         // and where that has carried them, in seconds of drift
	halo          haloMode
	style         backdropStyle // the picture behind the pages (v switches)
	bursts        loomBursts    // the last packet bursts and rain cascade
	loomConn      [loomN]spring // smooth per-harness connect/disconnect progress (0..1)
	loomInit      bool          // true once loomConn has snapped to initial client selection
	shown         backdropStyle // the picture on screen
	from          backdropStyle // the picture dissolving away
	xfade         float64       // how far the dissolve has got, 1 when done
	bdOld         backdrop      // the outgoing picture's cache
	orbit         [4]spring     // the loom orbit's centre and radii (cx, cy, rx, ry), sprung between pages
	orbitInit     bool          // the orbit has had its first (snapped) frame
	orbitSize     image.Point   // the window the orbit was laid out for
	lastOrbit     loomOrbit     // the orbit last drawn, frozen for an outgoing Loom fade
	lastOrbitOK   bool
	lastGlide     float64
	lastCelebrate float64
	lastBursts    loomBursts
	fromOrbit     loomOrbit // frozen outgoing orbit while the Loom fades out (never resizes)
	fromGlide     float64
	fromCelebrate float64
	fromBursts    loomBursts
	singAt        singGeo // where the black hole was last drawn
	holeSpin      spring  // the singularity's spin
	spinPhase     float64 // and the swirl it has turned through
	spinUp        int     // frames spent winding up while signing in
	spinHot       int     // frames left at full spin after signing in
	flash         float64 // the photon ring's flash
	inMotes       []vmote // motes spiralling into the hole
	nsSlide       spring  // Go Live's Next Step sliding up into place, in rows
	celebrate     spring  // Go Live's celebration, faded in and out
	shock         spring  // the shockwave's radius, 0 to 1
	waveWait      bool    // a slow ribbon tick is on its way
	swell         spring  // an energy swell on every step change
	glide         spring  // the ribbons' pose, gliding to each step's own

	// welcome
	intro        intro // the opening pulse that plays before Welcome loads
	welcomeFrame int
	letters      []spring
	ctaArrow     spring

	// sign in
	signPhase          int
	signRun            int // bumps on every attempt, so late messages are ignored
	signCancel         context.CancelFunc
	signAttempted      bool   // a non-demo sign-in attempt was started
	signTarget         string // explicit server requested for this sign-in attempt
	signServerMismatch string
	signStatus         string
	signURL            string // where to sign in, when no browser could be opened
	signCode           string
	signManual         bool // the CLI could not open a browser: show the link
	signErr            string
	signServer         string // the server this PC is signed in to
	signAccount        string
	signGreetFrame     int    // types out the signed-in singularity greeting
	wireOpen           spring // the track unfolding into view
	wire               spring // the travelling dot
	wireFill           spring // the line filling in once signed in

	// harnesses
	selected  map[string]bool
	baseline  map[string]bool // fully connected harnesses when this run started
	installed map[string]bool // harnesses with any existing config (MCP or hooks)
	disabled  map[string]bool // harnesses currently disabled in their config
	knobs     map[string]*spring
	cur       int

	// attachments & update-review
	updateReview              bool
	updateFeatures            []UpdateFeature
	updateFeatureIdx          int
	seenFeaturesPath          string
	attachmentsEnabled        bool
	attachmentsBaselineSet    bool
	attachmentsBaselineOn     bool
	attachmentsBaselinePolicy string
	attachmentsPolicyLoaded   bool
	attachmentsTouched        bool
	attachKnob                spring

	// apply (per-run progress and cumulative committed receipt notes)
	apply               applyState
	appliedApprovals    []applyNote
	appliedRestartNotes []committedRestartNote
	progress            spring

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
	blockX      int // where the centred page sits, for confetti placement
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
	m := &model{
		be:                 be,
		noMotion:           o.noMotion,
		nativeClip:         o.nativeClip,
		demo:               o.demo,
		wantServer:         strings.TrimSpace(o.server),
		style:              o.backdrop,
		updateReview:       o.updateReview,
		updateFeatures:     append([]UpdateFeature(nil), o.updateFeatures...),
		seenFeaturesPath:   o.seenFeaturesPath,
		attachmentsEnabled: defaultAttachmentsEnabled,
	}
	if m.updateReview && len(m.updateFeatures) == 0 {
		m.updateFeatures = append([]UpdateFeature(nil), registeredUpdateFeatures...)
	}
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
	m.wireOpen = newSpring(6.5, 0.6)
	m.wire = newSpring(4.2, 0.62)
	m.wireFill = newSpring(5, 0.9)
	m.termPop = newSpring(8, 0.62)
	m.chip = newSpring(5, 0.9)
	m.packet = newSpring(3.2, 1)
	m.copied = newSpring(11, 0.38)
	m.whirl = newSpring(2.4, 1)
	m.ctaArrow = newSpring(7, 0.45)
	m.pops = map[string]float64{}
	m.swell = newSpring(5.5, 0.5) // a swell that rolls through and dies away
	m.glide = newSpring(3.2, 1.0) // an unhurried glide, settled in about two seconds
	m.celebrate = newSpring(2.4, 1.0)
	m.shock = newSpring(3.4, 1.0)  // fast out of the page, easing as it spreads
	m.holeSpin = newSpring(2, 0.8) // the original's spin spring
	m.holeSpin.set(1)
	m.nsSlide = newSpring(5, 0.85)
	m.letters = bouncyLetters(letterCount(brandWordmark))
	if m.noMotion {
		m.ctaArrow.set(0)
		for i := range m.letters {
			m.letters[i].set(0)
		}
	} else {
		m.ctaArrow.set(ctaArrowPark)
	}

	m.selected = map[string]bool{}
	m.baseline = map[string]bool{}
	m.installed = map[string]bool{}
	m.disabled = map[string]bool{}
	m.knobs = map[string]*spring{}
	m.attachKnob = newSpring(13, 0.55)
	m.attachKnob.set(b2f(m.attachmentsEnabled))
	for i := range m.orbit {
		m.orbit[i] = newSpring(4.2, 0.92) // a calm breath, the feel of a harness connecting
	}
	for i := range m.loomConn {
		m.loomConn[i] = newSpring(5.5, 0.90)
		m.loomConn[i].set(1)
		m.bursts.active[i] = true
		m.bursts.conn[i] = 100
	}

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
}

// ─────────────────────────────────────────────────────────────────────────────
// Messages from the CLI
// ─────────────────────────────────────────────────────────────────────────────

type statusMsg struct {
	seq int
	v   Status
	err error
}

type clientsMsg struct {
	v   ClientList
	err error
}

type attachmentPolicyMsg struct {
	policy string
	ok     bool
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
	m.statusSeq++
	m.statusLoading = true
	seq, be := m.statusSeq, m.be
	return m.call(func(ctx context.Context) tea.Msg { v, err := be.Status(ctx); return statusMsg{seq, v, err} })
}

func (m *model) loadClients() tea.Cmd {
	be := m.be
	return m.call(func(ctx context.Context) tea.Msg { v, err := be.Clients(ctx); return clientsMsg{v, err} })
}

func (m *model) loadAttachmentPolicy() tea.Cmd {
	be := m.be
	return m.call(func(ctx context.Context) tea.Msg {
		policy, ok := be.GetAttachmentPolicy(ctx)
		return attachmentPolicyMsg{policy: policy, ok: ok}
	})
}

// preflight looks at this PC while the Welcome screen plays. Both calls are
// read-only. Update-review mode skips Sign in and Tools, so no preflight runs.
func (m *model) preflight() tea.Cmd {
	if m.updateReview {
		return nil
	}
	return tea.Batch(m.loadStatus(), m.loadClients())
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

// harnessDelta is what Apply has to do: connect or repair the harnesses
// switched on that are not fully connected, and disconnect any switched off
// that have active existing config (including orphaned hooks), while leaving
// untouched disabled entries alone unless the person turns them on.
func (m *model) harnessDelta() (enable, disable []string) {
	for _, c := range m.clients {
		switch {
		case m.selected[c.ID] && !m.baseline[c.ID]:
			enable = append(enable, c.ID)
		case !m.selected[c.ID] && m.installed[c.ID] && !m.disabled[c.ID]:
			disable = append(disable, c.ID)
		}
	}
	return enable, disable
}

// preserveClaudeChannel reports whether a plan enabling the given harnesses
// must pass --claude-channel so Claude Code's opt-in channel push is preserved.
func (m *model) preserveClaudeChannel(enable []string) bool {
	if !containsID(enable, "claude") {
		return false
	}
	for _, c := range m.clients {
		if c.ID == "claude" {
			return c.ClaudeChannel
		}
	}
	return false
}

func (m *model) connectedCount() int {
	n := 0
	for _, c := range m.clients {
		if m.baseline[c.ID] {
			n++
		}
	}
	return n
}

// readyDegraded reports whether setup completed with unresolved doctor failures
// or zero usable harnesses connected.
func (m *model) readyDegraded() bool {
	if m.demo {
		return false
	}
	if len(m.apply.failures) > 0 {
		return true
	}
	return len(m.clients) > 0 && m.connectedCount() == 0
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
	return u == "" || sameServerOrigin(u, m.status.DefaultServerURL)
}

type headerTab struct {
	step  step
	label string
}

func (m *model) headerTabs() []headerTab {
	if m.updateReview {
		tabs := make([]headerTab, 0, len(m.updateFeatures)+2)
		tabs = append(tabs, headerTab{step: stepWelcome, label: "Welcome"})
		for _, f := range m.updateFeatures {
			tabs = append(tabs, headerTab{step: f.Step, label: f.Title})
		}
		tabs = append(tabs, headerTab{step: stepApply, label: "Done"})
		return tabs
	}
	tabs := make([]headerTab, stepCount)
	for i := step(0); i < stepCount; i++ {
		tabs[i] = headerTab{step: i, label: stepNames[i]}
	}
	return tabs
}

func (m *model) activeTabIndex(tabs []headerTab) int {
	for i, t := range tabs {
		if t.step == m.step {
			return i
		}
	}
	return 0
}

// tabGeometry returns the x offset and width of each step label inside the
// header column, or ok=false when the header is in compact mode.
func (m *model) tabGeometry() (tabs []headerTab, xs, ws []int, ok bool) {
	tabs = m.headerTabs()
	cw, _ := m.column()
	gap := 3
	total := func() int {
		t := 0
		for _, tab := range tabs {
			t += lipgloss.Width(tab.label)
		}
		return t + gap*(len(tabs)-1)
	}
	brandW := lipgloss.Width(m.brandLabel()) + 2
	if total()+brandW > cw {
		gap = 2
	}
	if total()+brandW > cw {
		gap = 1
	}
	if total()+brandW > cw {
		return tabs, nil, nil, false
	}
	xs = make([]int, len(tabs))
	ws = make([]int, len(tabs))
	x := cw - total()
	for i, tab := range tabs {
		xs[i], ws[i] = x, lipgloss.Width(tab.label)
		x += ws[i] + gap
	}
	return tabs, xs, ws, true
}

func (m *model) syncTabs(snap bool) {
	tabs, xs, ws, ok := m.tabGeometry()
	idx := m.activeTabIndex(tabs)
	if !ok {
		cw, _ := m.column()
		m.tabX.target = 0
		m.tabW.target = float64(cw) * float64(idx+1) / float64(max(1, len(tabs)))
	} else {
		m.tabX.target = float64(xs[idx])
		m.tabW.target = float64(ws[idx])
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
		cmd = m.onStatus(msg)
	case clientsMsg:
		m.onClients(msg)
	case attachmentPolicyMsg:
		m.onAttachmentPolicy(msg)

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

	case tea.KeyPressMsg:
		cmd = m.handleKey(msg)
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
		return !m.noMotion // gentle shimmer keeps the hero alive when motion is on
	case stepSignIn:
		if m.signPhase == signConnecting || m.signPhase == signLoading || (m.signPhase == signDone && !m.noMotion) {
			return true
		}
	case stepTools:
		if !m.clientsKnown && m.clientsErr == "" {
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
	out := []*spring{&m.tabX, &m.tabW, &m.shake, &m.progress, &m.wireOpen, &m.wire, &m.wireFill,
		&m.termPop, &m.chip, &m.packet, &m.copied, &m.whirl, &m.ctaArrow, &m.swell, &m.glide, &m.celebrate, &m.shock, &m.holeSpin, &m.nsSlide, &m.attachKnob}
	for i := range m.letters {
		out = append(out, &m.letters[i])
	}
	for i := range m.loomConn {
		out = append(out, &m.loomConn[i])
	}
	for i := range m.orbit {
		out = append(out, &m.orbit[i])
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
		if !m.noMotion {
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
			if m.welcomeTyped() >= len([]rune(m.welcomeCTAText())) {
				m.ctaArrow.target = 0
			}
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
				if m.updateReview {
					m.pending = append(m.pending, m.quit())
				} else {
					m.goTo(stepReady)
				}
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

func (m *model) onStatus(msg statusMsg) tea.Cmd {
	if msg.seq != m.statusSeq {
		return nil // ignore stale responses from an earlier status check
	}
	m.statusLoading = false
	if msg.err != nil {
		if m.signPhase == signLoading {
			m.preErr = msg.err.Error()
			m.signPhase = signError
			m.signErr = m.preErr
		}
		return nil
	}
	m.status, m.statusKnown, m.preErr = msg.v, true, ""
	var followUp tea.Cmd
	if !m.initialStatusSet {
		m.initialStatusSet = true
		m.initialSignedIn = msg.v.SignedIn()
		m.initialServerURL = msg.v.ServerURL
		if msg.v.SignedIn() && !m.attachmentsPolicyLoaded {
			m.attachmentsPolicyLoaded = true
			followUp = m.loadAttachmentPolicy()
		}
	}
	if m.signPhase != signLoading {
		// Reconcile live status after a cancelled, failed, or completed sign-in
		// so the UI and exit receipt reflect the daemon's real account state.
		if m.status.SignedIn() {
			m.signServer = m.status.ServerURL
			if who := oneLine(m.status.Account); who != "" {
				m.signAccount = who
			}
			if m.signAttempted && (!m.initialSignedIn || !sameServerOrigin(m.status.ServerURL, m.initialServerURL)) {
				m.signedNow = true
			} else if m.initialSignedIn && sameServerOrigin(m.status.ServerURL, m.initialServerURL) && !m.signedNow {
				m.serverSwitched = false
			}
		} else if m.signAttempted {
			m.signServer = ""
			m.signAccount = ""
			if !m.demo && (m.initialSignedIn || (m.status.ServerURL != "" && !sameServerOrigin(m.status.ServerURL, m.initialServerURL))) {
				m.serverSwitched = true
			}
		}
		return followUp
	}
	if m.status.SignedIn() {
		m.signServer = m.status.ServerURL
		if who := oneLine(m.status.Account); who != "" {
			m.signAccount = who
		}
		wants := m.wantServer != "" && !sameServerOrigin(m.wantServer, m.signServer)
		if !wants {
			m.signPhase = signDone
			m.signGreetFrame = 0
			m.flareWave()
			m.wireOpen.set(1)
			m.wire.set(0.5)
			m.wireFill.set(1)
			return followUp
		}
	}
	m.signPhase = signChoose
	return followUp
}

func (m *model) onAttachmentPolicy(msg attachmentPolicyMsg) {
	if !msg.ok {
		return
	}
	on := msg.policy != "disabled"
	m.attachmentsBaselineSet = true
	m.attachmentsBaselineOn = on
	m.attachmentsBaselinePolicy = msg.policy
	if !m.attachmentsTouched {
		m.attachmentsEnabled = on
		m.attachKnob.set(b2f(on))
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
		m.baseline[c.ID] = c.FullyConnected()
		m.installed[c.ID] = c.HasAnyConfig()
		m.disabled[c.ID] = c.Disabled
		anyConfigured = anyConfigured || c.HasAnyConfig()
	}
	if !first && m.step >= stepTools {
		return // keep the person's own choices
	}
	// A first run offers everything found on this PC. A later run starts
	// from what is configured today, without auto-re-enabling disabled entries.
	for _, c := range m.clients {
		on := c.Configured && !c.Disabled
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

// normalizedAuthority returns a canonical "scheme://host[:port]" authority
// with lowercased scheme and hostname and default ports (:443 for https, :80
// for http) omitted while retaining explicit non-default ports.
func normalizedAuthority(u *url.URL) string {
	if u == nil || u.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

// sameServerOrigin compares two server URLs by canonical scheme, host,
// effective port and trimmed path so trailing slashes, default ports or case
// differences match accurately.
func sameServerOrigin(a, b string) bool {
	ua, ea := url.Parse(strings.TrimSpace(a))
	ub, eb := url.Parse(strings.TrimSpace(b))
	if ea != nil || eb != nil || normalizedAuthority(ua) == "" || normalizedAuthority(ub) == "" {
		return strings.TrimRight(strings.TrimSpace(a), "/") == strings.TrimRight(strings.TrimSpace(b), "/")
	}
	return normalizedAuthority(ua) == normalizedAuthority(ub) &&
		strings.TrimRight(ua.Path, "/") == strings.TrimRight(ub.Path, "/")
}

// validSignURL checks that a device-login verification URL returned by the CLI
// uses a safe scheme (https or loopback http), has no userinfo or fragment,
// and matches the expected server origin when one is known.
func validSignURL(raw, expectedServer string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return false
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !loopback {
			return false
		}
	default:
		return false
	}
	if expectedServer != "" {
		exp, err := url.Parse(strings.TrimSpace(expectedServer))
		if err != nil || normalizedAuthority(exp) == "" {
			return false
		}
		if normalizedAuthority(u) != normalizedAuthority(exp) {
			return false
		}
	}
	return true
}

// signInServer works out the --server argument for sign-in. Passing the
// managed default_server_url explicitly ensures a stopped daemon with a prior
// server setting cannot silently resume the wrong server.
func (m *model) signInServer() (server string, ok bool) {
	if m.wantServer != "" {
		return m.wantServer, true
	}
	if m.status.DefaultServerURL != "" {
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
	if !m.demo {
		m.signAttempted = true
	}
	// Switching to a different server clears the old enrollment immediately in
	// the daemon; invalidate stale signed-in status before setup starts so
	// backing out on failure never returns to the old account.
	if m.status.SignedIn() && server != "" && !sameServerOrigin(server, m.status.ServerURL) {
		m.status.Connected = false
		m.status.ServerURL = ""
		m.status.Account = ""
		m.signServer = ""
		m.signAccount = ""
		if !m.demo {
			m.serverSwitched = true
		}
	}
	m.statusSeq++
	m.statusLoading = false
	m.signTarget = server
	m.signServerMismatch = ""
	m.signPhase = signConnecting
	m.signStatus = "Starting " + brandName + "…"
	m.signURL, m.signCode, m.signManual, m.signErr = "", "", false, ""
	m.stepFrame = 0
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
		expected := m.signTarget
		if expected == "" {
			expected = m.signServer
		}
		if validSignURL(ev.URL, expected) {
			m.signURL = strings.TrimSpace(ev.URL)
		} else {
			m.signURL = ""
		}
		m.signCode, m.signManual = ev.FallbackCode, !ev.Callback
		m.signStatus = "Waiting for you to sign in…"
	case evSignedIn, evAlreadySignedIn:
		if ev.Server != "" {
			m.signServer = ev.Server
			if m.signTarget != "" && !sameServerOrigin(ev.Server, m.signTarget) {
				m.signServerMismatch = "signed in to " + oneLine(ev.Server) + " instead of " + oneLine(m.signTarget)
				return
			}
		}
		m.signAccount = oneLine(ev.Account)
		if ev.Event == evSignedIn {
			m.signedNow = true
		}
	}
}

func (m *model) onSignDone(err error) tea.Cmd {
	m.signCancel = nil
	if err == nil && m.signServerMismatch != "" {
		err = &signMismatchError{msg: m.signServerMismatch}
	}
	if err != nil {
		m.signPhase = signError
		m.signErr = err.Error()
		m.nudge()
		return m.loadStatus()
	}
	m.signPhase = signDone
	m.signGreetFrame = 0
	m.flareWave()
	m.wireOpen.target = 1
	m.wire.target = 0.5
	m.wireFill.target = 1
	m.pops["signin"] = 1
	return m.loadStatus()
}

type signMismatchError struct{ msg string }

func (e *signMismatchError) Error() string { return e.msg }

// signLabel is what sits at the far end of the track.
func (m *model) signLabel() string {
	s := m.signServer
	if m.isDefaultServer(s) {
		return brandName
	}
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return oneLine(u.Host)
	}
	return brandName
}

// canReturnToSignDone reports whether backing out of the server picker with
// Esc may return to the signed-in screen: only when confirmed live status is
// signed in and matches the active server.
func (m *model) canReturnToSignDone() bool {
	if !m.statusKnown || m.statusLoading || !m.status.SignedIn() {
		return false
	}
	if m.wantServer != "" && !sameServerOrigin(m.wantServer, m.status.ServerURL) {
		return false
	}
	active := m.signTarget
	if active == "" {
		active = m.signServer
	}
	if active != "" && !sameServerOrigin(m.status.ServerURL, active) {
		return false
	}
	return true
}

// ─────────────────────────────────────────────────────────────────────────────
// Keys
// ─────────────────────────────────────────────────────────────────────────────

func (m *model) handleKey(msg tea.KeyPressMsg) tea.Cmd {
	k := msg.String()
	if k == "ctrl+c" {
		return m.requestQuit(true)
	}
	if k == "q" {
		return m.requestQuit(false)
	}
	if m.width < minWidth || m.height < minHeight {
		if k == "esc" {
			return m.requestQuit(false)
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

	// b cycles the backdrop on every page.
	if k == "b" {
		m.cycleBackdrop()
		return nil
	}
	// f switches how the ribbons give way to the page.
	if k == "f" {
		m.cycleHalo()
		return nil
	}
	// v switches the picture itself.
	if k == "v" {
		m.cycleStyle()
		return nil
	}

	switch m.step {
	case stepWelcome:
		switch k {
		case "enter", "space", "right", "l":
			if m.updateReview {
				m.updateFeatureIdx = 0
				if len(m.updateFeatures) > 0 {
					m.goTo(m.updateFeatures[0].Step)
				} else {
					return m.quit()
				}
			} else {
				m.goTo(stepSignIn)
			}
		case "esc", "backspace":
			if m.updateReview {
				return m.requestQuit(false)
			}
		case "r":
			m.startIntro()
		}

	case stepSignIn:
		return m.keySignIn(msg, k)

	case stepTools:
		return m.keyTools(k)

	case stepAttachments:
		return m.keyAttachments(k)

	case stepApply:
		switch k {
		case "enter":
			switch m.apply.phase {
			case applyDone:
				if m.updateReview {
					return m.quit()
				}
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
				if m.updateReview && len(m.updateFeatures) > 0 {
					m.updateFeatureIdx = len(m.updateFeatures) - 1
					m.goTo(m.updateFeatures[m.updateFeatureIdx].Step)
				} else {
					m.goTo(stepAttachments)
				}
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
		case "enter", "space":
			return m.startSignIn()
		case "esc", "backspace":
			if m.canReturnToSignDone() {
				m.signPhase = signDone
				m.signGreetFrame = 0
				return nil
			}
			m.goTo(stepWelcome)
		}

	case signConnecting:
		switch k {
		case "esc", "backspace":
			m.cancelSignIn()
			m.signRun++ // whatever the stopped attempt still says is ignored
			m.signPhase = signChoose
			return m.loadStatus()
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
			return m.startSignIn()
		case "esc", "backspace":
			if !m.statusKnown {
				m.goTo(stepWelcome)
				return nil
			}
			m.signPhase = signChoose
		}

	case signDone:
		switch k {
		case "enter", "space", "right", "l":
			m.goTo(stepTools)
		case "r":
			m.signGreetFrame = 0 // the greeting types again, and the flare rolls out
			m.flareWave()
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
		m.goTo(stepAttachments)
	case "esc", "backspace":
		m.goTo(stepSignIn)
	}
	return nil
}

func (m *model) setAttachments(on bool) {
	m.attachmentsTouched = true
	m.attachmentsEnabled = on
	m.attachKnob.target = b2f(on)
	m.pops["attach"] = 1
}

func (m *model) keyAttachments(k string) tea.Cmd {
	switch k {
	case "space", "x":
		m.setAttachments(!m.attachmentsEnabled)
	case "left", "h":
		m.setAttachments(false)
	case "right", "l":
		m.setAttachments(true)
	case "enter":
		if m.updateReview {
			if m.updateFeatureIdx+1 < len(m.updateFeatures) {
				m.updateFeatureIdx++
				m.goTo(m.updateFeatures[m.updateFeatureIdx].Step)
			} else {
				m.goTo(stepApply)
			}
		} else {
			m.goTo(stepApply)
		}
	case "esc", "backspace":
		if m.updateReview {
			if m.updateFeatureIdx > 0 {
				m.updateFeatureIdx--
				m.goTo(m.updateFeatures[m.updateFeatureIdx].Step)
				return nil
			}
			return m.requestQuit(false)
		}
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
		enterDesc := "set up"
		if m.updateReview {
			enterDesc = "see updates"
		}
		if m.noMotion {
			return []key.Binding{kb("enter", enterDesc), kb("b", "backdrop"), quit}
		}
		return []key.Binding{kb("enter", enterDesc), kb("r", "replay intro"), kb("b", "backdrop"), quit}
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
			return []key.Binding{kb("enter", "continue"), kb("esc", "back"), quit}
		case signError:
			return []key.Binding{kb("enter", "try again"), kb("esc", "back"), quit}
		}
		return []key.Binding{kb("enter", "sign in"), kb("esc", "back"), quit}
	case stepTools:
		if !m.clientsKnown {
			if m.clientsErr != "" {
				return []key.Binding{kb("r", "try again"), kb("esc", "back"), quit}
			}
			return []key.Binding{kb("esc", "back"), quit}
		}
		return []key.Binding{kb("↑/↓", "move"), kb("space", "switch"), kb("a", "all"), kb("enter", "continue"), kb("esc", "back"), quit}
	case stepAttachments:
		if m.updateReview {
			enterDesc := "save"
			if m.updateFeatureIdx+1 < len(m.updateFeatures) {
				enterDesc = "continue"
			}
			escDesc := "cancel"
			if m.updateFeatureIdx > 0 {
				escDesc = "back"
			}
			return []key.Binding{kb("space", "switch"), kb("enter", enterDesc), kb("esc", escDesc), quit}
		}
		return []key.Binding{kb("space", "switch"), kb("enter", "apply"), kb("esc", "back"), quit}
	case stepApply:
		switch m.apply.phase {
		case applyDone:
			if m.updateReview {
				return []key.Binding{kb("enter", "done")}
			}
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
