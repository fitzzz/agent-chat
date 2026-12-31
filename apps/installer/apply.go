package main

import (
	"context"
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// Apply is the only step that changes this PC. It runs the real CLI, one
// command at a time, in a fixed order:
//
//  1. Commit staged binaries & background service (on fresh consent-first installs)
//  2. agentchat clients plan + clients apply, when a harness was switched
//  3. agentchat settings attachments on|off
//  4. agentchat doctor
//
// In --update-review mode, Apply runs only the selected update feature steps
// (for v1, step 3) and records the reviewed feature IDs in seen-features.json.
//
// and then stops at 100% until the person presses enter (or moves on to Go Live
// cleanly when there are no notes).

const (
	applyIdle = iota
	applyRunning
	applyDone
	applyFailed
)

type rowState int

const (
	rowPending rowState = iota
	rowRunning
	rowOK
	rowWarn
	rowFail
)

// applyRow is one line of the Apply page.
type applyRow struct {
	key    string
	label  string
	state  rowState
	detail string // a quiet word after the label
	fix    string // a command that would put a problem right
}

type applyKind int

const (
	kindInstall applyKind = iota
	kindPlan
	kindApply
	kindAttachments
	kindDoctor
)

// applyStep is one CLI command.
type applyStep struct {
	kind applyKind
	cmd  string // the quiet "$ agentchat ..." preview
}

// manualStep is a harness the CLI would not edit (a read-only or Nix-managed
// file), with the CLI's own reason, path, snippet to add by hand, and an
// optional note when companion edits for the same harness were also skipped.
type manualStep struct {
	name, path, reason, snippet, note string
}

// applyWarning is a deduplicated warning or failure from clients plan,
// settings, or doctor, paired with an optional CLI-suggested fix command.
type applyWarning struct {
	harness, message, fix string
}

// applyNote is a deduplicated post-apply approval or follow-up instruction
// from PlanEdit.notes (for example Codex hook review or Cursor MCP enable).
type applyNote struct {
	harness, message string
}

// committedRestartNote tracks a committed restart instruction alongside the
// enabled harnesses that produced it, so it stays in the final receipt across
// later no-change Apply passes and is retired only if every one of those
// harnesses is later disabled.
type committedRestartNote struct {
	harnesses []string
	message   string
}

type applyState struct {
	phase    int
	run      int // bumps on every start, so late results are ignored
	steps    []applyStep
	idx      int
	done     int // commands finished, for the progress bar
	dwell    int // frames the current command has been on screen
	result   *applyMsg
	rows     []applyRow
	reveal   int  // harness rows still to tick over, one at a time
	started  bool // the first command has been sent
	inFlight bool // a CLI command for the current step is currently running

	enable, disable []string
	plan            Plan
	replanned       bool
	attempts        int
	manual          []manualStep
	approvals       []applyNote
	warnings        []applyWarning
	failures        []applyWarning
	restartNote     string
	failure         string
	notes           int // rows that ended as a warning or a failure
	settled         int // frames a clean finish has rested at 100%
}

// recordWarning stores a non-empty warning once (deduped by message), filling
// in a fix command if a later source supplies one.
func (a *applyState) recordWarning(harness, msg, fix string) {
	msg = oneLine(msg)
	fix = oneLine(fix)
	if msg == "" {
		return
	}
	for i := range a.warnings {
		if a.warnings[i].message == msg {
			if a.warnings[i].fix == "" && fix != "" {
				a.warnings[i].fix = fix
			}
			return
		}
	}
	a.warnings = append(a.warnings, applyWarning{
		harness: oneLine(harness),
		message: msg,
		fix:     fix,
	})
}

// recordFailure stores an unresolved failure once (uncapped for the receipt).
func (a *applyState) recordFailure(harness, msg, fix string) {
	msg = oneLine(msg)
	fix = oneLine(fix)
	if msg == "" {
		return
	}
	for i := range a.failures {
		if a.failures[i].message == msg {
			if a.failures[i].fix == "" && fix != "" {
				a.failures[i].fix = fix
			}
			return
		}
	}
	a.failures = append(a.failures, applyWarning{
		harness: oneLine(harness),
		message: msg,
		fix:     fix,
	})
}

const codexHooksApprovalNote = "Approve the Codex hooks the next time you launch it."

func normalizeApprovalNote(harness, msg string) string {
	msg = oneLine(msg)
	if msg == "" {
		return ""
	}
	if strings.EqualFold(oneLine(harness), "codex") &&
		strings.HasPrefix(strings.ToLower(msg), "codex prompts once on next launch") {
		return codexHooksApprovalNote
	}
	return msg
}

// recordApproval stores a non-empty PlanEdit.notes instruction once.
func (a *applyState) recordApproval(harness, msg string) {
	msg = normalizeApprovalNote(harness, msg)
	if msg == "" {
		return
	}
	for i := range a.approvals {
		if a.approvals[i].message == msg {
			return
		}
	}
	a.approvals = append(a.approvals, applyNote{
		harness: oneLine(harness),
		message: msg,
	})
}

// applyMsg is the result of one CLI command.
type applyMsg struct {
	run    int
	kind   applyKind
	err    error
	plan   Plan
	report DoctorReport
}

// minDwell keeps each command on screen long enough to read.
const minDwell = 20

// writing reports whether an already-issued command is currently changing files
// or installing binaries. Pending steps that have not started yet can stop immediately.
func (a *applyState) writing() bool {
	if !a.inFlight || a.idx >= len(a.steps) {
		return false
	}
	switch a.steps[a.idx].kind {
	case kindInstall, kindApply, kindAttachments:
		return true
	}
	return false
}

func cmdline(args ...string) string { return brandCLI + " " + strings.Join(args, " ") }

func (m *model) startApply() {
	a := &m.apply
	run := a.run + 1
	*a = applyState{phase: applyRunning, run: run}
	m.quitting = false
	m.progress.set(0)

	if m.updateReview {
		for _, f := range m.updateFeatures {
			if f.Step == stepAttachments {
				a.steps = append(a.steps, applyStep{kindAttachments, cmdline(attachmentPolicyArgs(m.attachmentsEnabled)...)})
				a.rows = append(a.rows, applyRow{key: "attachments", label: "Attachments"})
			}
		}
		if len(a.steps) == 0 {
			a.phase = applyDone
			m.recordSeenFeatures()
			m.completed = true
			m.progress.target = 1
		}
		return
	}

	a.enable, a.disable = m.harnessDelta()
	if m.be.NeedsInstall() {
		a.steps = append(a.steps, applyStep{kindInstall, "install"})
		a.rows = append(a.rows, applyRow{key: "install", label: "Installing " + brandName})
	}
	if len(a.enable)+len(a.disable) == 0 {
		a.rows = append(a.rows, applyRow{key: "harness", label: "Coding harnesses already up to date", state: rowOK})
	} else {
		a.steps = append(a.steps,
			applyStep{kindPlan, cmdline(planArgs(a.enable, a.disable, m.preserveClaudeChannel(a.enable))...)},
			applyStep{kindApply, cmdline(applyArgs...)})
		for _, id := range a.enable {
			a.rows = append(a.rows, applyRow{key: "h:" + id, label: m.clientName(id)})
		}
		for _, id := range a.disable {
			a.rows = append(a.rows, applyRow{key: "h:" + id, label: m.clientName(id), detail: "disconnect"})
		}
	}
	if m.attachmentsBaselineSet && m.attachmentsEnabled == m.attachmentsBaselineOn {
		label := "Attachments already enabled"
		switch m.attachmentsBaselinePolicy {
		case "disabled":
			label = "Attachments already disabled"
		case "human_turn_only":
			label = "Attachments already configured (human-only)"
		}
		a.rows = append(a.rows, applyRow{key: "attachments", label: label, state: rowOK})
	} else {
		a.steps = append(a.steps, applyStep{kindAttachments, cmdline(attachmentPolicyArgs(m.attachmentsEnabled)...)})
		a.rows = append(a.rows, applyRow{key: "attachments", label: "Attachments"})
	}
	a.steps = append(a.steps, applyStep{kindDoctor, cmdline("doctor")})
	a.rows = append(a.rows,
		applyRow{key: "service", label: "Background service"},
		applyRow{key: "doctor", label: "Health check"})
}

// runStep starts the current command.
func (m *model) runStep() tea.Cmd {
	a := &m.apply
	run, be := a.run, m.be
	st := a.steps[a.idx]
	a.dwell, a.result, a.inFlight = 0, nil, true
	switch st.kind {
	case kindInstall:
		m.mutated = true
		a.row("install").state = rowRunning
		return m.call(func(ctx context.Context) tea.Msg {
			err := be.Install(ctx)
			return applyMsg{run: run, kind: kindInstall, err: err}
		})
	case kindPlan:
		a.setHarnessRows(rowRunning)
		enable, disable := a.enable, a.disable
		claudeChannel := m.preserveClaudeChannel(enable)
		return m.call(func(ctx context.Context) tea.Msg {
			p, err := be.Plan(ctx, enable, disable, claudeChannel)
			return applyMsg{run: run, kind: kindPlan, err: err, plan: p}
		})
	case kindApply:
		m.mutated = true
		plan := a.plan
		return m.call(func(ctx context.Context) tea.Msg {
			_, err := be.Apply(ctx, plan)
			return applyMsg{run: run, kind: kindApply, err: err}
		})
	case kindAttachments:
		m.mutated = true
		a.row("attachments").state = rowRunning
		enabled := m.attachmentsEnabled
		return m.call(func(ctx context.Context) tea.Msg {
			err := be.SetAttachmentPolicy(ctx, enabled)
			return applyMsg{run: run, kind: kindAttachments, err: err}
		})
	default:
		a.row("service").state = rowRunning
		a.row("doctor").state = rowRunning
		return m.call(func(ctx context.Context) tea.Msg {
			r, err := be.Doctor(ctx)
			return applyMsg{run: run, kind: kindDoctor, err: err, report: r}
		})
	}
}

// row finds a row by key. A missing key gets a scratch row, so callers never
// have to check.
func (a *applyState) row(key string) *applyRow {
	for i := range a.rows {
		if a.rows[i].key == key {
			return &a.rows[i]
		}
	}
	return &applyRow{}
}

func (a *applyState) setHarnessRows(s rowState) {
	for i := range a.rows {
		if strings.HasPrefix(a.rows[i].key, "h:") && a.rows[i].state != rowWarn {
			a.rows[i].state = s
		}
	}
}

// advanceApply runs once a frame. It starts the first command when the page
// has landed, and consumes each result once it has been on screen a moment.
func (m *model) advanceApply() {
	a := &m.apply
	if a.phase != applyRunning {
		return
	}
	if !a.started {
		if m.stepFrame < 14 {
			return // the page is still landing
		}
		a.started = true
		m.pending = append(m.pending, m.runStep())
		return
	}
	a.dwell++
	// Harness rows tick over one at a time after the real write lands.
	if a.reveal > 0 && a.dwell%5 == 0 {
		for i := range a.rows {
			if strings.HasPrefix(a.rows[i].key, "h:") && a.rows[i].state == rowRunning {
				a.rows[i].state = rowOK
				m.pops["task:"+a.rows[i].key] = 1
				a.reveal--
				break
			}
		}
		if a.reveal > 0 {
			return
		}
	}
	if a.result == nil || a.dwell < minDwell || a.reveal > 0 {
		return
	}
	res := *a.result
	a.result = nil
	m.finishStep(res)
}

// next moves on to the following command, or finishes.
func (m *model) next() {
	a := &m.apply
	a.idx++
	a.done++
	m.progress.target = min(1, float64(a.done)/float64(max(1, len(a.steps))))
	if m.quitting {
		m.pending = append(m.pending, m.quit())
		return
	}
	if a.idx >= len(a.steps) {
		a.phase = applyDone
		m.recordSeenFeatures()
		if m.updateReview {
			m.completed = true
		}
		a.notes = 0
		for _, r := range a.rows {
			if r.state == rowWarn || r.state == rowFail {
				a.notes++
			}
		}
		m.progress.target = 1
		return
	}
	m.pending = append(m.pending, m.runStep())
}

func (m *model) failApply(msg string) {
	a := &m.apply
	a.phase = applyFailed
	a.failure = msg
	for i := range a.rows {
		if a.rows[i].state == rowRunning {
			a.rows[i].state = rowFail
		}
	}
	m.nudge()
	if m.quitting {
		m.pending = append(m.pending, m.quit())
	}
}

func without(ids, drop []string) []string {
	var out []string
	for _, id := range ids {
		keep := true
		for _, d := range drop {
			keep = keep && id != d
		}
		if keep {
			out = append(out, id)
		}
	}
	return out
}

func containsID(ids []string, target string) bool {
	for _, id := range ids {
		if id == target {
			return true
		}
	}
	return false
}

func (m *model) finishStep(res applyMsg) {
	a := &m.apply
	a.inFlight = false
	switch res.kind {
	case kindInstall:
		if res.err != nil {
			m.failApply(res.err.Error())
			return
		}
		a.row("install").state = rowOK
		m.pops["task:install"] = 1
		m.next()

	case kindPlan:
		if res.err != nil {
			m.failApply(res.err.Error())
			return
		}
		for _, e := range res.plan.Edits {
			for _, w := range e.Warnings {
				a.recordWarning(e.Harness, w, e.FixCommand)
			}
		}
		if blocked := res.plan.blockedIDs(); len(blocked) > 0 {
			// The CLI refuses a plan with a blocked target, so set those
			// harnesses aside, keep the CLI's own reason, path, snippet and
			// any companion skipped edits for the person, and plan the rest again.
			companionPaths := map[string][]string{}
			for _, e := range res.plan.Edits {
				if e.Blocked == nil && e.Action != "blocked" && containsID(blocked, e.Harness) {
					if p := oneLine(e.Path); p != "" {
						companionPaths[e.Harness] = append(companionPaths[e.Harness], p)
					} else {
						companionPaths[e.Harness] = append(companionPaths[e.Harness], "companion config")
					}
				}
			}
			for _, e := range res.plan.Edits {
				if e.Blocked == nil {
					continue
				}
				var note string
				if others := companionPaths[e.Harness]; len(others) > 0 {
					flag := "--enable"
					if containsID(a.disable, e.Harness) {
						flag = "--disable"
					}
					note = fmt.Sprintf("Other edits for %s (%s) were also skipped; after this manual step, run %s clients apply %s %s --yes",
						m.clientName(e.Harness), strings.Join(others, ", "), brandCLI, flag, e.Harness)
				}
				a.manual = append(a.manual, manualStep{
					name:    m.clientName(e.Harness),
					path:    oneLine(e.Path),
					reason:  oneLine(e.Blocked.Reason),
					snippet: e.Blocked.ManualSnippet,
					note:    note,
				})
			}
			for _, id := range blocked {
				r := a.row("h:" + id)
				r.state, r.detail = rowWarn, "needs a manual step"
			}
			a.enable, a.disable = without(a.enable, blocked), without(a.disable, blocked)
			if len(a.enable)+len(a.disable) > 0 {
				if !a.replanned {
					a.replanned = true
					a.steps[a.idx].cmd = cmdline(planArgs(a.enable, a.disable, m.preserveClaudeChannel(a.enable))...)
					m.pending = append(m.pending, m.runStep())
					return
				}
				// Still blocked on a second look: leave the rest alone and record
				// them for the receipt so skipped harnesses are never hidden.
				for _, id := range append(append([]string(nil), a.enable...), a.disable...) {
					flag := "--enable"
					if containsID(a.disable, id) {
						flag = "--disable"
					}
					a.recordWarning(id, m.clientName(id)+" was not changed because another target stayed blocked.",
						brandCLI+" clients apply "+flag+" "+id+" --yes")
				}
				for i := range a.rows {
					if strings.HasPrefix(a.rows[i].key, "h:") && a.rows[i].state == rowRunning {
						a.rows[i].state, a.rows[i].detail = rowWarn, "not changed"
					}
				}
				a.enable, a.disable = nil, nil
			}
			a.idx++ // nothing left to write: skip clients apply
			a.done++
			m.next()
			return
		}
		a.plan = res.plan
		if len(res.plan.Edits) == 0 {
			// Already as asked: there is nothing to write.
			a.setHarnessRows(rowOK)
			m.commitHarnesses()
			a.idx++
			a.done++
		} else if note := oneLine(res.plan.RestartNote); note != "" {
			a.restartNote = note
		}
		m.next()

	case kindApply:
		if res.err != nil {
			// Only retry a confirmed pre-commit stale-plan conflict, and never
			// after the person asked to quit.
			if !m.quitting && a.attempts < 1 && isStalePlanError(res.err) {
				a.attempts++
				a.idx--
				a.done--
				m.pending = append(m.pending, m.runStep())
				return
			}
			m.failApply(res.err.Error())
			return
		}
		m.commitHarnesses()
		var editedEnabled []string
		for _, e := range a.plan.Edits {
			if e.Blocked != nil || e.Action == "blocked" {
				continue
			}
			if containsID(a.enable, e.Harness) && !containsID(editedEnabled, e.Harness) {
				editedEnabled = append(editedEnabled, e.Harness)
			}
			if !containsID(a.disable, e.Harness) {
				for _, n := range e.Notes {
					a.recordApproval(e.Harness, n)
					m.recordAppliedApproval(e.Harness, n)
				}
			}
		}
		if len(editedEnabled) == 0 {
			editedEnabled = append([]string(nil), a.enable...)
		}
		if a.restartNote != "" && len(editedEnabled) > 0 {
			m.recordAppliedRestartNote(editedEnabled, a.restartNote)
		}
		for _, r := range a.rows {
			if strings.HasPrefix(r.key, "h:") && r.state == rowRunning {
				a.reveal++
			}
		}
		if m.noMotion {
			a.setHarnessRows(rowOK)
			a.reveal = 0
		}
		m.next()

	case kindAttachments:
		if res.err != nil {
			m.failApply(res.err.Error())
			return
		}
		m.attachmentsBaselineSet = true
		m.attachmentsBaselineOn = m.attachmentsEnabled
		if m.attachmentsEnabled {
			m.attachmentsBaselinePolicy = "allow_own_computer_workspace"
		} else {
			m.attachmentsBaselinePolicy = "disabled"
		}
		r := a.row("attachments")
		r.state = rowOK
		if m.attachmentsEnabled {
			r.label = "Attachments enabled"
		} else {
			r.label = "Attachments disabled"
		}
		m.pops["task:attachments"] = 1
		m.next()

	case kindDoctor:
		m.showDoctor(res)
		m.next()
	}
}

// recordSeenFeatures persists the reviewed feature IDs (in --update-review
// mode) or all currently registered feature IDs (on a completed fresh install)
// to seen-features.json. Demo runs never write to disk.
func (m *model) recordSeenFeatures() {
	if m.demo {
		return
	}
	var ids []string
	if m.updateReview {
		ids = make([]string, len(m.updateFeatures))
		for i, f := range m.updateFeatures {
			ids[i] = f.ID
		}
	} else {
		ids = registeredUpdateFeatureIDs()
	}
	path := m.seenFeaturesPath
	if path == "" {
		p, err := defaultSeenFeaturesPath()
		if err != nil {
			return
		}
		path = p
	}
	_ = markFeaturesSeen(path, ids)
}

// commitHarnesses records that the harness switches are now what is on disk,
// so going back and applying again does not repeat the work.
func (m *model) commitHarnesses() {
	a := &m.apply
	for _, id := range a.enable {
		m.baseline[id] = true
		m.installed[id] = true
		m.disabled[id] = false
		for i := range m.clients {
			if m.clients[i].ID == id {
				m.clients[i].Configured = true
				m.clients[i].Disabled = false
				m.clients[i].HooksIncomplete = false
				if m.clients[i].HooksSupported {
					m.clients[i].HooksConfigured = true
				}
			}
		}
	}
	for _, id := range a.disable {
		m.baseline[id] = false
		m.installed[id] = false
		m.disabled[id] = false
		for i := range m.clients {
			if m.clients[i].ID == id {
				m.clients[i].Configured = false
				m.clients[i].Disabled = false
				m.clients[i].HooksConfigured = false
				m.clients[i].HooksIncomplete = false
				m.clients[i].ClaudeChannel = false
			}
		}
	}
	if len(a.disable) > 0 {
		m.retireCommittedNotes(a.disable)
	}
}

// recordAppliedApproval retains a committed per-harness approval instruction
// across Apply passes (deduped by harness and message).
func (m *model) recordAppliedApproval(harness, msg string) {
	harness = oneLine(harness)
	msg = normalizeApprovalNote(harness, msg)
	if msg == "" {
		return
	}
	for _, existing := range m.appliedApprovals {
		if existing.harness == harness && existing.message == msg {
			return
		}
	}
	m.appliedApprovals = append(m.appliedApprovals, applyNote{
		harness: harness,
		message: msg,
	})
}

// recordAppliedRestartNote retains a committed restart note alongside the
// enabled harnesses that require it, merging harness sets on duplicate text.
func (m *model) recordAppliedRestartNote(harnesses []string, msg string) {
	msg = oneLine(msg)
	if msg == "" {
		return
	}
	clean := make([]string, 0, len(harnesses))
	for _, h := range harnesses {
		h = oneLine(h)
		if h != "" && !containsID(clean, h) {
			clean = append(clean, h)
		}
	}
	for i := range m.appliedRestartNotes {
		if m.appliedRestartNotes[i].message == msg {
			for _, h := range clean {
				if !containsID(m.appliedRestartNotes[i].harnesses, h) {
					m.appliedRestartNotes[i].harnesses = append(m.appliedRestartNotes[i].harnesses, h)
				}
			}
			return
		}
	}
	m.appliedRestartNotes = append(m.appliedRestartNotes, committedRestartNote{
		harnesses: clean,
		message:   msg,
	})
}

// retireCommittedNotes drops approval and restart notes belonging to harnesses
// that were disabled in a later committed Apply pass.
func (m *model) retireCommittedNotes(disabled []string) {
	keptApprovals := m.appliedApprovals[:0]
	for _, n := range m.appliedApprovals {
		if n.harness == "" || !containsID(disabled, n.harness) {
			keptApprovals = append(keptApprovals, n)
		}
	}
	m.appliedApprovals = keptApprovals

	keptRestarts := m.appliedRestartNotes[:0]
	for _, r := range m.appliedRestartNotes {
		if len(r.harnesses) == 0 {
			keptRestarts = append(keptRestarts, r)
			continue
		}
		rem := without(r.harnesses, disabled)
		if len(rem) > 0 {
			r.harnesses = rem
			keptRestarts = append(keptRestarts, r)
		}
	}
	m.appliedRestartNotes = keptRestarts
}

// receiptApprovals returns the deduplicated approval instructions to print in
// the final exit receipt across all committed Apply passes.
func (m *model) receiptApprovals() []applyNote {
	var out []applyNote
	seen := map[string]bool{}
	add := func(n applyNote) {
		msg := oneLine(n.message)
		if msg == "" || seen[msg] {
			return
		}
		seen[msg] = true
		out = append(out, applyNote{harness: oneLine(n.harness), message: msg})
	}
	for _, n := range m.appliedApprovals {
		add(n)
	}
	if m.apply.phase != applyFailed && m.apply.phase != applyRunning {
		for _, n := range m.apply.approvals {
			add(n)
		}
	}
	return out
}

// receiptRestartNotes returns the deduplicated restart notes to print in the
// final exit receipt across all committed Apply passes.
func (m *model) receiptRestartNotes() []string {
	var out []string
	seen := map[string]bool{}
	add := func(msg string) {
		msg = oneLine(msg)
		if msg == "" || seen[msg] {
			return
		}
		seen[msg] = true
		out = append(out, msg)
	}
	for _, r := range m.appliedRestartNotes {
		add(r.message)
	}
	if m.apply.phase != applyFailed && m.apply.phase != applyRunning {
		add(m.apply.restartNote)
	}
	return out
}

// applyAutoFrames is how long a clean finish rests at 100% before Go Live.
const applyAutoFrames = 42 // 0.7 s

// maxDoctorNotes is how many warning or failed checks get a row of their own.
const maxDoctorNotes = 3

// showDoctor turns the real doctor report and any plan warnings or approvals
// into rows: one for the background service, one for the overall health check,
// and rows for failures, warnings and required approvals, while retaining every
// unresolved item in full for the exit receipt.
func (m *model) showDoctor(res applyMsg) {
	a := &m.apply
	svc, doc := a.row("service"), a.row("doctor")
	var items []applyRow
	if res.err != nil {
		svc.state = rowWarn
		doc.state, doc.detail, doc.fix = rowWarn, "could not run", brandCLI+" doctor"
		a.recordFailure("", "Health check could not run: "+res.err.Error(), brandCLI+" doctor")
	} else {
		svc.state, doc.state = rowOK, rowOK
		m.pops["task:service"], m.pops["task:doctor"] = 1, 1
		hasFail := false
		for _, f := range res.report.Findings {
			if !f.OK || f.Severity == "fail" {
				hasFail = true
				if f.Category == "state" || f.Category == "daemon" {
					svc.state = rowFail
				}
				a.recordFailure(f.Harness, f.Message, f.FixCommand)
				items = append(items, applyRow{
					key:   "f:" + f.Code,
					state: rowFail,
					label: oneLine(f.Message),
					fix:   oneLine(f.FixCommand),
				})
				continue
			}
			if f.Severity == "warn" {
				// Keep the macOS owner-only file secret store diagnostic inside
				// `agentchat doctor` only so a healthy setup finishes cleanly.
				if f.Code == "secret_store" {
					continue
				}
				a.recordWarning(f.Harness, f.Message, f.FixCommand)
			}
		}
		if hasFail || !res.report.Healthy {
			doc.state = rowWarn
			if !hasFail {
				a.recordFailure("", "Health check reported issues.", brandCLI+" doctor")
			}
		}
	}
	for i, w := range a.warnings {
		items = append(items, applyRow{
			key:   fmt.Sprintf("w:%d", i),
			state: rowWarn,
			label: w.message,
			fix:   w.fix,
		})
	}
	for i, n := range a.approvals {
		items = append(items, applyRow{
			key:   fmt.Sprintf("n:%d", i),
			state: rowWarn,
			label: n.message,
		})
	}
	if len(items) == 0 {
		return
	}
	for i, r := range items {
		if i == maxDoctorNotes {
			a.rows = append(a.rows, applyRow{key: "more", state: rowWarn,
				label: fmt.Sprintf("and %d more", len(items)-maxDoctorNotes), fix: brandCLI + " doctor"})
			break
		}
		a.rows = append(a.rows, r)
	}
}
