package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// cliBackend runs the installed agentchat binary. It holds no knowledge of
// harness config files, formats or paths: it passes arguments, reads the
// CLI's JSON, and nothing more.
type cliBackend struct {
	bin string
	// tty is handed to the commands that must see the person's own terminal
	// on stdin (sign-in and the safety settings). The CLI only checks that it
	// is a real terminal; it never reads from it, so the installer keeps
	// receiving every key.
	tty *os.File
}

// How long each kind of call may take before it is stopped.
const (
	readTimeout    = 30 * time.Second // status, settings show, clients list
	planTimeout    = 45 * time.Second // clients plan
	applyTimeout   = 90 * time.Second // clients apply
	settingTimeout = 3 * time.Minute  // a setting may wait for a local confirmation
	doctorTimeout  = 60 * time.Second // doctor
	setupTimeout   = 15 * time.Minute // sign-in waits for the browser
	killGrace      = 2 * time.Second  // after an interrupt, before a hard stop
	maxOutputBytes = 4 << 20          // plenty for general JSON documents
	maxPlanBytes   = 2 << 20          // matches CLI clients apply --plan-stdin limit
	maxErrorBytes  = 16 << 10         // stderr kept for error messages
)

// checkExecutable verifies that path exists, is a regular file, and is runnable.
func checkExecutable(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return errors.New("not found")
	}
	if st.IsDir() {
		return errors.New("is a directory, not an executable")
	}
	if !st.Mode().IsRegular() {
		return errors.New("is not a regular file")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o111 == 0 {
		return errors.New("is not executable")
	}
	return nil
}

// resolveCLI finds the agentchat binary: an explicit path, the env override
// used by tests, a sibling of this installer, then PATH.
func resolveCLI(flagPath string) (string, error) {
	name := brandCLI
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	for _, explicit := range []string{flagPath, os.Getenv(brandEnv + "BIN")} {
		if explicit == "" {
			continue
		}
		abs, err := filepath.Abs(explicit)
		if err != nil {
			return "", fmt.Errorf("%s path %s could not be resolved: %v", brandCLI, explicit, err)
		}
		if err := checkExecutable(abs); err != nil {
			return "", fmt.Errorf("%s at %s %v", brandCLI, explicit, err)
		}
		return abs, nil
	}
	if self, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(self), name)
		if checkExecutable(sibling) == nil {
			return sibling, nil
		}
	}
	if p, err := exec.LookPath(brandCLI); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("the %s command was not found", brandCLI)
}

// capped is a writer that keeps up to max bytes and flags overflow so callers
// fail closed instead of processing a truncated JSON document.
type capped struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := c.max - c.buf.Len()
	if room > 0 {
		n := min(len(p), room)
		c.buf.Write(p[:n])
		if len(p) > n {
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// command builds one child process that stops cleanly when ctx ends: first an
// interrupt, then a hard stop if it has not gone within killGrace.
func (b *cliBackend) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, b.bin, args...)
	cmd.Cancel = func() error {
		if runtime.GOOS == "windows" {
			return cmd.Process.Kill()
		}
		return cmd.Process.Signal(os.Interrupt)
	}
	cmd.WaitDelay = killGrace
	return cmd
}

// run executes one command and returns what it printed. stdin is the
// person's terminal when tty is set, the given bytes when input is not nil,
// and empty otherwise.
func (b *cliBackend) run(ctx context.Context, timeout time.Duration, tty bool, input []byte, args ...string) ([]byte, error) {
	return b.runCapped(ctx, timeout, maxOutputBytes, tty, input, args...)
}

func (b *cliBackend) runCapped(ctx context.Context, timeout time.Duration, limit int, tty bool, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := b.command(ctx, args...)
	switch {
	case tty:
		cmd.Stdin = b.tty
	case input != nil:
		cmd.Stdin = bytes.NewReader(input)
	}
	out := &capped{max: limit}
	errOut := &capped{max: maxErrorBytes}
	cmd.Stdout, cmd.Stderr = out, errOut
	err := cmd.Run()
	if err != nil {
		if ctx.Err() != nil {
			return out.buf.Bytes(), ctxError(ctx, args)
		}
		return out.buf.Bytes(), cliError(args, errOut.buf.String(), err)
	}
	if out.truncated {
		return nil, fmt.Errorf("%s %s output exceeded %d bytes", brandCLI, strings.Join(args[:min(2, len(args))], " "), limit)
	}
	return out.buf.Bytes(), nil
}

// stalePlanError marks a confirmed pre-commit compare-and-swap conflict from
// `clients apply`, so Apply only retries that exact condition.
type stalePlanError struct {
	msg string
}

func (e stalePlanError) Error() string { return e.msg }

func isStalePlanError(err error) bool {
	var se stalePlanError
	return errors.As(err, &se)
}

// ctxError explains a stopped command in words a person can act on.
func ctxError(ctx context.Context, args []string) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s %s took too long and was stopped", brandCLI, strings.Join(args[:min(2, len(args))], " "))
	}
	return context.Canceled
}

// cliError turns a failed command into its own last word. The CLI prints
// "agentchat: <reason>" on stderr; that reason is the message.
func cliError(args []string, stderr string, err error) error {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		l = strings.TrimPrefix(l, brandCLI+": ")
		msg := oneLine(l)
		if len(args) >= 2 && args[0] == "clients" && args[1] == "apply" &&
			strings.Contains(strings.ToLower(msg), "stale plan") {
			return stalePlanError{msg: msg}
		}
		return errors.New(msg)
	}
	return fmt.Errorf("%s %s failed: %v", brandCLI, strings.Join(args[:min(2, len(args))], " "), err)
}

// oneLine removes control characters and em or en dashes from text that came
// from outside, so nothing the CLI says can disturb the screen or its style.
func oneLine(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\u2014' || r == '\u2013':
			b.WriteRune('-')
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteRune(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0):
			// dropped
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// decode reads one JSON document and checks its contract version.
func decode(what string, raw []byte, v interface{}, version *int) error {
	if err := json.Unmarshal(bytes.TrimSpace(raw), v); err != nil {
		return fmt.Errorf("%s printed something this installer could not read", what)
	}
	return checkContract(what, *version)
}

func (b *cliBackend) Status(ctx context.Context) (Status, error) {
	var s Status
	out, err := b.run(ctx, readTimeout, false, nil, "status", "--json")
	if err != nil {
		return s, err
	}
	return s, decode(brandCLI+" status", out, &s, &s.ContractVersion)
}

func (b *cliBackend) Settings(ctx context.Context) (Settings, error) {
	var s Settings
	out, err := b.run(ctx, readTimeout, false, nil, "settings", "show", "--json")
	if err != nil {
		return s, err
	}
	return s, decode(brandCLI+" settings", out, &s, &s.ContractVersion)
}

func (b *cliBackend) Clients(ctx context.Context) (ClientList, error) {
	var l ClientList
	out, err := b.run(ctx, readTimeout, false, nil, "clients", "list", "--json")
	if err != nil {
		return l, err
	}
	return l, decode(brandCLI+" clients list", out, &l, &l.ContractVersion)
}

// planArgs is the exact command line for a plan, shared with the quiet
// command preview on the Apply screen.
func planArgs(enable, disable []string, claudeChannel bool) []string {
	args := []string{"clients", "plan"}
	if len(enable) > 0 {
		args = append(args, "--enable", strings.Join(enable, ","))
	}
	if len(disable) > 0 {
		args = append(args, "--disable", strings.Join(disable, ","))
	}
	if claudeChannel && containsID(enable, "claude") {
		args = append(args, "--claude-channel")
	}
	return append(args, "--json")
}

func (b *cliBackend) Plan(ctx context.Context, enable, disable []string, claudeChannel bool) (Plan, error) {
	var p Plan
	out, err := b.runCapped(ctx, planTimeout, maxPlanBytes, false, nil, planArgs(enable, disable, claudeChannel)...)
	if err != nil {
		return p, err
	}
	if err := decode(brandCLI+" clients plan", out, &p, &p.ContractVersion); err != nil {
		return p, err
	}
	// Preserve the exact stdout bytes so clients apply receives an unmodified document.
	p.Raw = append(json.RawMessage(nil), out...)
	return p, nil
}

var applyArgs = []string{"clients", "apply", "--plan-stdin", "--yes", "--json"}

func (b *cliBackend) Apply(ctx context.Context, plan Plan) (ApplyResult, error) {
	var r ApplyResult
	if len(plan.Raw) == 0 {
		return r, errors.New("there is no plan to apply")
	}
	if len(plan.Raw) > maxPlanBytes {
		return r, fmt.Errorf("plan document exceeds %d bytes", maxPlanBytes)
	}
	out, err := b.run(ctx, applyTimeout, false, plan.Raw, applyArgs...)
	if err != nil {
		return r, err
	}
	return r, decode(brandCLI+" clients apply", out, &r, &r.ContractVersion)
}

func onOff(on bool) string {
	if on {
		return "on"
	}
	return "off"
}

func (b *cliBackend) SetOwnComputerActions(ctx context.Context, on bool) (bool, error) {
	var r struct {
		ContractVersion int  `json:"contract_version"`
		Value           bool `json:"allow_own_computer_actions"`
	}
	out, err := b.run(ctx, settingTimeout, true, nil, "settings", "own-computer-actions", onOff(on), "--json")
	if err != nil {
		return false, err
	}
	return r.Value, decode(brandCLI+" settings", out, &r, &r.ContractVersion)
}

func (b *cliBackend) SetWorkspaceOnlyReads(ctx context.Context, on bool) (bool, error) {
	var r struct {
		ContractVersion int  `json:"contract_version"`
		Value           bool `json:"restrict_reads_to_workspace"`
	}
	out, err := b.run(ctx, settingTimeout, true, nil, "settings", "workspace-only-reads", onOff(on), "--json")
	if err != nil {
		return false, err
	}
	return r.Value, decode(brandCLI+" settings", out, &r, &r.ContractVersion)
}

// Doctor exits non-zero when a check fails but still prints its report, so
// the report wins over the exit code.
func (b *cliBackend) Doctor(ctx context.Context) (DoctorReport, error) {
	var r DoctorReport
	out, err := b.run(ctx, doctorTimeout, false, nil, "doctor", "--json")
	if derr := decode(brandCLI+" doctor", out, &r, &r.ContractVersion); derr != nil {
		if err != nil {
			return r, err
		}
		return r, derr
	}
	return r, nil
}

// setupArgs is the exact sign-in command line.
func setupArgs(server string) []string {
	args := []string{"setup"}
	if server != "" {
		args = append(args, "--server", server)
	}
	return append(args, "--json")
}

// Setup runs `agentchat setup [--server <url>] --json` with the person's
// terminal on stdin and reads its NDJSON events as they arrive. Ending ctx
// stops the child.
func (b *cliBackend) Setup(ctx context.Context, server string, emit func(SetupEvent)) error {
	ctx, cancel := context.WithTimeout(ctx, setupTimeout)
	defer cancel()
	args := setupArgs(server)
	cmd := b.command(ctx, args...)
	cmd.Stdin = b.tty
	errOut := &capped{max: maxErrorBytes}
	cmd.Stderr = errOut
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("could not start %s: %v", brandCLI, err)
	}

	var done bool     // a signed-in event arrived
	var failed string // an error event arrived
	sc := bufio.NewScanner(io.LimitReader(pipe, maxOutputBytes))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev SetupEvent
		if json.Unmarshal(line, &ev) != nil || ev.Event == "" {
			continue
		}
		switch ev.Event {
		case evSignedIn, evAlreadySignedIn:
			done = true
		case evError:
			// The returned error carries the reason; nothing else to show.
			failed = oneLine(ev.Message)
			continue
		}
		emit(ev)
	}
	_, _ = io.Copy(io.Discard, pipe)
	werr := cmd.Wait()

	switch {
	case done:
		return nil
	case ctx.Err() != nil:
		return ctxError(ctx, args)
	case failed != "":
		return errors.New(failed)
	case werr != nil:
		return cliError(args, errOut.buf.String(), werr)
	}
	return errors.New("sign-in ended before it finished")
}
