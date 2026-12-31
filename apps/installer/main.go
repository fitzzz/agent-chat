// agentchat-install is the interactive first-run installer for Agent Chat,
// built with Bubble Tea, Lip Gloss, Bubbles and Harmonica.
//
// It is a thin view over the installed agentchat CLI: every fact it shows
// and every change it makes comes from that binary's JSON commands
// (docs/rules/harness-configs.md, Section 4). It holds no harness config
// paths and never parses or rewrites a config file itself.
//
// Nothing is written before the Apply step, apart from signing in. --demo
// rehearses the whole journey without touching this PC at all.
package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/term"
)

//go:embed version.txt
var rawVersion string

var (
	version    = strings.TrimSpace(rawVersion)
	versionTag = "v" + version
)

func main() {
	var (
		demo          = flag.Bool("demo", false, "rehearse setup without changing this PC")
		cliPath       = flag.String("agentchat-bin", "", "path to the "+brandCLI+" binary")
		installCommit = flag.String("install-commit", "", "")
		installedBin  = flag.String("installed-bin", "", "")
		server        = flag.String("server", "", "offer this self-hosted server on the Sign in step")
		reduced       = flag.Bool("reduced-motion", false, "turn animations off")
		noMotion      = flag.Bool("no-motion", false, "same as --reduced-motion")
		light         = flag.Bool("light", false, "use the light-terminal palette")
		dark          = flag.Bool("dark", false, "use the dark-terminal palette")
		plain         = flag.Bool("plain", false, "print what was found on this PC and exit")
		showVer       = flag.Bool("version", false, "print the version")
		backdrop      = flag.String("backdrop", "auto", "the picture behind the pages: auto, wave, singularity, loom or matrix")
		introF        = flag.String("intro", "spring", "the Welcome intro: spring (the sweep, then the wordmark on springs) or pulse")
		updateReview  = flag.Bool("update-review", false, "review new opt-in features after updating")
		featuresFlag  = flag.String("features", "", "comma-separated feature IDs to review with --update-review")
		hasPending    = flag.Bool("has-pending-update-review", false, "exit 0 and print pending update-review feature IDs if any remain unseen")
	)
	flag.Usage = usage
	flag.Parse()

	if *showVer {
		fmt.Println(brandSelf + " " + version)
		return
	}
	if *hasPending {
		seenPath, _ := defaultSeenFeaturesPath()
		pending := resolveUpdateFeatures(*featuresFlag, seenPath)
		if len(pending) == 0 {
			os.Exit(1)
		}
		ids := make([]string, len(pending))
		for i, f := range pending {
			ids[i] = f.ID
		}
		fmt.Println(strings.Join(ids, ","))
		return
	}
	var reviewFeatures []UpdateFeature
	var seenPath string
	if *updateReview {
		if *demo && strings.TrimSpace(*featuresFlag) == "" {
			reviewFeatures = append([]UpdateFeature(nil), registeredUpdateFeatures...)
		} else {
			if !*demo {
				seenPath, _ = defaultSeenFeaturesPath()
			}
			reviewFeatures = resolveUpdateFeatures(*featuresFlag, seenPath)
		}
		if len(reviewFeatures) == 0 {
			return
		}
	}
	style, ok := parseBackdropStyle(*backdrop)
	if !ok {
		fmt.Fprintln(os.Stderr, "--backdrop must be auto, wave, singularity, loom or matrix")
		os.Exit(2)
	}
	introK, ok := parseIntroKind(*introF)
	if !ok {
		fmt.Fprintln(os.Stderr, "--intro must be pulse or spring")
		os.Exit(2)
	}

	th := newTheme(true)
	var be Backend
	if *demo {
		be = newDemoBackend()
	} else {
		bin, err := resolveCLI(*cliPath)
		if err != nil {
			printMissing(th, err)
			os.Exit(1)
		}
		var commitPath, destBin string
		if strings.TrimSpace(*installCommit) != "" {
			absCommit, err := filepath.Abs(strings.TrimSpace(*installCommit))
			if err != nil {
				printMissing(th, fmt.Errorf("install commit path %s could not be resolved: %v", *installCommit, err))
				os.Exit(1)
			}
			if err := checkExecutable(absCommit); err != nil {
				printMissing(th, fmt.Errorf("install commit script at %s %v", *installCommit, err))
				os.Exit(1)
			}
			commitPath = absCommit
			if strings.TrimSpace(*installedBin) != "" {
				absDest, err := filepath.Abs(strings.TrimSpace(*installedBin))
				if err != nil {
					printMissing(th, fmt.Errorf("installed binary path %s could not be resolved: %v", *installedBin, err))
					os.Exit(1)
				}
				destBin = absDest
			}
		}
		be = &cliBackend{bin: bin, installedBin: destBin, commitCmd: commitPath, tty: os.Stdin}
	}

	interactive := term.IsTerminal(os.Stdout.Fd()) && term.IsTerminal(os.Stdin.Fd())
	if *plain || !interactive {
		if *updateReview {
			printPlainUpdateReview(th, reviewFeatures, plainOptions{
				demo:    *demo,
				nudge:   !*plain,
				cliPath: strings.TrimSpace(*cliPath),
			})
			return
		}
		printPlain(th, be, plainOptions{
			demo:    *demo,
			nudge:   !*plain,
			server:  strings.TrimSpace(*server),
			cliPath: strings.TrimSpace(*cliPath),
		})
		return
	}

	o := options{
		noMotion: *reduced || *noMotion || os.Getenv(brandEnv+"REDUCED_MOTION") != "" ||
			os.Getenv(brandEnv+"NO_MOTION") != "",
		nativeClip:       os.Getenv(brandEnv+"OSC52_ONLY") == "",
		demo:             *demo,
		server:           *server,
		backdrop:         style,
		intro:            introK,
		updateReview:     *updateReview,
		updateFeatures:   reviewFeatures,
		seenFeaturesPath: seenPath,
	}
	if *light {
		f := false
		o.forceDark = &f
	} else if *dark {
		t := true
		o.forceDark = &t
	}

	m := newModel(be, o)
	final, err := tea.NewProgram(m, tea.WithFPS(fps)).Run()
	m.shutdown() // stop any agentchat command still running for us, and wait for it
	if err != nil {
		fmt.Fprintln(os.Stderr, brandName+" setup needs an interactive terminal:", err)
		os.Exit(1)
	}
	if fm, ok := final.(*model); ok {
		printReceipt(fm)
	}
}

// Everything left in the shell uses one grid, shared with packaging/install.sh:
// a two-space indent, a mark, a ten-cell label, then the value.
func shellRow(th theme, mark, label, value string) string {
	return "  " + mark + " " + th.mute.Render(fmt.Sprintf("%-10s", label)) + " " + value
}

func brandLine(th theme) string {
	return "  🤖 " + th.strong.Render(brandName)
}

func usage() {
	th := newTheme(true)
	p := func(s string) { lipgloss.Println(s) }
	p("")
	p(brandLine(th) + th.mute.Render(" Setup "+versionTag))
	p("")
	p("  " + th.body.Render("Signs this PC in to "+brandName+" and connects your coding harnesses."))
	p("  " + th.mute.Render("Nothing is changed until the Apply step."))
	p("")
	for _, row := range [][2]string{
		{"--demo", "Rehearse setup without changing this PC"},
		{"--server <url>", "Offer a self-hosted server on the Sign in step"},
		{"--agentchat-bin <path>", "Use this " + brandCLI + " binary"},
		{"--reduced-motion", "Turn animations off"},
		{"--backdrop <style>", "auto, wave, singularity, loom or matrix (v switches live)"},
		{"--intro <style>", "spring (default) or pulse (i on Welcome switches)"},
		{"--light, --dark", "Choose the palette"},
		{"--update-review", "Review new opt-in features after updating"},
		{"--features <ids>", "Comma-separated feature IDs for --update-review"},
		{"--has-pending-update-review", "Exit 0 if unseen update-review features exist"},
		{"--plain", "Print what was found on this PC and exit"},
		{"--version", "Print the version"},
	} {
		p("  " + th.code.Render(fmt.Sprintf("%-30s", row[0])) + th.mute.Render(row[1]))
	}
	p("")
}

// printMissing explains, in the shell grid, that the CLI is not installed.
func printMissing(th theme, err error) {
	p := func(s string) { lipgloss.Println(s) }
	p("")
	p(brandLine(th))
	p("")
	p(shellRow(th, th.warn.Render("!"), "Missing", oneLine(err.Error())+"."))
	p(shellRow(th, " ", "", "Install "+brandName+" first, or pass --agentchat-bin <path>."))
	p("")
}

type plainOptions struct {
	demo    bool
	nudge   bool
	server  string
	cliPath string
}

// shellQuote safely quotes one argument for copy-paste in the current OS shell.
func shellQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("._/:+-@=", r)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	if runtime.GOOS == "windows" {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// plainNextCommand builds the exact copyable command for noninteractive runs,
// preserving explicit overrides and using the absolute installer path when it
// is not the binary resolved on PATH.
func plainNextCommand(o plainOptions) string {
	exe := brandSelf
	if self, err := os.Executable(); err == nil && self != "" {
		inPath, perr := exec.LookPath(brandSelf)
		if perr != nil || filepath.Clean(inPath) != filepath.Clean(self) {
			exe = self
		}
	}
	parts := []string{shellQuote(exe)}
	if o.demo {
		parts = append(parts, "--demo")
	}
	if o.server != "" {
		parts = append(parts, "--server", shellQuote(o.server))
	}
	if o.cliPath != "" {
		abs := o.cliPath
		if a, err := filepath.Abs(o.cliPath); err == nil {
			abs = a
		}
		parts = append(parts, "--agentchat-bin", shellQuote(abs))
	}
	return strings.Join(parts, " ")
}

// printPlain is the no-TUI path: a tidy, read-only report of what the CLI
// sees on this PC. It runs when output is not a terminal (a pipe, CI), and
// then also says how to start the real setup.
func printPlain(th theme, be Backend, o plainOptions) {
	p := func(s string) { lipgloss.Println(s) }
	tick, dot := th.ok.Render("✓"), th.dim.Render("·")
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	p("")
	p(brandLine(th))
	p("")
	if st, err := be.Status(ctx); err != nil {
		p(shellRow(th, th.warn.Render("!"), "Status", oneLine(err.Error())))
	} else if st.SignedIn() {
		p(shellRow(th, tick, "Signed in", oneLine(st.ServerURL)))
	} else {
		p(shellRow(th, dot, "Signed in", "Not yet"))
	}
	list, err := be.Clients(ctx)
	if err != nil {
		p(shellRow(th, th.warn.Render("!"), "Harnesses", oneLine(err.Error())))
	}
	for _, c := range list.Clients {
		switch {
		case c.FullyConnected():
			p(shellRow(th, tick, "Connected", c.Name()))
		case c.Disabled:
			p(shellRow(th, dot, "Disabled", c.Name()))
		case c.NeedsRepair():
			p(shellRow(th, th.warn.Render("!"), "Repair", c.Name()))
		case c.Detected:
			p(shellRow(th, dot, "Found", c.Name()))
		}
	}
	if o.nudge {
		p("")
		cmd := plainNextCommand(o)
		p(shellRow(th, th.gradientText("→", true), "Next step", "Run this in a terminal window to set up:"))
		p(shellRow(th, " ", "", th.code.Bold(true).Render(cmd)))
	}
	p("")
}

func printPlainUpdateReview(th theme, features []UpdateFeature, o plainOptions) {
	p := func(s string) { lipgloss.Println(s) }
	dot := th.dim.Render("·")
	p("")
	p(brandLine(th))
	p("")
	names := make([]string, len(features))
	for i, f := range features {
		names[i] = f.Title
	}
	p(shellRow(th, dot, "Updates", strings.Join(names, ", ")))
	if o.nudge {
		p("")
		cmd := plainNextCommand(o) + " --update-review"
		p(shellRow(th, th.gradientText("→", true), "Next step", "Run this in a terminal window to review updates:"))
		p(shellRow(th, " ", "", th.code.Bold(true).Render(cmd)))
	}
	p("")
}

// printReceipt leaves a short, calm note in the scrollback after the
// full-screen installer closes.
func printReceipt(m *model) {
	for _, l := range receiptLines(m) {
		lipgloss.Println(l)
	}
}

// receiptLines is that note. It only ever says what is true, and every line
// fits an 80-column window.
func receiptLines(m *model) []string {
	th := m.th
	var out []string
	p := func(s string) { out = append(out, s) }
	dot := th.dim.Render("·")
	p("")
	switch {
	case m.demo:
		p(shellRow(th, dot, "Demo", "Nothing was changed. Run it without --demo to set up."))
	case !m.completed && m.mutated:
		p(shellRow(th, dot, "Closed", "Setup stopped part way. Run it again to finish."))
		for _, note := range m.receiptRestartNotes() {
			for i, l := range wrap(note, 64) {
				if i == 0 {
					p(shellRow(th, dot, "Restart", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
		}
	case !m.completed && m.signedNow && !m.be.NeedsInstall():
		p(shellRow(th, dot, "Closed", "Signed in. Nothing else was changed. Run it again any time."))
	case !m.completed && m.serverSwitched && !m.be.NeedsInstall():
		p(shellRow(th, dot, "Closed", "Server changed; sign-in did not finish. Run again to sign in."))
	case !m.completed:
		p(shellRow(th, dot, "Closed", "Nothing was changed. Run it again any time."))
	case m.updateReview:
		status := "Attachments disabled"
		if m.attachmentsEnabled {
			status = "Attachments enabled"
		}
		p(shellRow(th, th.ok.Render("✓"), "All set", status))
	default:
		if m.readyDegraded() {
			p(shellRow(th, th.warn.Render("!"), "Action", brandName+" setup finished, with items to fix"))
		} else {
			p(shellRow(th, th.ok.Render("✓"), "Ready", brandName+" is ready on this PC"))
		}
		for _, note := range m.receiptRestartNotes() {
			for i, l := range wrap(note, 64) {
				if i == 0 {
					p(shellRow(th, dot, "Restart", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
		}
		p("")
		if m.readyDegraded() {
			if len(m.clients) > 0 && m.connectedCount() == 0 {
				p(shellRow(th, th.gradientText("→", true), "Next step", "Connect a harness or resolve the items below, then run:"))
				p(shellRow(th, " ", "", th.code.Bold(true).Render(brandCLI+" doctor")))
			} else {
				p(shellRow(th, th.gradientText("→", true), "Next step", "Resolve the items below, then run:"))
				p(shellRow(th, " ", "", th.code.Bold(true).Render(brandCLI+" doctor")))
			}
		} else {
			p(shellRow(th, th.gradientText("→", true), "Next step", "Copy and paste the message below to one of your agents:"))
			p(shellRow(th, " ", "", th.code.Bold(true).Render(sharePrompt)))
		}
	}
	if !m.demo {
		for _, f := range m.apply.failures {
			p("")
			for i, l := range wrap(f.message, 64) {
				if i == 0 {
					p(shellRow(th, th.bad.Render("✗"), "Failed", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
			if f.fix != "" {
				for _, l := range wrap(printable(f.fix), 64) {
					p(shellRow(th, " ", "", th.code.Render(l)))
				}
			}
		}
		for _, w := range m.apply.warnings {
			p("")
			for i, l := range wrap(w.message, 64) {
				if i == 0 {
					p(shellRow(th, th.warn.Render("!"), "Warning", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
			if w.fix != "" {
				for _, l := range wrap(printable(w.fix), 64) {
					p(shellRow(th, " ", "", th.code.Render(l)))
				}
			}
		}
		for _, n := range m.receiptApprovals() {
			p("")
			for i, l := range wrap(n.message, 64) {
				if i == 0 {
					p(shellRow(th, th.warn.Render("!"), "Approval", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
		}
	}
	// A harness whose config the CLI would not edit (read-only, Nix): hand
	// over the CLI's own reason, path, snippet and any companion skip note.
	for _, ms := range m.apply.manual {
		p("")
		head := ms.name + ": " + ms.reason
		if ms.path != "" {
			head = ms.name + " (" + ms.path + "): " + ms.reason
		}
		for i, l := range wrap(head, 64) {
			if i == 0 {
				p(shellRow(th, th.warn.Render("!"), "By hand", l))
			} else {
				p(shellRow(th, " ", "", l))
			}
		}
		for _, l := range strings.Split(strings.TrimRight(ms.snippet, "\n"), "\n") {
			p(shellRow(th, " ", "", th.code.Render(printable(l))))
		}
		if ms.note != "" {
			for _, l := range wrap(ms.note, 64) {
				p(shellRow(th, " ", "", th.mute.Render(l)))
			}
		}
	}
	p("")
	return out
}

// printable keeps a snippet line exactly as written, minus control
// characters that could disturb the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
