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
		demo     = flag.Bool("demo", false, "rehearse setup without changing this PC")
		cliPath  = flag.String("agentchat-bin", "", "path to the "+brandCLI+" binary")
		server   = flag.String("server", "", "offer this self-hosted server on the Sign in step")
		reduced  = flag.Bool("reduced-motion", false, "turn animations off")
		noMotion = flag.Bool("no-motion", false, "same as --reduced-motion")
		light    = flag.Bool("light", false, "use the light-terminal palette")
		dark     = flag.Bool("dark", false, "use the dark-terminal palette")
		plain    = flag.Bool("plain", false, "print what was found on this PC and exit")
		showVer  = flag.Bool("version", false, "print the version")
		backdrop = flag.String("backdrop", "auto", "the picture behind the pages: auto, wave, singularity, loom or matrix")
		introF   = flag.String("intro", "spring", "the Welcome intro: spring (the sweep, then the wordmark on springs) or pulse")
	)
	flag.Usage = usage
	flag.Parse()

	if *showVer {
		fmt.Println(brandSelf + " " + versionTag)
		return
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
		be = &cliBackend{bin: bin, tty: os.Stdin}
	}

	interactive := term.IsTerminal(os.Stdout.Fd()) && term.IsTerminal(os.Stdin.Fd())
	if *plain || !interactive {
		printPlain(th, be, *demo, !*plain)
		return
	}

	o := options{
		noMotion: *reduced || *noMotion || os.Getenv(brandEnv+"REDUCED_MOTION") != "" ||
			os.Getenv(brandEnv+"NO_MOTION") != "",
		nativeClip: os.Getenv(brandEnv+"OSC52_ONLY") == "",
		demo:       *demo,
		server:     *server,
		backdrop:   style,
		intro:      introK,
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
		{"--plain", "Print what was found on this PC and exit"},
		{"--version", "Print the version"},
	} {
		p("  " + th.code.Render(fmt.Sprintf("%-26s", row[0])) + th.mute.Render(row[1]))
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

// printPlain is the no-TUI path: a tidy, read-only report of what the CLI
// sees on this PC. It runs when output is not a terminal (a pipe, CI), and
// then also says how to start the real setup.
func printPlain(th theme, be Backend, demo, nudge bool) {
	p := func(s string) { lipgloss.Println(s) }
	tick, dot := th.ok.Render("✓"), th.dim.Render("·")
	ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
	defer cancel()
	p("")
	p(brandLine(th))
	p("")
	if st, err := be.Status(ctx); err == nil {
		if st.SignedIn() {
			p(shellRow(th, tick, "Signed in", oneLine(st.ServerURL)))
		} else {
			p(shellRow(th, dot, "Signed in", "Not yet"))
		}
	}
	list, err := be.Clients(ctx)
	if err != nil {
		p(shellRow(th, th.warn.Render("!"), "Harnesses", oneLine(err.Error())))
	}
	for _, c := range list.Clients {
		switch {
		case c.Configured:
			p(shellRow(th, tick, "Connected", c.Name()))
		case c.Detected:
			p(shellRow(th, dot, "Found", c.Name()))
		}
	}
	if nudge {
		p("")
		cmd := brandSelf
		if demo {
			cmd += " --demo"
		}
		p(shellRow(th, th.gradientText("→", true), "Next step", "Run this in a terminal window to set up:"))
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
	case !m.completed && m.signedNow:
		p(shellRow(th, dot, "Closed", "Signed in. Nothing else was changed. Run it again any time."))
	case !m.completed:
		p(shellRow(th, dot, "Closed", "Nothing was changed. Run it again any time."))
	default:
		p(shellRow(th, th.ok.Render("✓"), "Ready", brandName+" is ready on this PC"))
		if m.apply.restartNote != "" {
			for i, l := range wrap(m.apply.restartNote, 64) {
				if i == 0 {
					p(shellRow(th, dot, "Restart", l))
				} else {
					p(shellRow(th, " ", "", l))
				}
			}
		}
		p("")
		p(shellRow(th, th.gradientText("→", true), "Next step", "Copy and paste the message below to one of your agents:"))
		p(shellRow(th, " ", "", th.code.Bold(true).Render(sharePrompt)))
	}
	if !m.demo {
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
	}
	// A harness whose config the CLI would not edit (read-only, Nix): hand
	// over the CLI's own reason and snippet, where they can be copied.
	for _, ms := range m.apply.manual {
		p("")
		p(shellRow(th, th.warn.Render("!"), "By hand", ms.name+": "+ms.reason))
		for _, l := range strings.Split(strings.TrimRight(ms.snippet, "\n"), "\n") {
			p(shellRow(th, " ", "", th.code.Render(printable(l))))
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
