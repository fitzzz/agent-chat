package main

import (
	"context"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// copyPrompt puts the share prompt on the clipboard and pops the badge.
//
// OSC 52 goes first because it works over SSH and inside tmux. Where a native
// clipboard tool is present it gets the text too, since a few terminals ignore
// OSC 52. Neither touches a file.
func (m *model) copyPrompt() tea.Cmd {
	m.copies++
	m.copied.target = 1
	m.copiedFor = fps * 2
	m.pops["copied"] = 1
	if !m.noMotion {
		m.whirl.pos = 5 // the rainbow border spins up, then eases back
	}
	return m.copyText(sharePrompt)
}

// copyText sends text to the clipboard both ways. In --demo mode it is
// simulated so a rehearsal never overwrites the real clipboard.
func (m *model) copyText(text string) tea.Cmd {
	if m.demo {
		return nil
	}
	cmds := []tea.Cmd{tea.SetClipboard(text)}
	if m.nativeClip {
		cmds = append(cmds, nativeCopy(text))
	}
	return tea.Batch(cmds...)
}

// nativeCopy hands text to the desktop clipboard tool, off the UI goroutine
// and with a hard time limit, so a missing or stuck tool can never freeze the
// screen.
func nativeCopy(text string) tea.Cmd {
	var argv []string
	switch {
	case runtime.GOOS == "darwin":
		argv = []string{"pbcopy"}
	case os.Getenv("WAYLAND_DISPLAY") != "":
		argv = []string{"wl-copy"}
	case os.Getenv("DISPLAY") != "":
		argv = []string{"xclip", "-selection", "clipboard"}
	}
	if len(argv) == 0 {
		return nil
	}
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return nil
	}
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		c := exec.CommandContext(ctx, path, argv[1:]...)
		c.Stdin = strings.NewReader(text)
		c.WaitDelay = 200 * time.Millisecond
		_ = c.Run()
		return nil
	}
}
