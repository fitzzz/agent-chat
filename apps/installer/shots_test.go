package main

import (
	"fmt"
	"image"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func parseShotsSize(size string) (int, int, error) {
	var w, h int
	n, err := fmt.Sscanf(size, "%dx%d", &w, &h)
	if err != nil || n != 2 || fmt.Sprintf("%dx%d", w, h) != size {
		return 0, 0, fmt.Errorf("invalid AGENTCHAT_SHOTS_SIZE %q (expected WxH)", size)
	}
	if w < minWidth || h < minHeight {
		return 0, 0, fmt.Errorf("AGENTCHAT_SHOTS_SIZE %dx%d is smaller than minimum %dx%d", w, h, minWidth, minHeight)
	}
	if w > 500 || h > 200 {
		return 0, 0, fmt.Errorf("AGENTCHAT_SHOTS_SIZE %dx%d exceeds bounds", w, h)
	}
	return w, h, nil
}

func resolveRealPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	realParent, err := resolveRealPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(realParent, filepath.Base(abs)), nil
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return resolveRealPath(dir)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not find repo root from %s", dir)
		}
		dir = parent
	}
}

func validateShotsDir(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" {
		return "", fmt.Errorf("empty AGENTCHAT_SHOTS_DIR")
	}
	realDir, err := resolveRealPath(dir)
	if err != nil {
		return "", err
	}
	repoRoot, err := findRepoRoot()
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(repoRoot, realDir)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("AGENTCHAT_SHOTS_DIR %q resolves inside repository %q", dir, repoRoot)
	}
	return realDir, nil
}

func TestShotsValidationGuards(t *testing.T) {
	for _, bad := range []string{"", "abc", "0x0", "120x0", "59x17", "120x38extra", "-10x20"} {
		if _, _, err := parseShotsSize(bad); err == nil {
			t.Errorf("parseShotsSize(%q) succeeded, expected error", bad)
		}
	}
	if w, h, err := parseShotsSize("120x38"); err != nil || w != 120 || h != 38 {
		t.Fatalf("parseShotsSize(120x38) = %d,%d,%v", w, h, err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateShotsDir(cwd); err == nil {
		t.Fatal("validateShotsDir accepted an in-repo directory")
	}
	tmp := t.TempDir()
	link := filepath.Join(tmp, "back-to-repo")
	if err := os.Symlink(cwd, link); err == nil {
		if _, err := validateShotsDir(link); err == nil {
			t.Fatal("validateShotsDir accepted a symlink pointing into the repo")
		}
	}
	if _, err := validateShotsDir(filepath.Join(tmp, "out")); err != nil {
		t.Fatalf("validateShotsDir rejected valid external temp dir: %v", err)
	}
}

// TestShots saves styled frames (raw ANSI) of every screen when
// AGENTCHAT_SHOTS_DIR and AGENTCHAT_SHOTS_SIZE=WxH are set, so they can be
// turned into pictures for a visual check. The directory must be outside the
// repository: evidence never goes into Git.
func TestShots(t *testing.T) {
	rawDir, size := os.Getenv("AGENTCHAT_SHOTS_DIR"), os.Getenv("AGENTCHAT_SHOTS_SIZE")
	if rawDir == "" || size == "" {
		t.Skip("set AGENTCHAT_SHOTS_DIR and AGENTCHAT_SHOTS_SIZE=120x38 to save frames")
	}
	w, h, err := parseShotsSize(size)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := validateShotsDir(rawDir)
	if err != nil {
		t.Fatal(err)
	}
	dark := os.Getenv("AGENTCHAT_SHOTS_LIGHT") == ""
	f := newFake(t, func(s *fakeState) { s.Setup = "manual" })
	m := newTestModel(t, f.be, w, h, options{forceDark: &dark})
	// AGENTCHAT_SHOTS_BACKDROP=medium|off pictures the other backdrop strengths.
	level := backdropSubtle
	for l := backdropSubtle; l < backdropLevels; l++ {
		if os.Getenv("AGENTCHAT_SHOTS_BACKDROP") == l.String() {
			level = l
		}
	}
	m.backdrop = level
	// AGENTCHAT_SHOTS_STYLE=wave|loom|matrix and AGENTCHAT_SHOTS_HALO=framed
	// picture the other backdrops and the framed clearing.
	if st, ok := parseBackdropStyle(os.Getenv("AGENTCHAT_SHOTS_STYLE")); ok {
		m.style = st
	}
	if os.Getenv("AGENTCHAT_SHOTS_HALO") == "framed" {
		m.halo = haloFramed
	}
	var r, g, b uint8
	if n, _ := fmt.Sscanf(os.Getenv("AGENTCHAT_SHOTS_BG"), "%02x%02x%02x", &r, &g, &b); n == 3 {
		m.bg, m.bgKnown = rgb{r, g, b}, true
	}
	n := 0
	save := func(name string) {
		n++
		p := filepath.Join(dir, fmt.Sprintf("%s-%02d-%s.ans", size, n, name))
		if err := os.WriteFile(p, []byte(m.View().Content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The opening pulse, every sixth frame, then Welcome as it hands over.
	// AGENTCHAT_SHOTS_INTRO=spring pictures the spring intro instead.
	kind, _ := parseIntroKind(os.Getenv("AGENTCHAT_SHOTS_INTRO"))
	pulse := newIntroModel(t, f.be, w, h, options{forceDark: &dark, intro: kind})
	pulse.backdrop = level
	pulse.bg, pulse.bgKnown = m.bg, m.bgKnown
	pulse.style, pulse.halo = m.style, m.halo
	for i := 0; pulse.intro.on; i++ {
		if i > introFrames+10 {
			t.Fatal("intro did not terminate")
		}
		if i%6 == 0 {
			p := filepath.Join(dir, fmt.Sprintf("%s-00-intro-%03d.ans", size, i))
			if err := os.WriteFile(p, []byte(pulse.View().Content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		frames(pulse, 1)
	}

	frames(m, 40)
	save("welcome-dropping")
	frames(m, 60)
	save("welcome-typing")
	frames(m, 200)
	save("welcome")
	press(m, "enter")
	frames(m, 18)
	save("xfade")
	frames(m, 40)
	save("signin")
	press(m, "down")
	frames(m, 30)
	save("signin-selfhosted")
	typeText(m, "https://chat.acme.dev")
	frames(m, 5)
	save("signin-selfhosted-typed")
	press(m, "up")
	frames(m, 30)

	// Hold sign-in open at the waiting step to picture the track.
	st := f.state()
	st.Setup = "hang"
	saveFake(f.dir, st)
	wait := m.handle(keyMsg("enter"))
	for i := 0; i < 2 && wait != nil; i++ {
		wait = m.handle(wait())
	}
	frames(m, 8)
	save("signin-unfolding")
	frames(m, 50)
	save("signin-waiting")
	press(m, "esc")
	pump(m, wait)
	st = f.state()
	st.Setup = "manual"
	saveFake(f.dir, st)
	press(m, "enter")
	frames(m, 16)
	save("signin-flare")
	frames(m, 74)
	save("signin-done")

	press(m, "enter")
	frames(m, 30)
	save("tools")
	press(m, "down", "space")
	frames(m, 4)
	save("tools-switching")
	frames(m, 40)
	press(m, "space", "enter")
	frames(m, 30)
	save("safety")
	press(m, "down", "space")
	frames(m, 40)
	save("safety-on")
	press(m, "enter")
	frames(m, 40)
	save("apply-mid")
	finishApply(t, m)
	save("apply-done")
	press(m, "enter")
	frames(m, 6)
	save("golive-enter")
	for _, at := range []int{40, demoSendAt - 30, demoReplyAt + 20, demoOpenAt + 10, demoChipAt + 22, demoPasteAt + 3,
		demoLinkedAt + 20, demoMsg1At + 22, demoMsg2At + 18, demoMsg2At + 70, demoMsg3At + 26, demoRest - 60, demoFadeAt + 14} {
		for steps := 0; m.demoT < at; steps++ {
			if steps > demoLoop+10 {
				t.Fatalf("demoT stalled at %d waiting for %d", m.demoT, at)
			}
			frames(m, 1)
		}
		if at == demoPasteAt+3 {
			press(m, "c")
			frames(m, 14)
		}
		save(fmt.Sprintf("ready-t%04d", at))
	}
}

// TestBackdropShots saves the bare ribbons (no page, no clearing) at a few
// window sizes and moments when AGENTCHAT_SHOTS_DIR is set, to judge the
// motion itself. AGENTCHAT_SHOTS_BG=RRGGBB stands in for the terminal's
// background (for example a dark green theme).
func TestBackdropShots(t *testing.T) {
	dir := os.Getenv("AGENTCHAT_SHOTS_DIR")
	if dir == "" {
		t.Skip("set AGENTCHAT_SHOTS_DIR to save backdrop frames")
	}
	dark := os.Getenv("AGENTCHAT_SHOTS_LIGHT") == ""
	for _, size := range [][2]int{{80, 24}, {120, 38}, {200, 60}, {70, 50}} {
		for l := backdropSubtle; l < backdropOff; l++ {
			for _, at := range []int{0, 60, 120, 180, 240, 300} {
				m := newModel(newDemoBackend(), options{forceDark: &dark})
				m.width, m.height, m.backdrop, m.waveT = size[0], size[1], l, at*waveStep
				var r, g, b uint8
				if n, _ := fmt.Sscanf(os.Getenv("AGENTCHAT_SHOTS_BG"), "%02x%02x%02x", &r, &g, &b); n == 3 {
					m.bg, m.bgKnown = rgb{r, g, b}, true
				}
				lines := make([]string, size[1])
				for i := range lines {
					lines[i] = strings.Repeat(" ", size[0])
				}
				lines = m.paintBackdrop(lines, image.Rectangle{})
				p := filepath.Join(dir, fmt.Sprintf("bare-%dx%d-%s-t%03d.ans", size[0], size[1], l, at))
				if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
