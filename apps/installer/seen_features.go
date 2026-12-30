package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// featureAttachmentsV1 is the stable feature ID for the Attachments opt-in
	// toggle shared with `agentchat update` via seen-features.json.
	featureAttachmentsV1 = "attachments_v1"

	// seenFeaturesFile is the filename stored inside Agent Chat's state_dir.
	seenFeaturesFile = "seen-features.json"

	// brandProductName mirrors brand.toml product_name for state_dir parity
	// with crates/platform-portable/src/paths.rs.
	brandProductName = "agent-chat"
)

// UpdateFeature describes one opt-in feature review step shown during
// `agentchat-install --update-review`. Future releases can add another opt-in
// feature screen by appending one entry to registeredUpdateFeatures.
type UpdateFeature struct {
	ID    string
	Title string
	Step  step
}

// registeredUpdateFeatures is the ordered registry of opt-in features shown
// to existing users on `agentchat update` and marked seen on fresh installs.
var registeredUpdateFeatures = []UpdateFeature{
	{
		ID:    featureAttachmentsV1,
		Title: "Attachments",
		Step:  stepAttachments,
	},
}

func registeredUpdateFeatureIDs() []string {
	ids := make([]string, len(registeredUpdateFeatures))
	for i, f := range registeredUpdateFeatures {
		ids[i] = f.ID
	}
	return ids
}

type seenFeaturesDoc struct {
	Seen []string `json:"seen"`
}

var volatilePathSegments = map[string]bool{
	"dist":     true,
	"build":    true,
	"out":      true,
	"coverage": true,
	"target":   true,
	".cache":   true,
	".next":    true,
}

func validProfileSlug(s string) bool {
	if len(s) == 0 || len(s) > 32 || volatilePathSegments[s] {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
			continue
		}
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func cleanHomeOverride(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !filepath.IsAbs(raw) {
		return "", false
	}
	cleaned := filepath.Clean(raw)
	for _, seg := range strings.FieldsFunc(cleaned, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." || volatilePathSegments[strings.ToLower(seg)] {
			return "", false
		}
	}
	if filepath.Base(cleaned) != brandProductName {
		cleaned = filepath.Join(cleaned, brandProductName)
	}
	return cleaned, true
}

// resolveStateDir mirrors crates/platform-portable/src/paths.rs
// (PortablePaths::for_brand) so Rust (`agentchat update`) and Go
// (`agentchat-install`) read and write the exact same state directory across
// Linux, macOS, and Windows.
func resolveStateDir(goos, homeDir, agentchatHome, agentchatProfile, xdgStateHome, appData string) (string, error) {
	var stateDir string
	if root, ok := cleanHomeOverride(agentchatHome); ok {
		stateDir = filepath.Join(root, "state")
	} else if goos == "windows" {
		base := strings.TrimSpace(appData)
		if base == "" {
			if strings.TrimSpace(homeDir) == "" {
				return "", errors.New("could not resolve home directory for state_dir")
			}
			base = filepath.Join(homeDir, "AppData", "Roaming")
		}
		// etcetera Windows strategy: <APPDATA>/<author>/<app_name>/data, then
		// PortablePaths::native falls back to data_dir/state.
		stateDir = filepath.Join(base, brandCLI, brandProductName, "data", "state")
	} else {
		// etcetera choose_app_strategy uses XDG on both Linux and macOS.
		base := strings.TrimSpace(xdgStateHome)
		if base == "" || !filepath.IsAbs(base) {
			if strings.TrimSpace(homeDir) == "" {
				return "", errors.New("could not resolve home directory for state_dir")
			}
			base = filepath.Join(homeDir, ".local", "state")
		}
		stateDir = filepath.Join(base, brandProductName)
	}

	if prof := strings.TrimSpace(agentchatProfile); prof != "" && validProfileSlug(prof) {
		stateDir = filepath.Join(stateDir, "profiles", prof)
	}
	return stateDir, nil
}

// defaultSeenFeaturesPath returns `<state_dir>/seen-features.json`.
func defaultSeenFeaturesPath() (string, error) {
	home, _ := os.UserHomeDir()
	dir, err := resolveStateDir(
		runtime.GOOS,
		home,
		os.Getenv(brandEnv+"HOME"),
		os.Getenv(brandEnv+"PROFILE"),
		os.Getenv("XDG_STATE_HOME"),
		os.Getenv("APPDATA"),
	)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, seenFeaturesFile), nil
}

// loadSeenFeatures reads seen-features.json. Missing or unreadable/malformed
// files return an empty set so update-review degrades gracefully.
func loadSeenFeatures(path string) (map[string]bool, []string) {
	seen := map[string]bool{}
	var order []string
	if strings.TrimSpace(path) == "" {
		return seen, order
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return seen, order
	}
	var doc seenFeaturesDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return seen, order
	}
	for _, id := range doc.Seen {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		order = append(order, id)
	}
	return seen, order
}

// markFeaturesSeen merges ids into seen-features.json atomically (temp file in
// the same directory, 0600 permissions, fsync, rename).
func markFeaturesSeen(path string, ids []string) error {
	path = strings.TrimSpace(path)
	if path == "" || len(ids) == 0 {
		return nil
	}
	seen, order := loadSeenFeatures(path)
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		order = append(order, id)
	}
	if len(order) == 0 {
		return nil
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	payload, err := json.Marshal(seenFeaturesDoc{Seen: order})
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".seen-features-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			cleanup()
			return err
		}
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// resolveUpdateFeatures selects the features to show in --update-review mode.
// When flagCSV is empty, it returns every feature in registeredUpdateFeatures
// that is not yet recorded in seen-features.json. When flagCSV is non-empty,
// it selects the matching registered features in the requested order.
func resolveUpdateFeatures(flagCSV string, seenPath string) []UpdateFeature {
	flagCSV = strings.TrimSpace(flagCSV)
	if flagCSV != "" {
		byID := make(map[string]UpdateFeature, len(registeredUpdateFeatures))
		for _, f := range registeredUpdateFeatures {
			byID[f.ID] = f
		}
		var out []UpdateFeature
		added := map[string]bool{}
		for _, raw := range strings.Split(flagCSV, ",") {
			id := strings.TrimSpace(raw)
			if id == "" || added[id] {
				continue
			}
			if f, ok := byID[id]; ok {
				added[id] = true
				out = append(out, f)
			}
		}
		return out
	}

	seen, _ := loadSeenFeatures(seenPath)
	var pending []UpdateFeature
	for _, f := range registeredUpdateFeatures {
		if !seen[f.ID] {
			pending = append(pending, f)
		}
	}
	return pending
}
