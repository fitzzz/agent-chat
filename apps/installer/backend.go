package main

import (
	"context"
	"encoding/json"
	"fmt"
)

// The installer is a thin view over the installed agentchat CLI's versioned
// JSON contract (docs/rules/harness-configs.md, Section 4). Everything it
// knows about this PC, and everything it changes, goes through a Backend:
// detection, planning, config edits, sign-in, safety settings and health
// checks all live in Rust. This file only describes that contract.

// contractVersion is the agentchat JSON contract this installer understands.
const contractVersion = 1

// Backend is every call the installer makes. cliBackend runs the real
// agentchat binary; demoBackend rehearses the same calls for --demo.
type Backend interface {
	Status(ctx context.Context) (Status, error)
	Settings(ctx context.Context) (Settings, error)
	Clients(ctx context.Context) (ClientList, error)
	// Setup signs in. An empty server means the default one. Events are
	// delivered in order as the CLI prints them.
	Setup(ctx context.Context, server string, emit func(SetupEvent)) error
	Plan(ctx context.Context, enable, disable []string, claudeChannel bool) (Plan, error)
	Apply(ctx context.Context, plan Plan) (ApplyResult, error)
	SetOwnComputerActions(ctx context.Context, on bool) (bool, error)
	SetWorkspaceOnlyReads(ctx context.Context, on bool) (bool, error)
	Doctor(ctx context.Context) (DoctorReport, error)
}

// Status is `agentchat status --json`.
type Status struct {
	ContractVersion  int    `json:"contract_version"`
	Running          bool   `json:"running"`
	Connected        bool   `json:"connected"`
	ServerURL        string `json:"server_url"`
	DefaultServerURL string `json:"default_server_url"`
	Account          string `json:"account,omitempty"`
}

// SignedIn reports whether this PC already has a working sign-in.
func (s Status) SignedIn() bool { return s.Connected && s.ServerURL != "" }

// Settings is `agentchat settings show --json`.
type Settings struct {
	ContractVersion         int  `json:"contract_version"`
	DaemonRunning           bool `json:"daemon_running"`
	AllowOwnComputerActions bool `json:"allow_own_computer_actions"`
	RestrictReadsWorkspace  bool `json:"restrict_reads_to_workspace"`
}

// ClientList is `agentchat clients list --json`.
type ClientList struct {
	ContractVersion int      `json:"contract_version"`
	Clients         []Client `json:"clients"`
}

// Client is one coding harness as the CLI sees it. The installer shows the
// name and its connection state and nothing else: paths, versions and file
// details stay the CLI's business.
type Client struct {
	ID              string `json:"id"`
	DisplayName     string `json:"display_name"`
	Detected        bool   `json:"detected"`
	Configured      bool   `json:"configured"`
	HooksSupported  bool   `json:"hooks_supported,omitempty"`
	HooksConfigured bool   `json:"hooks_configured,omitempty"`
	HooksIncomplete bool   `json:"hooks_incomplete,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	ClaudeChannel   bool   `json:"claude_channel,omitempty"`
}

// Name is the label shown for a harness, cleaned of anything that could
// disturb the screen.
func (c Client) Name() string {
	if n := oneLine(c.DisplayName); n != "" {
		return n
	}
	return oneLine(c.ID)
}

// HasAnyConfig reports whether either MCP or hooks are currently present.
func (c Client) HasAnyConfig() bool { return c.Configured || c.HooksConfigured }

// NeedsRepair reports whether the harness has an incomplete or orphaned install.
func (c Client) NeedsRepair() bool {
	if c.Disabled {
		return false
	}
	if c.Configured && c.HooksSupported && (!c.HooksConfigured || c.HooksIncomplete) {
		return true
	}
	return !c.Configured && c.HooksConfigured
}

// FullyConnected reports whether the harness is enabled and complete.
func (c Client) FullyConnected() bool {
	return c.Configured && !c.Disabled && !c.HooksIncomplete && (!c.HooksSupported || c.HooksConfigured)
}

// Selectable reports whether the person can switch this harness: it is on
// this PC, or it has existing configuration that can still be repaired or removed.
func (c Client) Selectable() bool { return c.Detected || c.HasAnyConfig() }

// SetupEvent is one NDJSON line from `agentchat setup --json`.
type SetupEvent struct {
	Event        string `json:"event"`
	Server       string `json:"server"`
	Account      string `json:"account"`
	DeviceFP     string `json:"device_fp"`
	URL          string `json:"url"`
	FallbackCode string `json:"fallback_code"`
	Callback     bool   `json:"callback"`
	Message      string `json:"message"`
}

// The setup events the CLI emits.
const (
	evAlreadySignedIn = "already_signed_in"
	evConnecting      = "connecting"
	evBrowserOpened   = "browser_opened"
	evSignedIn        = "signed_in"
	evError           = "error"
)

// Plan is `agentchat clients plan --json`. Raw is the document exactly as the
// CLI printed it, and that is what `clients apply --plan-stdin` receives: the
// installer never edits or re-serialises a plan.
type Plan struct {
	Raw             json.RawMessage `json:"-"`
	ContractVersion int             `json:"contract_version"`
	HasBlocked      bool            `json:"has_blocked"`
	Edits           []PlanEdit      `json:"edits"`
	RestartNote     string          `json:"restart_note"`
}

// PlanEdit is the part of one planned file change the installer surfaces.
type PlanEdit struct {
	Harness    string       `json:"harness"`
	Path       string       `json:"path,omitempty"`
	Action     string       `json:"action"`
	Blocked    *PlanBlocked `json:"blocked"`
	Notes      []string     `json:"notes"`
	Warnings   []string     `json:"warnings"`
	FixCommand string       `json:"fix_command"`
}

// PlanBlocked is why the CLI will not touch a file, and what to add by hand.
type PlanBlocked struct {
	Reason        string `json:"reason"`
	ManualSnippet string `json:"manual_snippet"`
}

// blockedIDs lists the harnesses a plan cannot change, in plan order.
func (p Plan) blockedIDs() []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range p.Edits {
		if (e.Blocked != nil || e.Action == "blocked") && !seen[e.Harness] {
			seen[e.Harness] = true
			out = append(out, e.Harness)
		}
	}
	return out
}

// ApplyResult is `agentchat clients apply --json`.
type ApplyResult struct {
	ContractVersion int      `json:"contract_version"`
	TxID            string   `json:"tx_id"`
	BackupDir       string   `json:"backup_dir"`
	UpdatedPaths    []string `json:"updated_paths"`
	RemovedPaths    []string `json:"removed_paths"`
}

// DoctorReport is `agentchat doctor --json`.
type DoctorReport struct {
	ContractVersion int       `json:"contract_version"`
	Healthy         bool      `json:"healthy"`
	Findings        []Finding `json:"findings"`
}

// Finding is one doctor check.
type Finding struct {
	OK         bool   `json:"ok"`
	Severity   string `json:"severity"`
	Category   string `json:"category"`
	Harness    string `json:"harness"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	FixCommand string `json:"fix_command"`
}

// checkContract refuses a document from a CLI that speaks another contract,
// instead of guessing at fields that may have changed meaning.
func checkContract(what string, got int) error {
	if got != contractVersion {
		return fmt.Errorf("%s speaks contract %d, this installer speaks %d: update %s and run setup again",
			what, got, contractVersion, brandName)
	}
	return nil
}
