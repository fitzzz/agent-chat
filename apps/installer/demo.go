package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

// demoBackend rehearses the whole journey for --demo. It never starts a
// process, opens a browser, touches the network or writes a file, so it is
// safe to show anywhere. Its PC is a made-up one.
type demoBackend struct {
	mu                 sync.Mutex
	pace               time.Duration // one beat; tests set it to zero
	signed             bool
	server             string
	clients            []Client
	attachmentsEnabled bool
	attachmentsSet     bool
}

const demoServer = "https://chat.example.com"

func newDemoBackend() *demoBackend {
	return &demoBackend{
		pace: 420 * time.Millisecond,
		clients: []Client{
			{ID: "agy", DisplayName: "Antigravity", Detected: true},
			{ID: "claude", DisplayName: "Claude Code", Detected: true},
			{ID: "codex", DisplayName: "Codex", Detected: true},
			{ID: "opencode", DisplayName: "OpenCode", Detected: true},
			{ID: "cursor", DisplayName: "Cursor", Detected: true},
			{ID: "gemini", DisplayName: "Gemini CLI", Detected: true},
			{ID: "zed", DisplayName: "Zed"},
		},
	}
}

// beat waits n beats, or returns early when ctx ends.
func (d *demoBackend) beat(ctx context.Context, n int) error {
	if d.pace <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(time.Duration(n) * d.pace)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return context.Canceled
	case <-t.C:
		return nil
	}
}

func (d *demoBackend) NeedsInstall() bool { return false }

func (d *demoBackend) Install(ctx context.Context) error { return nil }

func (d *demoBackend) Status(ctx context.Context) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := Status{ContractVersion: contractVersion, DefaultServerURL: demoServer}
	if d.signed {
		s.Running, s.Connected, s.ServerURL, s.Account = true, true, d.server, "Fitz"
	}
	return s, nil
}

func (d *demoBackend) Clients(ctx context.Context) (ClientList, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return ClientList{ContractVersion: contractVersion, Clients: append([]Client(nil), d.clients...)}, nil
}

func (d *demoBackend) Setup(ctx context.Context, server string, emit func(SetupEvent)) error {
	if server == "" {
		server = demoServer
	}
	if err := d.beat(ctx, 1); err != nil {
		return err
	}
	emit(SetupEvent{Event: evConnecting, Server: server})
	if err := d.beat(ctx, 1); err != nil {
		return err
	}
	emit(SetupEvent{Event: evBrowserOpened, URL: server + "/link?code=DEMO-0000", FallbackCode: "DEMO-0000", Callback: true})
	if err := d.beat(ctx, 5); err != nil {
		return err
	}
	d.mu.Lock()
	d.signed, d.server = true, server
	d.mu.Unlock()
	emit(SetupEvent{Event: evSignedIn, Server: server, Account: "you@example.com"})
	return nil
}

// demoPlan is the stand-in plan document: just enough to round-trip.
type demoPlan struct {
	ContractVersion int      `json:"contract_version"`
	Enable          []string `json:"enable"`
	Disable         []string `json:"disable"`
	HasBlocked      bool     `json:"has_blocked"`
}

func (d *demoBackend) Plan(ctx context.Context, enable, disable []string, claudeChannel bool) (Plan, error) {
	if err := d.beat(ctx, 1); err != nil {
		return Plan{}, err
	}
	edits := make([]PlanEdit, 0, len(enable)+len(disable))
	for _, id := range enable {
		edits = append(edits, PlanEdit{Harness: id, Action: "update"})
	}
	for _, id := range disable {
		edits = append(edits, PlanEdit{Harness: id, Action: "delete"})
	}
	raw, _ := json.Marshal(demoPlan{ContractVersion: contractVersion, Enable: enable, Disable: disable})
	return Plan{Raw: raw, ContractVersion: contractVersion, Edits: edits}, nil
}

func (d *demoBackend) Apply(ctx context.Context, plan Plan) (ApplyResult, error) {
	var p demoPlan
	if json.Unmarshal(plan.Raw, &p) != nil {
		return ApplyResult{}, errors.New("there is no plan to apply")
	}
	if err := d.beat(ctx, 2); err != nil {
		return ApplyResult{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	set := func(ids []string, on bool) {
		for _, id := range ids {
			for i := range d.clients {
				if d.clients[i].ID == id {
					d.clients[i].Configured = on
				}
			}
		}
	}
	set(p.Enable, true)
	set(p.Disable, false)
	return ApplyResult{ContractVersion: contractVersion, TxID: "demo"}, nil
}

func (d *demoBackend) GetAttachmentPolicy(ctx context.Context) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.signed || !d.attachmentsSet {
		return "", false
	}
	if d.attachmentsEnabled {
		return "allow_own_computer_workspace", true
	}
	return "disabled", true
}

func (d *demoBackend) SetAttachmentPolicy(ctx context.Context, enabled bool) error {
	if err := d.beat(ctx, 1); err != nil {
		return err
	}
	d.mu.Lock()
	d.attachmentsEnabled = enabled
	d.attachmentsSet = true
	d.mu.Unlock()
	return nil
}

func (d *demoBackend) Doctor(ctx context.Context) (DoctorReport, error) {
	if err := d.beat(ctx, 2); err != nil {
		return DoctorReport{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	r := DoctorReport{ContractVersion: contractVersion, Healthy: true}
	ok := func(category, harness, code, msg string) {
		r.Findings = append(r.Findings, Finding{OK: true, Severity: "ok", Category: category, Harness: harness, Code: code, Message: msg})
	}
	ok("state", "", "state_dir", "state directory ready")
	ok("daemon", "", "daemon_answers", "agentchatd answers")
	ok("daemon", "", "peers_connected", "connected to peers")
	for _, c := range d.clients {
		if c.Configured {
			ok("client", c.ID, c.ID+"_mcp_ok", c.ID+" config is coherent")
		}
	}
	return r, nil
}
