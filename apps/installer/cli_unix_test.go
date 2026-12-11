//go:build unix

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func alive(pid int) bool { return processAlive(pid) }

func TestSetupCancelStopsTheChild(t *testing.T) {
	f := newFake(t, func(s *fakeState) { s.Setup = "hang" })
	ctx, cancel := context.WithCancel(bg())
	done := make(chan error, 1)
	opened := make(chan struct{}, 1)
	go func() {
		done <- f.be.Setup(ctx, "", func(ev SetupEvent) {
			if ev.Event == evBrowserOpened {
				opened <- struct{}{}
			}
		})
	}()
	select {
	case <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("sign-in never reached the browser step")
	}
	var pid int
	for i := 0; i < 200 && pid == 0; i++ {
		if raw, err := os.ReadFile(filepath.Join(f.dir, "setup.pid")); err == nil {
			pid = atoi(string(raw))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if pid == 0 || !alive(pid) {
		t.Fatal("the fake sign-in process is not running")
	}
	cancel() // what esc and q do
	select {
	case err := <-done:
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Setup did not return after cancel")
	}
	for i := 0; i < 300 && alive(pid); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if alive(pid) {
		t.Fatalf("agentchat setup (pid %d) is still running after cancel", pid)
	}
}
