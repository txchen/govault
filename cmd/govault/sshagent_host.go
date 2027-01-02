package main

import (
	"context"
	"path/filepath"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/sshagent"
)

type sshAgentHost struct {
	path string

	mu  sync.Mutex
	srv *sshagent.Server
}

func newSSHAgentHost(goos, dataDir string) *sshAgentHost {
	if goos == "windows" {
		return &sshAgentHost{path: sshagent.WindowsPipe}
	}
	return &sshAgentHost{path: filepath.Join(dataDir, "ssh-agent.sock")}
}

// Run owns one listener lifetime on a worker. Never hold the key lock while
// opening the endpoint or waiting for the listener and clients to shut down.
func (h *sshAgentHost) Run(ctx context.Context, confirm sshagent.ConfirmSign, ready func(string)) error {
	srv, err := sshagent.Listen(h.path, confirm)
	if err != nil {
		return err
	}
	defer srv.Close()
	h.mu.Lock()
	h.srv = srv
	h.mu.Unlock()

	ready(srv.Path())
	err = srv.Wait(ctx)
	h.mu.Lock()
	h.srv = nil
	h.mu.Unlock()
	return err
}

func (h *sshAgentHost) SetKeys(keys []sshagent.Key, followVault bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.SetKeys(keys, followVault)
	}
}

func (h *sshAgentHost) Clear() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Clear()
	}
}

func (h *sshAgentHost) Lock() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		h.srv.Lock()
	}
}
