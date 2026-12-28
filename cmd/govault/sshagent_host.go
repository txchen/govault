package main

import (
	"path/filepath"
	"sync"

	"github.com/txchen/govault/internal/vaultcore/sshagent"
)

type sshAgentHost struct {
	path string

	mu  sync.Mutex
	srv *sshagent.Server
}

// sshAgentPipePath is the named pipe Windows OpenSSH clients dial. They do not
// read SSH_AUTH_SOCK, so GoVault has to claim this exact name; the Windows
// ssh-agent service uses it too and cannot run beside GoVault.
const sshAgentPipePath = `\\.\pipe\openssh-ssh-agent`

// newSSHAgentHost returns the host for goos. Windows SSH clients talk to a
// named pipe with a fixed name, so the agent claims it; everywhere else the
// agent listens on a Unix socket in the data directory.
func newSSHAgentHost(goos, dataDir string) *sshAgentHost {
	if goos == "windows" {
		return &sshAgentHost{path: sshAgentPipePath}
	}
	return &sshAgentHost{path: filepath.Join(dataDir, "ssh-agent.sock")}
}

func (h *sshAgentHost) SocketPath() string { return h.path }

func (h *sshAgentHost) Start(confirm sshagent.ConfirmSign) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.srv != nil {
		return nil
	}
	srv, err := sshagent.Listen(h.path, confirm)
	if err != nil {
		return err
	}
	h.srv = srv
	return nil
}

func (h *sshAgentHost) Stop() {
	if h == nil {
		return
	}
	h.mu.Lock()
	srv := h.srv
	h.srv = nil
	h.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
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
