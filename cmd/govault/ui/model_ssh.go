package ui

import (
	"context"
	"strings"

	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type sshAgentStatus struct {
	path string
	err  error
}

func (s sshAgentStatus) namedPipe() bool {
	const prefix = `\\.\pipe\`
	return len(s.path) >= len(prefix) && strings.EqualFold(s.path[:len(prefix)], prefix)
}

func (m *AppModel) SetSSHAgentEnabled(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SSHAgentEnabled = on
		return p
	})
}

func (m *AppModel) SetSSHAgentFollowVault(on bool) {
	m.UpdatePrefs(func(p UserPrefs) UserPrefs {
		p.SSHAgentFollowVault = on
		return p
	})
}

func (m *AppModel) CopySSHAuthSock() {
	status := m.sshAgentStatus.Get()
	if status.path == "" {
		return
	}
	var cmd string
	if status.namedPipe() {
		cmd = "$env:SSH_AUTH_SOCK = '" + strings.ReplaceAll(status.path, "'", "''") + "'"
	} else {
		cmd = "export SSH_AUTH_SOCK='" + strings.ReplaceAll(status.path, "'", `'\''`) + "'"
	}
	m.CopyPlainValue(locales.Copied(m.Scope, "SSH_AUTH_SOCK"), cmd)
}

func (m *AppModel) stopSSHAgent() {
	if m.sshAgentCancel != nil {
		// Revoke before the worker can detach the listener and close clients.
		m.Hooks.SSHAgent.Clear()
		m.sshAgentCancel()
		m.sshAgentCancel = nil
	}
}

func (m *AppModel) runSSHAgent(ctx context.Context, host SSHAgentHost) {
	// A rapid off/on must wait for the old listener to release its address.
	// Only workers take this mutex. Locking the vault never waits for I/O.
	m.sshAgentRunMu.Lock()
	defer m.sshAgentRunMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	err := host.Run(ctx, m.confirmSSHSign, func(path string) {
		m.Scope.Post(func() {
			if ctx.Err() != nil {
				return
			}
			m.sshAgentStatus.Set(sshAgentStatus{path: path})
			// Read the current vault and preferences, never a pre-start snapshot.
			m.syncSSHAgent()
		})
	})
	if ctx.Err() == nil {
		m.Scope.Post(func() {
			if ctx.Err() != nil {
				return
			}
			m.stopSSHAgent()
			m.sshAgentStatus.Set(sshAgentStatus{err: err})
		})
	}
}

func (m *AppModel) syncSSHAgent() {
	host := m.Hooks.SSHAgent
	if host == nil {
		return
	}
	if !m.Prefs.Get().SSHAgentEnabled {
		m.stopSSHAgent()
		m.sshAgentStatus.Set(sshAgentStatus{})
		return
	}
	if m.sshAgentCancel == nil {
		ctx, cancel := context.WithCancel(context.Background())
		m.sshAgentCancel = cancel
		m.sshAgentStatus.Set(sshAgentStatus{})
		go m.runSSHAgent(ctx, host)
		return
	}
	if m.sshAgentStatus.Get().path == "" {
		return
	}
	prefs := m.Prefs.Get()
	gen := m.LockGeneration()
	switch m.Core.Status() {
	case state.StatusUnlocked:
		if m.LockState.Get() != state.StatusUnlocked {
			return
		}
		keys := m.agentKeys()
		_, _ = m.publishIfUnlocked(gen, func() error {
			if m.Core.Status() == state.StatusUnlocked {
				host.SetKeys(keys, prefs.SSHAgentFollowVault)
			}
			return nil
		})
	case state.StatusLocked:
		if prefs.SSHAgentFollowVault {
			host.Lock()
		} else {
			host.Clear()
		}
	default:
		host.Clear()
	}
}

// agentKeys lists the SSH keys the agent may serve: active, viewable and not behind a master password reprompt.
func (m *AppModel) agentKeys() []sshagent.Key {
	t := api.CipherTypeSSHKey
	var keys []sshagent.Key
	for _, item := range m.Core.Search("", state.SearchFilter{Category: state.FilterAll, Type: &t}) {
		c, err := m.Core.GetCipher(item.ID)
		if err != nil || c.SSHKey == nil || c.SSHKey.PrivateKey == "" || c.DeletedDate != nil || c.Reprompt == 1 || m.PasswordHidden(c) {
			continue
		}
		keys = append(keys, sshagent.Key{PrivateKey: c.SSHKey.PrivateKey, Comment: c.Name})
	}
	return keys
}
