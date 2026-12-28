package ui

import (
	"fmt"
	"runtime"

	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/sshagent"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func (m *AppModel) SSHAgentSocketPath() string {
	if m.Hooks.SSHAgent == nil {
		return ""
	}
	return m.Hooks.SSHAgent.SocketPath()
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
	path := m.SSHAgentSocketPath()
	if path == "" {
		return
	}
	// Windows OpenSSH ignores SSH_AUTH_SOCK and dials the pipe by name, so
	// there is no environment line to copy there.
	if runtime.GOOS == "windows" {
		m.CopyPlainValue(locales.Copied(m.Scope, path), path)
		return
	}
	m.CopyPlainValue(locales.Copied(m.Scope, "SSH_AUTH_SOCK"), fmt.Sprintf("export SSH_AUTH_SOCK=%q", path))
}

func (m *AppModel) syncSSHAgent() {
	host := m.Hooks.SSHAgent
	if host == nil {
		return
	}
	if !m.Prefs.Get().SSHAgentEnabled {
		host.Stop()
		m.SSHAgentError.Set("")
		return
	}
	if err := host.Start(m.confirmSSHSign); err != nil {
		m.SSHAgentError.Set(m.errorText(err))
		return
	}
	m.SSHAgentError.Set("")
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
