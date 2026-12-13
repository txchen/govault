package ui

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// One-click fixes on Vault Health rows, beside opening the item:
// switch an unsecured login's websites to HTTPS, archive an expired
// card, and open a login in the editor with a freshly generated
// password. The last only pre-fills the editor — the user changes the
// password on the site and saves here — so the old password lands in
// the item's history on save, as with any edit.

// healthLogin returns the cipher with id when it is an active, editable
// login whose password the user may see.
func (m *AppModel) healthLogin(id string) (*state.Cipher, bool) {
	c, err := m.Core.GetCipher(id)
	if err != nil || c.Type != api.CipherTypeLogin || c.Login == nil || c.DeletedDate != nil ||
		m.CipherReadOnly(c) || m.PasswordHidden(c) {
		return nil, false
	}
	return c, true
}

func (m *AppModel) canHealthEdit(id string) bool {
	if _, ok := m.healthLogin(id); !ok || m.HealthActionBusy.Get() || m.MergeBusy.Get() || !m.writesAllowed() {
		return false
	}
	return true
}

// OpenHealthItemWithNewPassword opens the login in the editor with a
// newly generated password filled in, replacing the flagged one.
func (m *AppModel) OpenHealthItemWithNewPassword(cx *core.Scope, id string) {
	c, ok := m.healthLogin(id)
	if !ok || m.EditBusy.Get() {
		return
	}
	m.ResetIdleTimer()
	m.OpenHealthItem(cx, id)
	m.GateReprompt(cx, c, RepromptEditItem, func() {
		cur := m.ActiveCipher.Get()
		if cur == nil || cur.ID != id || cur.DeletedDate != nil || m.EditMode.Get() {
			return
		}
		m.RegenerateSecret()
		m.openDraft(draftFromCipher(cur))
		if pw := m.GenResult.Get(); pw != "" {
			m.MutateDraft(func(d *EditDraft) { d.Password = pw })
		}
		m.EditError.Set("")
		m.EditMode.Set(true)
	})
}

// canSwitchHTTPS reports whether the login with id has an insecure
// website to switch and may be changed now.
func (m *AppModel) canSwitchHTTPS(id string) bool {
	if !m.canHealthEdit(id) {
		return false
	}
	c, _ := m.Core.GetCipher(id)
	for _, u := range c.Login.URIs {
		if insecureHTTPURI(u.URI) {
			return true
		}
	}
	return false
}

// SwitchToHTTPS asks, then rewrites the login's insecure websites to
// HTTPS and saves it.
func (m *AppModel) SwitchToHTTPS(cx *core.Scope, id string) {
	c, ok := m.healthLogin(id)
	if !ok || !m.canSwitchHTTPS(id) {
		return
	}
	oldURI, newURI := "", ""
	for _, u := range c.Login.URIs {
		if insecureHTTPURI(u.URI) {
			oldURI = strings.TrimSpace(u.URI)
			newURI = httpsURI(oldURI)
			break
		}
	}
	m.ResetIdleTimer()
	m.GuardDirty(cx, func() {
		m.GateReprompt(cx, c, RepromptEditItem, func() {
			cx.ShowAlert(core.AlertConfig{
				Title:   locales.SwitchHTTPSTitle(m.Scope),
				Message: locales.SwitchHTTPSMessage(m.Scope, c.Name, oldURI, newURI),
				Actions: []core.AlertAction{
					{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
					{Label: locales.SwitchToHTTPSConfirm(m.Scope), Role: core.AlertDefault},
				},
				Cancelable: true,
			}, func(idx int) {
				if idx == 1 {
					m.runSwitchToHTTPS(id)
				}
			})
		})
	})
}

func (m *AppModel) runSwitchToHTTPS(id string) {
	c, ok := m.healthLogin(id)
	if !ok {
		return
	}
	login := *c.Login
	login.URIs = make([]state.LoginURI, len(c.Login.URIs))
	changed := false
	for i, u := range c.Login.URIs {
		login.URIs[i] = u
		if insecureHTTPURI(u.URI) {
			login.URIs[i].URI = httpsURI(u.URI)
			changed = true
		}
	}
	if !changed {
		return
	}
	out := *c
	out.Login = &login

	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	m.HealthActionBusy.Set(true)
	go func() {
		defer cancel()
		_, saveErr := m.Core.SaveCipher(ctx, &out)
		m.Scope.Post(func() {
			m.HealthActionBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			if saveErr != nil && !errors.As(saveErr, &lc) {
				m.ShowToast(ui.ToastError, locales.UpdateFailed(m.Scope), m.errorText(saveErr))
				return
			}
			m.RefreshVaultData()
			if lc != nil {
				m.ShowLocalCopyWarning(locales.SwitchHTTPSDone(m.Scope))
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.SwitchHTTPSDone(m.Scope), "")
		})
	}()
}

// ArchiveHealthItem archives the item with id (used for expired cards),
// asking for the master password first when the item is protected.
func (m *AppModel) ArchiveHealthItem(cx *core.Scope, id string) {
	c, err := m.Core.GetCipher(id)
	if err != nil || !m.CanArchiveItem(c) {
		return
	}
	m.ResetIdleTimer()
	m.GateReprompt(cx, c, RepromptArchiveItem, func() {
		if cur, err := m.Core.GetCipher(id); err != nil || !m.CanArchiveItem(cur) {
			return
		}
		m.setArchived(id, true)
	})
}

// httpsURI returns raw with its http:// scheme changed to https://.
func httpsURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	return "https://" + trimmed[len("http://"):]
}

// insecureHTTPURI reports whether raw is an http:// website that is not
// a local address, as Vault Health flags it.
func insecureHTTPURI(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(trimmed), "http://") {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || isLocalHost(parsed.Hostname()) {
		return false
	}
	return true
}

func isLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
