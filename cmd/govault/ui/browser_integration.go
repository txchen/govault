package ui

import (
	"context"
	"maps"
	"runtime"
	"slices"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type BrowserHooks struct {
	Configure     func(bool) error
	Pair          func() bool
	Revoke        func(string) error
	Registrations func() map[string]string
	Clients       func() map[string]string
}
type BrowserPairRequest struct {
	Identity, Account, Code string
	Respond                 func(bool)
}
type browserGate struct{ ctx context.Context }

// Called on the UI thread; the ordinary lock view owns every unlock method.
func (m *AppModel) BrowserUnlockMethods() []string {
	out := []string{"master_password"}
	if m.localUnlockEnabled() {
		out = append(out, "app_password")
	}
	if m.biometricUnlockReady() {
		switch runtime.GOOS {
		case "windows":
			out = append(out, "windows_hello")
		case "darwin":
			out = append(out, "touch_id")
		}
	}
	return out
}

func (m *AppModel) BrowserReprompt(ctx context.Context, respond func(bool)) {
	window := m.windowScope
	if window == nil || window.Disposed() || m.pendingBiometric != nil || ctx.Err() != nil || m.browserGate != nil || m.Reprompt.Get().Open || m.RepromptBusy.Get() {
		respond(false)
		return
	}
	gate := &browserGate{ctx}
	m.browserGate = gate
	active := func() bool { return m.browserGate == gate && gate.ctx.Err() == nil }
	finish := func(ok bool) {
		if m.browserGate == gate {
			m.browserGate = nil
			respond(ok)
		}
	}
	m.gateReprompt(window, &state.Cipher{Reprompt: 1}, RepromptContinue, func() { finish(true) }, func() { finish(false) }, active)
	// Capture only the biometric attempt started above, never a later local action.
	prompt := m.pendingBiometric
	context.AfterFunc(ctx, func() {
		m.Scope.Post(func() {
			if m.browserGate == gate {
				m.browserGate = nil
				if prompt != nil && m.pendingBiometric == prompt {
					prompt.cancel()
				}
				if m.Reprompt.Get().onCancel != nil {
					m.CloseReprompt()
				}
			}
		})
	})
}

func browserDialog(m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		r := m.BrowserPair.Get()
		if r == nil {
			return nil
		}
		answer := func(ok bool) { m.BrowserPair.Set(nil); r.Respond(ok) }
		return ui.Dialog{
			TestID: "browser-pair-confirm", Open: func() bool { return true },
			OnOpenChange: func(open bool, _ base.Reason) {
				if !open {
					answer(false)
				}
			},
			Title: locales.BrowserPair(cx), Description: locales.BrowserCompare(cx),
			Children: []core.Node{core.Text{Content: r.Identity}, core.Text{Content: r.Account}, core.Text{Content: r.Code}},
			Footer: []core.Node{
				ui.Button{Text: locales.Cancel(cx), OnPress: func() { answer(false) }},
				ui.Button{TestID: "browser-pair-approve", Text: locales.BrowserPair(cx), OnPress: func() { answer(true) }},
			},
		}
	})
}
func browserSection(m *AppModel) core.Node {
	hooks := m.Hooks.Browser
	if hooks == nil {
		return nil
	}
	return section(locales.BrowserIntegration(m.Scope), core.Dynamic(func(cx *core.Scope) core.Node {
		m.BrowserRevision.Get()
		refresh := func() { m.BrowserRevision.Set(m.BrowserRevision.Get() + 1) }
		failure := func() { m.ShowToast(ui.ToastError, locales.BrowserUnavailable(cx), "") }
		rows := []core.Node{settingsRow(locales.BrowserIntegration(cx), "", ui.Switch{TestID: "settings-browser-integration", Label: locales.BrowserIntegration(cx), Checked: func() bool { return m.Prefs.Get().BrowserIntegration }, OnChange: func(on bool) {
			err := hooks.Configure(on)
			if err == nil || !on {
				m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BrowserIntegration = on; return p })
			}
			if err != nil {
				failure()
			}
			refresh()
		}})}
		if m.Prefs.Get().BrowserIntegration {
			rows = append(rows, settingsRow(locales.BrowserPair(cx), "", ui.Button{TestID: "settings-pair-browser", Text: locales.BrowserPair(cx), OnPress: func() {
				if hooks.Pair() {
					m.ShowToast(ui.ToastInfo, locales.BrowserPairReady(cx), "")
				} else {
					failure()
				}
			}}))
			clients := hooks.Clients()
			for _, id := range slices.Sorted(maps.Keys(clients)) {
				rows = append(rows, settingsRow(clients[id], "", ui.Button{TestID: "browser-revoke-" + id, Text: locales.BrowserRevoke(cx), OnPress: func() {
					if hooks.Revoke(id) != nil {
						failure()
					}
					refresh()
				}}))
			}
			statuses := hooks.Registrations()
			for _, name := range slices.Sorted(maps.Keys(statuses)) {
				msg := locales.BrowserConflict(cx)
				switch statuses[name] {
				case "registered":
					msg = locales.BrowserRegistered(cx)
				case "not_configured":
					msg = locales.BrowserNotConfigured(cx)
				}
				rows = append(rows, settingsMetaRow(name, func() string { return msg }))
			}
			rows = append(rows, ui.Button{TestID: "browser-repair", Text: locales.BrowserRepair(cx), OnPress: func() {
				if hooks.Configure(true) != nil {
					failure()
				}
				refresh()
			}})
		}
		return card(rows...)
	}))
}
