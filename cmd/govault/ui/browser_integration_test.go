package ui

import (
	"context"
	"encoding/json"
	"github.com/nsgo-dev/nsgo/core"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestBrowserBiometricCancelled(t *testing.T) {
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{SessionKeyAvailable: func(string) bool { return false }})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	app.Post(func() {
		m.BiometricKind.Set(core.BiometricWindowsHello)
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
		methods := m.BrowserUnlockMethods()
		if slices.Contains(methods, "windows_hello") || slices.Contains(methods, "touch_id") {
			t.Error("advertised missing session key")
		}
		app.BiometricAnswer = core.BiometricSuccess
		m.BrowserReprompt(ctx, func(ok bool) {
			if ok {
				t.Error("approved disconnected request")
			}
		})
		if m.pendingBiometric == nil || m.pendingBiometric.window != m.windowScope.CurrentWindow() {
			t.Error("prompt not owned by main window")
		}
		cancel()
	})
	app.WaitUntil(time.Second, func() bool { return ctx.Err() != nil && m.pendingBiometric == nil && m.browserGate == nil })
}

func TestBrowserSettings(t *testing.T) {
	p := DefaultUserPrefs()
	if err := json.Unmarshal([]byte(`{"accountId":"older","sshAgentEnabled":true}`), &p); err != nil || p.BrowserIntegration || !p.SSHAgentEnabled {
		t.Fatal("old preferences changed")
	}
	var repairs, paired, revoked atomic.Int32
	hooks := &BrowserHooks{Configure: func(on bool) error {
		if on {
			repairs.Add(1)
		}
		return nil
	}, Pair: func() bool { paired.Add(1); return true }, Revoke: func(id string) error {
		if id == "abc" {
			revoked.Add(1)
		}
		return nil
	}, Clients: func() map[string]string { return map[string]string{"abc": "Firefox"} }, Registrations: func() map[string]string { return map[string]string{"Firefox": "registered"} }}
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{Browser: hooks})
	app.Post(func() { m.Route.Set(RouteSettings) })
	app.WaitFor("id:settings-browser-integration", 2*time.Second)
	if app.Exists("id:settings-pair-browser") {
		t.Fatal("pair available by default")
	}
	app.Press("id:settings-browser-integration")
	app.WaitFor("id:settings-pair-browser", 2*time.Second)
	app.Press("id:settings-pair-browser")
	app.Press("id:browser-revoke-abc")
	app.Press("id:browser-repair")
	app.WaitUntil(2*time.Second, func() bool { return repairs.Load() == 2 && revoked.Load() == 1 && paired.Load() == 1 })
	var approved atomic.Bool
	app.Post(func() {
		m.BrowserPair.Set(&BrowserPairRequest{Identity: "extension", Account: "Work", Code: "012345", Respond: approved.Store})
	})
	app.WaitFor("id:browser-pair-approve", 2*time.Second)
	app.Press("id:browser-pair-approve")
	app.WaitUntil(2*time.Second, approved.Load)
}
