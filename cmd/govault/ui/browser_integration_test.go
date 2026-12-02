package ui

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/state"
)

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
