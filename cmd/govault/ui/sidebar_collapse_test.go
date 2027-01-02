package ui

import (
	"fmt"
	"testing"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSettingsPinnedAboveAccount(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	for i := range 50 {
		name := fmt.Sprintf("Folder %d", i)
		svc.folders = append(svc.folders, state.Folder{ID: name, Name: name})
	}
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{})
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 720), nsgotest.Environment(core.Environment{OS: core.OSLinux, Idiom: core.IdiomDesktop}))

	const settings = "id:sidebar-settings"
	row := app.Find(settings)
	for p := row.Parent; p != nil; p = p.Parent {
		if p.Kind == nsgotest.KindScroll {
			t.Fatal("Settings is inside a scroll view")
		}
	}
	pinned := row.Bounds()
	account := app.Find("id:account-switcher").Bounds()
	if bottom := pinned.Origin.Y + pinned.Size.Height; bottom > account.Origin.Y || account.Origin.Y-bottom > 12 {
		t.Fatalf("Settings %v not directly above account %v", pinned, account)
	}
	app.ScrollIntoView("id:sidebar-tools-toggle")
	app.Press("id:sidebar-tools-toggle")
	if app.Exists("id:sidebar-generator") || app.Find(settings).Bounds() != pinned {
		t.Fatal("collapsing Tools moved Settings")
	}
	app.Scroll("id:vault-sidebar", -400)
	if app.Find(settings).Bounds() != pinned {
		t.Fatal("scrolling folders moved Settings")
	}
	app.Focus(settings)
	app.Key("Enter")
	if m.Route.Get() != RouteSettings {
		t.Fatal("keyboard activation did not open Settings")
	}
}

func TestSidebarSectionsRememberCollapseState(t *testing.T) {
	const key = "govault.sidebar-collapse-test"
	start := func(storage map[string]string) *nsgotest.App {
		return nsgotest.Start(t, func(cx *core.Scope) core.Node {
			m := NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{PrefsKey: key})
			m.MainWinVisible.Set(true)
			m.RefreshVaultData()
			return MainWindowView(cx, m)
		}, nsgotest.Storage(storage), nsgotest.Size(1100, 1000), nsgotest.Environment(core.Environment{Idiom: core.IdiomDesktop, Locale: "en-US"}))
	}
	app := start(map[string]string{})
	check := func(categories, tools bool) {
		t.Helper()
		if !app.Exists("id:sidebar-settings") {
			t.Fatal("Settings missing from sidebar")
		}
		for _, section := range []struct {
			id       string
			expanded bool
			rows     []string
		}{
			{"id:sidebar-categories-toggle", categories, []string{"type-login", "type-card", "type-identity", "type-note", "type-ssh", "type-bank-account", "type-drivers-license", "type-passport"}},
			{"id:sidebar-tools-toggle", tools, []string{"generator", "health", "archive", "trash"}},
		} {
			p := app.Find(section.id).Props
			if !p.Expandable || p.Expanded != section.expanded {
				t.Fatalf("%s: expandable=%v expanded=%v, want true, %v", section.id, p.Expandable, p.Expanded, section.expanded)
			}
			if app.Exists(section.id + " >> text:/[0-9]/") {
				t.Fatalf("%s shows a count", section.id)
			}
			for _, row := range section.rows {
				if app.Exists("id:sidebar-"+row) != section.expanded {
					t.Fatalf("sidebar-%s: want visible=%v", row, section.expanded)
				}
			}
		}
	}

	check(true, true)
	app.Press("id:sidebar-categories-toggle")
	check(false, true)
	app.Press("id:sidebar-tools-toggle")
	check(false, false)

	saved, ok := app.Storage().GetItem(key)
	if !ok {
		t.Fatal("sidebar preferences were not saved")
	}
	app = start(map[string]string{key: saved})
	check(false, false)
	app.Press("id:sidebar-categories-toggle")
	check(true, false)
	app.Press("id:sidebar-tools-toggle")
	check(true, true)
}
