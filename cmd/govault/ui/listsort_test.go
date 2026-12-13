package ui

import (
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// startVaultDesktopApp starts the unlocked vault on a desktop
// environment, which popup menus need (they refuse on other OSes).
func startVaultDesktopApp(t *testing.T, svc *mockVaultService) (*nsgotest.App, *AppModel) {
	t.Helper()
	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 900))
	return app, model
}

func ids(items []state.CipherSummary) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.ID)
	}
	return out
}

func TestSortItems(t *testing.T) {
	at := func(day int) *time.Time {
		d := time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC)
		return &d
	}
	// The default order is what search returns, kept as is.
	items := func() []state.CipherSummary {
		return []state.CipherSummary{
			{ID: "a", Name: "alpha", RevisionDate: at(2)},
			{ID: "b", Name: "Bravo", RevisionDate: at(9)},
			{ID: "c", Name: "charlie", RevisionDate: at(2)},
			{ID: "d", Name: "Delta"},
		}
	}
	for s, want := range map[ListSort][]string{
		SortDefault:        {"a", "b", "c", "d"},
		SortNameDesc:       {"d", "c", "b", "a"},
		SortModifiedNewest: {"b", "a", "c", "d"},
		SortModifiedOldest: {"d", "a", "c", "b"},
	} {
		if got := ids(SortItems(items(), s)); !slices.Equal(got, want) {
			t.Errorf("%q: %v, want %v", s, got, want)
		}
	}
}

// The chosen order applies to the list at once and is remembered.
func TestListSortIsRememberedAndApplied(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	var before, after []string
	app.Post(func() {
		before = ids(m.FilteredItems.Items())
		m.SetListSort(SortNameDesc)
		after = ids(m.FilteredItems.Items())
	})
	app.Settle()
	if m.Prefs.Get().ListSort != SortNameDesc {
		t.Fatalf("pref = %q", m.Prefs.Get().ListSort)
	}
	if len(after) < 2 || slices.Equal(before, after) {
		t.Fatalf("list order %v did not change from %v", after, before)
	}
}

// The sort icon button opens a radio menu of the four orders, with the
// one in effect checked, and choosing one reorders the list.
func TestSortMenuChoosesOrder(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m := startVaultDesktopApp(t, svc)

	before := ids(m.FilteredItems.Items())
	app.Press("id:vault-sort")
	app.Settle()

	wantLabels := []string{"Name A–Z", "Name Z–A", "Modified, newest first", "Modified, oldest first"}
	if len(app.PopupMenu) != len(wantLabels) {
		t.Fatalf("sort menu has %d items, want %v: %v", len(app.PopupMenu), wantLabels, app.PopupMenu)
	}
	for i, item := range app.PopupMenu {
		if item.Label != wantLabels[i] || !item.Radio || item.Checked != (i == 0) {
			t.Errorf("sort menu[%d] = label %q radio %v checked %v, want %q checked=%v",
				i, item.Label, item.Radio, item.Checked, wantLabels[i], i == 0)
		}
	}

	app.ChoosePopup("Name Z–A")
	app.Settle()
	if got := m.Prefs.Get().ListSort; got != SortNameDesc {
		t.Fatalf("pref = %q, want %q", got, SortNameDesc)
	}
	slices.Reverse(before)
	if after := ids(m.FilteredItems.Items()); !slices.Equal(after, before) {
		t.Fatalf("list order after choosing Name Z–A = %v, want reversed %v", after, before)
	}

	app.Press("id:vault-sort")
	if len(app.PopupMenu) != len(wantLabels) || app.PopupMenu[0].Checked || !app.PopupMenu[1].Checked {
		t.Fatalf("sort menu after choosing Name Z–A = %v, want only Name Z–A checked", app.PopupMenu)
	}
	app.ClosePopup()
}

// Cmd+F reaches the search field from other routes, where the list
// pane and its search are not mounted yet, and the global shortcut
// focuses it on the vault route without leaving another route. The
// search and sort live in the list pane, so neither shows there.
func TestSearchFocusFromOtherRoutes(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m := startVaultDesktopApp(t, svc)

	app.Post(func() { m.Route.Set(RouteSettings) })
	app.Settle()
	if app.Exists("id:vault-search") || app.Exists("id:vault-sort") {
		t.Fatal("search and sort shown outside the vault route")
	}

	app.Key("mod+f")
	app.Settle()
	if m.Route.Get() != RouteVault {
		t.Fatalf("route = %v, want vault after Cmd+F", m.Route.Get())
	}
	if !app.Find("id:vault-search").Focused {
		t.Fatal("search not focused after Cmd+F from Settings")
	}

	// The global shortcut only focuses the search on the vault route:
	// off it, activation shows the window without moving the user.
	app.Post(func() { m.Route.Set(RouteGenerator) })
	app.Settle()
	app.Post(m.FocusShortcutTarget)
	app.Settle()
	if m.Route.Get() != RouteGenerator || app.Exists("id:vault-search") {
		t.Fatalf("route = %v, want Generator kept after the global shortcut", m.Route.Get())
	}

	app.Post(func() { m.Route.Set(RouteVault) })
	app.Settle()
	app.Post(m.FocusShortcutTarget)
	app.Settle()
	if !app.Find("id:vault-search").Focused {
		t.Fatal("search not focused after the global shortcut on the vault route")
	}
}
