package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/i18n"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/demo"
	"github.com/txchen/govault/cmd/govault/locales"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func roles(items []desktop.MenuItem) map[desktop.MenuRole]bool {
	out := map[desktop.MenuRole]bool{}
	for _, it := range items {
		out[it.Role] = true
		for r := range roles(it.Items) {
			out[r] = true
		}
	}
	return out
}

func TestApplicationMenuKeepsStandardRoles(t *testing.T) {
	mac := roles(applicationMenu(locales.In("en"), "darwin", func() {}, nil))
	for _, r := range []desktop.MenuRole{
		desktop.MenuAbout, desktop.MenuHide, desktop.MenuHideOthers, desktop.MenuShowAll, desktop.MenuQuit,
		desktop.MenuUndo, desktop.MenuRedo, desktop.MenuCut, desktop.MenuCopy, desktop.MenuPaste, desktop.MenuSelectAll,
		desktop.MenuWindowMenu, desktop.MenuMinimize, desktop.MenuZoom, desktop.MenuClose,
	} {
		if !mac[r] {
			t.Errorf("macOS menu lacks role %v", r)
		}
	}
	for _, goos := range []string{"linux", "windows"} {
		menu := applicationMenu(locales.In("en"), goos, func() {}, func() {})
		if len(menu) != 1 || len(menu[0].Items) != 3 || roles(menu)[desktop.MenuCopy] {
			t.Fatalf("%s menu = %+v, want only the app items", goos, menu)
		}
	}
}

func TestCheckForUpdatesWhileLoggedOutAndShortcutsKept(t *testing.T) {
	for _, status := range []state.LockStatus{state.StatusLoggedOut, state.StatusUnlocked} {
		checks, copies, closings := 0, 0, 0
		var model *govaultui.AppModel
		app := nsgotest.StartApp(t, func(cx *core.Scope) {
			model = govaultui.NewAppModel(cx, demo.NewService(status), govaultui.PlatformHooks{
				PrefsKey:   "govault.menu-test",
				CopySecret: func(string, time.Duration) (bool, error) { copies++; return true, nil },
			})
			shell := &DesktopShell{scope: cx, model: model}
			shell.installApplicationMenu("darwin", func() { checks++ })
			cx.SetMainView(func(cx *core.Scope) core.Node {
				model.MainWinVisible.Set(true)
				model.RefreshVaultData()
				desktop.CurrentWindow(cx).OnClosing(cx, func(*desktop.WindowClosing) { closings++ })
				return govaultui.MainWindowView(cx, model)
			})
		}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}), nsgotest.Size(1100, 720))

		app.ChooseMenu("GoVault", locales.In("en").CheckForUpdatesMenu())
		if checks != 1 {
			t.Fatalf("status %v: Check for Updates ran %d times", status, checks)
		}
		if status != state.StatusUnlocked {
			continue
		}
		app.Post(func() { model.SelectCipher(model.Scope, "c-netflix") })
		app.WaitFor("id:detail-view", 2*time.Second)
		app.Key("mod+c")
		if copies != 1 {
			t.Fatalf("mod+c copied %d times with the app menu installed", copies)
		}
		app.Key("mod+w")
		if closings != 1 {
			t.Fatalf("mod+w ran %d close handlers", closings)
		}
	}
}

func startSettingsMenu(t *testing.T, os core.OS, status state.LockStatus) (*nsgotest.App, *DesktopShell) {
	t.Helper()
	shell := &DesktopShell{}
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		shell.scope = cx
		shell.model = govaultui.NewAppModel(cx, demo.NewService(status), govaultui.PlatformHooks{})
		desktop.SetShutdownMode(cx, desktop.ShutdownOnExplicit)
		goos := string(os)
		if os == core.OSMacOS {
			goos = "darwin"
		}
		shell.installApplicationMenu(goos, func() {})
		shell.OpenMainWindow()
	}, nsgotest.Environment(core.Environment{
		OS: os, Idiom: core.IdiomDesktop, Lifecycle: core.LifecycleActive, Locale: "en-US",
	}), nsgotest.Size(1100, 720), nsgotest.PendingAlerts())
	app.Settle()
	return app, shell
}

func TestSettingsApplicationMenu(t *testing.T) {
	app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusLoggedOut)
	items := app.Menu[0].Items
	if app.Menu[0].Label != "GoVault" || len(items) != 11 ||
		items[0].Role != desktop.MenuAbout || !items[1].Separator ||
		items[2].Label != "Settings…" || items[2].Shortcut != "mod+," || !items[3].Separator ||
		items[4].Label != "Check for Updates…" || !items[5].Separator ||
		items[6].Role != desktop.MenuHide || items[7].Role != desktop.MenuHideOthers ||
		items[8].Role != desktop.MenuShowAll || !items[9].Separator || items[10].Role != desktop.MenuQuit {
		t.Fatalf("unexpected GoVault menu: %+v", items)
	}
	for _, st := range []state.LockStatus{state.StatusLoggedOut, state.StatusLocked, state.StatusUnlocked, state.StatusLocked, state.StatusUnlocked} {
		app.Post(func() { shell.model.LockState.Set(st) })
		app.Settle()
		if app.Menu[0].Items[2].Disabled != (st != state.StatusUnlocked) {
			t.Fatalf("wrong Settings availability for %v", st)
		}
		if st != state.StatusUnlocked {
			app.Key("mod+,")
			if shell.model.Route.Get() != govaultui.RouteVault {
				t.Fatalf("shortcut navigated while %v", st)
			}
		}
	}
}

func TestSettingsShortcutAndSidebarGuardDraft(t *testing.T) {
	app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
	m := shell.model
	app.Post(func() {
		m.StartCreateCipher(shell.windowScope)
		m.MutateDraft(func(d *govaultui.EditDraft) { d.Name = "unsaved" })
	})
	app.Settle()
	// Count menu dispatches as well as prompts: a window-local shortcut
	// shadowing the menu would produce an alert but no focus request.
	before := len(app.Window)
	app.Key("mod+,")
	focus := 0
	for _, cmd := range app.Window[before:] {
		if cmd.Action == nsgotest.WindowOrderFront {
			focus++
		}
	}
	if focus != 1 || len(app.Alerts()) != 1 || app.Alerts()[0].Title != locales.In("en").DiscardChangesTitle() {
		t.Fatalf("one shortcut: focus requests=%d, alerts=%v", focus, app.Alerts())
	}
	app.Answer(0) // Keep Editing
	if !m.EditDirty.Get() || m.EditDraft.Get().Name != "unsaved" || m.Route.Get() != govaultui.RouteVault {
		t.Fatal("Keep Editing left the draft")
	}
	app.Post(func() { m.EditBusy.Set(true) })
	app.Settle()
	app.Key("mod+,")
	app.Press("id:sidebar-settings")
	if !app.Menu[0].Items[2].Disabled || len(app.Alerts()) != 0 || !m.EditDirty.Get() || m.Route.Get() != govaultui.RouteVault {
		t.Fatal("Settings interrupted a save")
	}
	app.Post(func() { m.EditBusy.Set(false) })
	app.Settle()
	app.Press("id:sidebar-settings")
	app.Answer(1) // Discard
	if m.EditDraft.Get() != nil || m.EditMode.Get() || m.Route.Get() != govaultui.RouteSettings {
		t.Fatal("Discard did not leave the editor for Settings")
	}
}

func TestSettingsDiscardExpiresOnLock(t *testing.T) {
	for _, unlock := range []bool{false, true} {
		app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
		m := shell.model
		app.Post(func() {
			m.StartCreateCipher(shell.windowScope)
			m.MutateDraft(func(d *govaultui.EditDraft) { d.Name = "unsaved" })
			shell.mainWin.Hide()
		})
		app.Settle()
		app.ChooseMenu("GoVault", "Settings…")
		if !shell.mainWin.Focused() || !m.MainWinVisible.Get() || len(app.Alerts()) != 1 || !app.Menu[0].Items[2].Disabled {
			t.Fatal("expected one discard prompt in the restored window")
		}
		app.Post(m.Lock)
		app.Settle()
		if unlock {
			app.Post(func() { m.LockState.Set(state.StatusUnlocked) })
			app.Settle()
		}
		app.Answer(1)
		if m.Route.Get() != govaultui.RouteVault {
			t.Fatalf("stale discard opened Settings after lock (unlocked again: %v)", unlock)
		}
	}
}

func TestSettingsRespectsModal(t *testing.T) {
	app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
	app.Post(shell.model.OpenNewFolderModal)
	app.Settle()
	app.Key("mod+,")
	if !app.Menu[0].Items[2].Disabled || shell.model.Route.Get() != govaultui.RouteVault || !shell.model.FolderDialog.Get().Open {
		t.Fatal("Settings bypassed the folder dialog")
	}
	app.Key("Escape")
	app.Settle()
	if app.Menu[0].Items[2].Disabled {
		t.Fatal("Settings still disabled after closing the dialog")
	}

	app.Post(func() { shell.model.Logout(shell.windowScope) })
	app.Settle()
	app.Key("mod+,")
	if !app.Menu[0].Items[2].Disabled || shell.model.Route.Get() != govaultui.RouteVault {
		t.Fatal("Settings bypassed the native logout confirmation")
	}
	app.Answer(0)
	app.Key("mod+,")
	if shell.model.Route.Get() != govaultui.RouteSettings {
		t.Fatal("shortcut did not resume after closing the confirmation")
	}
}

func TestSettingsRestoresMainWindow(t *testing.T) {
	for _, from := range []string{"hidden", "minimized", "closed"} {
		t.Run(from, func(t *testing.T) {
			app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
			switch from {
			case "hidden":
				app.Post(shell.mainWin.Hide)
			case "minimized":
				app.SetWindowEnvironment("GoVault", func(env *core.Environment) {
					env.Minimized, env.Lifecycle = true, core.LifecycleBackground
				})
			case "closed":
				app.Post(shell.mainWin.Close)
			}
			app.Settle()
			if shell.model.MainWinVisible.Get() {
				t.Fatal("window still visible")
			}
			before := len(app.Window)
			app.ChooseMenu("GoVault", "Settings…")
			if from == "minimized" {
				// Headless records Focus; AppKit reports the resulting deminiaturization.
				if len(app.Window) <= before || app.Window[before].Action != nsgotest.WindowOrderFront {
					t.Fatal("minimized window was not ordered front")
				}
				app.SetWindowEnvironment("GoVault", func(env *core.Environment) {
					env.Minimized, env.Lifecycle = false, core.LifecycleActive
				})
			}
			if !shell.mainWin.Focused() || !shell.model.MainWinVisible.Get() || shell.model.Route.Get() != govaultui.RouteSettings {
				t.Fatal("Settings did not restore and focus the main window")
			}
		})
	}
}

func TestSettingsWindowShortcut(t *testing.T) {
	for _, os := range []core.OS{core.OSWindows, core.OSLinux} {
		t.Run(string(os), func(t *testing.T) {
			app, shell := startSettingsMenu(t, os, state.StatusUnlocked)
			for _, item := range app.Menu[0].Items {
				if item.Label == "Settings…" || item.Shortcut == "mod+," {
					t.Fatal("non-macOS menu owns Settings")
				}
			}
			m := shell.model
			app.Key("mod+,")
			if m.Route.Get() != govaultui.RouteSettings {
				t.Fatal("window shortcut did not open Settings")
			}
			app.Post(func() {
				m.StartCreateCipher(shell.windowScope)
				m.MutateDraft(func(d *govaultui.EditDraft) { d.Name = "unsaved" })
			})
			app.Settle()
			app.Key("mod+,")
			if len(app.Alerts()) != 1 || m.Route.Get() != govaultui.RouteVault {
				t.Fatal("window shortcut did not guard the draft")
			}
			app.Answer(1)
			if m.EditMode.Get() || m.Route.Get() != govaultui.RouteSettings {
				t.Fatal("Discard did not open Settings")
			}
		})
	}
}

func TestSettingsBlockedDuringImport(t *testing.T) {
	app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
	m := shell.model
	app.Post(func() {
		m.Route.Set(govaultui.RouteImport)
		m.ImportBusy.Set(true)
		m.OpenSettings()
	})
	app.Settle()
	if !app.Menu[0].Items[2].Disabled || m.Route.Get() != govaultui.RouteImport {
		t.Fatal("Settings interrupted an import")
	}
	app.Post(func() { m.ImportBusy.Set(false) })
	app.Settle()
	if app.Menu[0].Items[2].Disabled {
		t.Fatal("Settings still disabled after import")
	}
}

func TestSettingsBlockedByAppAlert(t *testing.T) {
	app, shell := startSettingsMenu(t, core.OSMacOS, state.StatusUnlocked)
	m := shell.model
	app.Post(func() {
		m.StartCreateCipher(shell.windowScope)
		m.MutateDraft(func(d *govaultui.EditDraft) { d.Name = "unsaved" })
		shell.mainWin.Hide()
	})
	app.Settle()
	// A hidden window makes the update's discard alert app-scoped.
	app.Post(m.RestartToUpdate)
	app.Settle()
	app.Key("mod+,")
	app.Post(m.RestartToUpdate)
	app.Settle()
	if !app.Menu[0].Items[2].Disabled || shell.mainWin.Visible() || len(app.Alerts()) != 1 {
		t.Fatal("app alert did not block Settings and a second discard prompt")
	}
	app.Answer(0)
	if app.Menu[0].Items[2].Disabled || !m.EditDirty.Get() {
		t.Fatal("Keep Editing should restore Settings and retain the draft")
	}
}

func TestMenusFollowTheLanguage(t *testing.T) {
	checks := 0
	var shell *DesktopShell
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		model := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{PrefsKey: "govault.menu-language-test"})
		shell = &DesktopShell{scope: cx, model: model}
		shell.installApplicationMenu("darwin", func() { checks++ })
		shell.OpenMainWindow()
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}), nsgotest.Size(1100, 720))

	trayLabels := func() []string {
		var labels []string
		for _, it := range shell.trayMenu() {
			labels = append(labels, it.Label)
		}
		return labels
	}
	english, pseudo := locales.In("en"), locales.In(i18n.PseudoAccents)
	app.ChooseMenu("GoVault", english.CheckForUpdatesMenu())
	if got := trayLabels(); got[0] != english.OpenGoVault() {
		t.Fatalf("tray menu = %q", got)
	}

	app.Post(func() { shell.model.SetLanguage(i18n.PseudoAccents) })
	app.Settle()
	app.ChooseMenu("GoVault", pseudo.SettingsMenu())
	if shell.model.Route.Get() != govaultui.RouteSettings {
		t.Fatal("localized Settings menu did not open Settings")
	}
	app.ChooseMenu("GoVault", pseudo.CheckForUpdatesMenu())
	if checks != 2 {
		t.Fatalf("Check for Updates ran %d times, want once in each language", checks)
	}
	if got := trayLabels(); got[0] != pseudo.OpenGoVault() || got[len(got)-1] != pseudo.QuitGoVault() {
		t.Fatalf("tray menu = %q, want it in the pseudo locale", got)
	}
}

func TestAccountMenuInMenuBarAndTray(t *testing.T) {
	accounts := []govaultui.AccountSnapshotMeta{{AccountID: "acct-1", Email: "alice@example.com"}, {AccountID: "acct-2", Email: "bob@example.com"}}
	var switched []string
	var shell *DesktopShell
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		model := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{
			PrefsKey:     "govault.account-menu-test",
			ListAccounts: func() []govaultui.AccountSnapshotMeta { return accounts },
			SwitchAccount: func(id string) (*govaultui.AccountSnapshotMeta, error) {
				switched = append(switched, id)
				return &accounts[1], nil
			},
			DiscoverSnapshot: func(id string) *govaultui.AccountSnapshotMeta { return &accounts[1] },
		})
		shell = &DesktopShell{scope: cx, model: model}
		shell.installApplicationMenu("darwin", func() {})
		shell.OpenMainWindow()
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}), nsgotest.Size(1100, 720))

	en := locales.In("en")
	app.ChooseMenu(en.Account(), "bob@example.com (bitwarden.com)")
	if len(switched) != 1 || switched[0] != "acct-2" {
		t.Fatalf("Account menu switched to %v", switched)
	}
	var tray []string
	for _, it := range shell.trayMenu() {
		if it.Label == en.Account() {
			for _, sub := range it.Items {
				tray = append(tray, sub.Label)
			}
		}
	}
	if len(tray) != 4 || tray[0] != "alice@example.com (bitwarden.com)" || tray[3] != en.AddAccount() {
		t.Fatalf("tray Account menu = %q", tray)
	}
	if menu := applicationMenu(en, "darwin", func() {}, nil); menu[len(menu)-1].Role != desktop.MenuWindowMenu {
		t.Fatal("the Window menu is no longer last")
	}
}

func TestApplicationMenuTracksUnlockedAccountAndSavedMembership(t *testing.T) {
	accounts := []govaultui.AccountSnapshotMeta{{AccountID: "A", Email: "alice@example.com"}}
	shell := &DesktopShell{}
	testApp := nsgotest.StartApp(t, func(cx *core.Scope) {
		shell.scope = cx
		shell.model = govaultui.NewAppModel(cx, demo.NewService(state.StatusLocked), govaultui.PlatformHooks{
			ListAccounts:  func() []govaultui.AccountSnapshotMeta { return accounts },
			SwitchAccount: func(string) (*govaultui.AccountSnapshotMeta, error) { panic("unexpected selection") },
		})
		shell.model.SyncAccountMetaFromSnapshot()
		shell.installApplicationMenu("darwin", func() {})
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Locale: "en-US"}))
	items := func() []nsgotest.MenuItem {
		for _, item := range testApp.Menu {
			if item.Label == locales.In("en").Account() {
				return item.Items
			}
		}
		t.Fatal("Account menu missing")
		return nil
	}
	testApp.Settle()
	locked := items()[0].Icon
	testApp.Post(func() { shell.model.LockState.Set(state.StatusUnlocked) })
	testApp.Settle()
	if reflect.DeepEqual(locked, items()[0].Icon) {
		t.Fatal("unlock did not update the account icon")
	}
	testApp.Post(func() {
		accounts = append(accounts, govaultui.AccountSnapshotMeta{AccountID: "B", Email: "bob@example.com"})
		shell.model.SyncAccountMetaFromSnapshot()
	})
	testApp.Settle()
	if got := items(); len(got) != 4 || got[1].Label != "bob@example.com (bitwarden.com)" || !got[0].Checked {
		t.Fatalf("menu after saving B: %+v", got)
	}
}

func TestListAccountSnapshotsHandlesGlobDirAndTieBreaks(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault[data]")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	fs := store.NewFileStore(dir)
	for _, snap := range []*store.Snapshot{
		{SchemaVersion: store.CurrentSchemaVersion, AccountID: "acct-b", Email: "same@example.com", ServerURL: "https://b.example.com"},
		{SchemaVersion: store.CurrentSchemaVersion, AccountID: "acct-a", Email: "same@example.com", ServerURL: "https://a.example.com"},
	} {
		if err := fs.SaveSnapshot(snap); err != nil {
			t.Fatal(err)
		}
	}
	stamp := time.Unix(1700000000, 0)
	for _, id := range []string{"acct-a", "acct-b"} {
		if err := os.Chtimes(filepath.Join(dir, "vault_"+id+".enc.json"), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	lister := func() []govaultui.AccountSnapshotMeta { return ListAccountSnapshots(dir) }
	got := lister()
	if len(got) != 2 || got[0].AccountID != "acct-a" || got[1].AccountID != "acct-b" {
		t.Fatalf("ListAccountSnapshots = %+v, want [acct-a, acct-b]", got)
	}
	newest := stamp.Add(time.Hour)
	if err := os.Chtimes(filepath.Join(dir, "vault_acct-b.enc.json"), newest, newest); err != nil {
		t.Fatal(err)
	}
	// The metadata header is valid, but the vault itself cannot be loaded.
	bad := filepath.Join(dir, "vault_broken.enc.json")
	if err := os.WriteFile(bad, []byte(`{"schemaVersion":1,"accountId":"broken","revisionDate":123}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(bad, newest.Add(time.Hour), newest.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := DiscoverAccountSnapshot(dir, "missing"); got == nil || got.AccountID != "acct-b" {
		t.Fatalf("fallback snapshot: %+v", got)
	}
	if err := fs.DeleteSnapshot("acct-a"); err != nil {
		t.Fatal(err)
	}
	got = lister()
	if len(got) != 1 || got[0].AccountID != "acct-b" {
		t.Fatalf("after deleting acct-a, lister = %+v, want [acct-b]", got)
	}
}
