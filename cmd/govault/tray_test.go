package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/nsgo-dev/nsgo/updater"
	updatelocales "github.com/nsgo-dev/nsgo/updater/locales"
	"github.com/txchen/govault/cmd/govault/demo"
	"github.com/txchen/govault/cmd/govault/locales"
	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type updateTestApp struct {
	*nsgotest.App
	shell        DesktopShell
	quitRequests int
}

const updatePage = "https://example.com/releases/1.1"

func startUpdateTest(t *testing.T, os core.OS, tray bool) *updateTestApp {
	t.Helper()
	a := &updateTestApp{}
	a.App = nsgotest.StartApp(t, func(cx *core.Scope) {
		a.shell.scope = cx
		a.shell.model = govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{})
		cx.OnQuitRequest(func(*core.QuitRequest) { a.quitRequests++ })
		a.shell.model.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs {
			p.ShowTrayIcon = tray
			return p
		})
		a.shell.SetTrayVisible(tray)
	}, nsgotest.Environment(core.Environment{OS: os, Idiom: core.IdiomDesktop, Locale: "en-US"}),
		nsgotest.Size(1100, 900), nsgotest.UpdaterState(core.UpdaterState{
			Managed: core.UpdaterSelf, ReadsManifest: true, AutomaticChecks: true, AutomaticDownloads: true,
		}))
	a.Update = func(bool) core.UpdateCheck {
		return core.UpdateCheck{App: "GoVault", Current: "1.0", Version: "1.1", URL: updatePage,
			Download: "https://example.com/govault.dmg", SHA256: strings.Repeat("ab", 32), Size: 3}
	}
	return a
}

func (a *updateTestApp) stage() {
	a.Post(func() { updater.CheckInBackground(a.shell.scope) })
	a.WaitUntil(5*time.Second, a.shell.model.UpdateReady)
}

func (a *updateTestApp) editDraft() {
	a.Post(a.shell.OpenMainWindow)
	a.Settle()
	a.Post(func() {
		a.shell.model.StartCreateCipher(a.shell.windowScope)
		a.shell.model.MutateDraft(func(d *govaultui.EditDraft) { d.Name = "unsaved" })
	})
	a.Settle()
}

func (a *updateTestApp) chooseTray(label string) {
	a.ClickTray("index:0", core.MouseButtonRight)
	a.ChoosePopup(label)
}

func (a *updateTestApp) checkExit(t *testing.T, wantRestarts int) {
	t.Helper()
	a.WaitUntil(2*time.Second, func() bool { return a.Quits > 0 })
	if a.quitRequests != 1 || len(a.Installs) != 1 || a.Restarts != wantRestarts {
		t.Fatalf("quit requests=%d installs=%d restarts=%d, want 1, 1, %d", a.quitRequests, len(a.Installs), a.Restarts, wantRestarts)
	}
}

func TestStagedUpdateActions(t *testing.T) {
	en := locales.In("en")
	t.Run("tray quit", func(t *testing.T) {
		app := startUpdateTest(t, core.OSMacOS, true)
		app.stage()
		app.chooseTray(en.QuitGoVault())
		app.checkExit(t, 0)
	})
	t.Run("tray restart", func(t *testing.T) {
		app := startUpdateTest(t, core.OSMacOS, true)
		app.ClickTray("index:0", core.MouseButtonRight)
		hasItem := func(label string) bool {
			return slices.ContainsFunc(app.PopupMenu, func(item nsgotest.MenuItem) bool { return item.Label == label })
		}
		if hasItem(en.RestartToUpdate()) || !hasItem(en.CheckForUpdatesMenu()) {
			t.Fatal("expected only the regular update check before staging")
		}
		app.ClosePopup()
		app.stage()
		app.chooseTray(en.RestartToUpdate())
		app.checkExit(t, 1)
		if app.shell.mainWin != nil {
			t.Fatal("a clean tray restart opened the vault")
		}
	})
	t.Run("hidden draft", func(t *testing.T) {
		app := startUpdateTest(t, core.OSWindows, true)
		app.editDraft()
		app.stage()
		win, model := app.shell.mainWin, app.shell.model
		app.Post(win.Hide)
		app.Settle()
		if win.Visible() || model.MainWinVisible.Get() {
			t.Fatal("draft window did not hide")
		}
		app.chooseTray(en.RestartToUpdate())
		if !win.Visible() || !model.MainWinVisible.Get() || len(app.Alerts()) != 1 || app.Alerts()[0].Title != en.DiscardChangesTitle() {
			t.Fatal("restart did not reveal the draft and ask before discarding")
		}
		app.Answer(0) // Keep editing.
		if !win.Visible() || !model.EditDirty.Get() || !model.UpdateReady() ||
			len(app.Installs) != 0 || app.quitRequests != 0 || app.Quits != 0 {
			t.Fatal("canceling restart should keep the draft visible and the update ready")
		}
		app.chooseTray(en.RestartToUpdate())
		app.Answer(1) // Discard.
		app.checkExit(t, 1)
	})
	for _, os := range []core.OS{core.OSWindows, core.OSLinux} {
		t.Run("close last window/"+string(os), func(t *testing.T) {
			app := startUpdateTest(t, os, false)
			app.editDraft()
			app.stage()
			if app.CloseWindow() || len(app.Alerts()) != 1 || app.Alerts()[0].Title != en.DiscardChangesTitle() {
				t.Fatal("last window should wait for discard confirmation")
			}
			app.Answer(1)
			app.checkExit(t, 0)
		})
	}
	t.Run("settings restart while installing", func(t *testing.T) {
		app := startUpdateTest(t, core.OSWindows, true)
		app.Post(app.shell.OpenMainWindow)
		app.Post(func() { app.shell.model.Route.Set(govaultui.RouteSettings) })
		app.WaitFor("id:settings-check-updates", time.Second)
		app.stage()
		const restart = "id:settings-restart-to-update"
		app.WaitFor(restart+" >> text:"+en.RestartToUpdate(), time.Second)
		app.InstallPackage = func(string) error {
			// Inspect the committed UI before the headless installer replies.
			app.PostTest(func() {
				if updater.Status(app.shell.scope).Phase != updater.PhaseInstalling {
					t.Fatal("expected installation in progress")
				}
				items := app.shell.trayMenu()
				if !slices.ContainsFunc(items, func(item desktop.MenuItem) bool {
					return item.Label == en.RestartToUpdate() && item.Disabled
				}) {
					t.Fatal("tray restart not disabled while installing")
				}
				if !app.FindMounted(restart).Props.Busy || app.Exists("id:settings-check-updates") {
					t.Fatal("Settings must keep the busy restart action while installing")
				}
			})
			return errors.New("install failed")
		}
		app.Press(restart)
		app.WaitUntil(time.Second, func() bool { return len(app.Alerts()) == 1 })
		app.Answer(1) // Later.
		if len(app.OpenedURLs) != 0 || app.FindMounted(restart).Props.Busy {
			t.Fatal("Later should leave Settings ready to retry without opening the page")
		}
		app.InstallPackage = nil
		app.Press(restart)
		app.WaitUntil(2*time.Second, func() bool { return app.Restarts == 1 })
		if app.quitRequests != 1 || len(app.Installs) != 2 {
			t.Fatal("expected only the successful retry to request a restart")
		}
	})
	t.Run("tray install failed", func(t *testing.T) {
		app := startUpdateTest(t, core.OSMacOS, true)
		app.stage()
		app.InstallPackage = func(string) error { return errors.New("install failed") }
		app.chooseTray(en.RestartToUpdate())
		app.WaitUntil(2*time.Second, func() bool { return len(app.Alerts()) > 0 })
		if app.quitRequests != 0 || app.Quits != 0 || !app.shell.model.UpdateReady() {
			t.Fatal("failed install should leave the app running and the update ready to retry")
		}
		msgs := updatelocales.In("en")
		alert := app.Alerts()[0]
		if alert.Title != msgs.InstallError() || alert.Message != msgs.InstallErrorMessage("GoVault", "1.1") ||
			len(alert.Actions) != 2 || alert.Actions[0].Label != msgs.OpenPage() || alert.Actions[1].Label != msgs.Later() {
			t.Fatalf("unexpected install alert: %+v", alert)
		}
		app.Answer(0)
		if !slices.Equal(app.OpenedURLs, []string{updatePage}) {
			t.Fatalf("opened %v, want %s", app.OpenedURLs, updatePage)
		}
	})
}

func TestMainWindowRestoresHiddenDock(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hide, tray bool
	}{
		{"hidden", true, true}, {"dock enabled", false, true}, {"no tray", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var shell DesktopShell
			var calls int
			app := nsgotest.StartApp(t, func(cx *core.Scope) {
				shell.scope = cx
				shell.model = govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{SetDockVisible: func(on bool) {
					if on {
						t.Error("unexpected Dock promotion")
					}
					calls++
				}})
				shell.model.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs {
					p.HideDockIcon, p.ShowTrayIcon = tc.hide, tc.tray
					return p
				})
				desktop.SetShutdownMode(cx, desktop.ShutdownOnExplicit)
				shell.OpenMainWindow()
			}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
			for _, step := range []struct {
				name string
				run  func()
			}{
				{"hide", func() {
					shell.toggleMainWindow()
					if shell.mainWin.Visible() {
						t.Error("shortcut did not hide the main window")
					}
				}},
				{"focus", shell.OpenMainWindow},
				{"close", func() { shell.mainWin.Close() }},
				{"reopen", shell.OpenMainWindow},
			} {
				calls = 0
				app.Post(step.run)
				app.Settle()
				if (calls > 0) != (tc.hide && tc.tray) {
					t.Errorf("%s: %d hide requests", step.name, calls)
				}
			}
		})
	}
}

// recordedTray is a tray icon kept as NSGo keeps one: the owner running as
// it is added removes it when disposed, and Remove takes it away at once.
type recordedTray struct {
	trays   *trayRecorder
	removed bool
}

func (r *recordedTray) Remove() {
	if !r.removed {
		r.removed = true
		r.trays.shown--
	}
}

type trayRecorder struct{ added, shown int }

func (rec *trayRecorder) add(cx *core.Scope, _ desktop.TrayOptions) trayIcon {
	rec.added++
	rec.shown++
	tr := &recordedTray{trays: rec}
	cx.Cleanup(tr.Remove)
	return tr
}

// TestShowMenuBarIconSwitchAppliesLive turns the Settings switch off and on
// again, as a user does, and checks that the icon goes and comes back at
// once and stays after Settings closes.
func TestShowMenuBarIconSwitchAppliesLive(t *testing.T) {
	rec := &trayRecorder{}
	var shell *DesktopShell
	var dockShown []bool
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		shell = &DesktopShell{scope: cx, newTray: rec.add}
		model := govaultui.NewAppModel(cx, demo.NewService(state.StatusUnlocked), govaultui.PlatformHooks{
			PrefsKey:       "govault.tray-test",
			SetTrayVisible: shell.SetTrayVisible,
			SetDockVisible: func(on bool) { dockShown = append(dockShown, on) },
		})
		shell.model = model
		model.UpdatePrefs(func(p govaultui.UserPrefs) govaultui.UserPrefs { p.HideDockIcon = true; return p })
		shell.SetTrayVisible(model.Prefs.Get().ShowTrayIcon)
		cx.SetMainView(func(cx *core.Scope) core.Node {
			model.MainWinVisible.Set(true)
			model.RefreshVaultData()
			return govaultui.MainWindowView(cx, model)
		})
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop, Locale: "en-US"}), nsgotest.Size(1100, 720))

	if rec.shown != 1 {
		t.Fatalf("icons shown at launch = %d, want 1", rec.shown)
	}
	openSettings := func() {
		app.Post(func() { shell.model.Route.Set(govaultui.RouteSettings) })
		app.WaitFor("id:settings-show-tray", 2*time.Second)
	}
	closeSettings := func() {
		app.Post(func() { shell.model.Route.Set(govaultui.RouteVault) })
		app.WaitForGone("id:settings-view", 2*time.Second)
	}
	for round := 1; round <= 3; round++ {
		openSettings()
		app.Press("id:settings-show-tray")
		if rec.shown != 0 || shell.model.Prefs.Get().ShowTrayIcon {
			t.Fatalf("round %d: switching off left %d icons", round, rec.shown)
		}
		if len(dockShown) == 0 || !dockShown[len(dockShown)-1] || shell.model.Prefs.Get().HideDockIcon {
			t.Fatalf("round %d: the Dock icon did not come back with the menu bar icon off (%v)", round, dockShown)
		}
		app.Press("id:settings-show-tray")
		if rec.shown != 1 || !shell.model.Prefs.Get().ShowTrayIcon {
			t.Fatalf("round %d: switching on shows %d icons", round, rec.shown)
		}
		closeSettings()
		if rec.shown != 1 {
			t.Fatalf("round %d: closing Settings left %d icons, want the icon to stay", round, rec.shown)
		}
	}
	if rec.added != 4 {
		t.Fatalf("icons added = %d, want the launch's and one per round", rec.added)
	}
}
