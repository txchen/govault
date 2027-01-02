package ui

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestSearchEscapeAndListFocus(t *testing.T) {
	app, m, _ := selectionApp(t)
	const search = "id:vault-search"
	app.Key("mod+f")
	app.Type(search, "Alpha")
	for _, key := range []string{"escape", "down", "enter"} {
		// Escape cancels composition, so start each key with fresh preedit text.
		app.Compose(search, "あ")
		app.Key(key)
		if !m.SearchRef.HoldsFocus() || m.SearchQuery.Get() != "Alpha" || m.SelectedID.Get() != "" {
			t.Fatalf("%s interrupted composition", key)
		}
	}
	app.Compose(search, "")
	app.Key("escape")
	if m.SearchQuery.Get() != "" || !m.SearchRef.HoldsFocus() {
		t.Fatal("first Escape did not leave an empty focused search")
	}
	app.Key("escape")
	if !m.listRef.HoldsFocus() || !app.Find("id:vault-item-list").Focused {
		t.Fatal("second Escape did not focus listbox")
	}
	for _, key := range []string{"down", "enter", "click"} {
		app.Key("mod+f")
		app.Type(search, "Alpha")
		if key == "click" {
			app.Press(row("Alpha"))
		} else {
			app.Key(key)
		}
		if !m.listRef.HoldsFocus() || m.SelectedID.Get() != "c-alpha" || m.SearchQuery.Get() != "Alpha" {
			t.Fatalf("%s did not transfer selection and focus", key)
		}
		app.Key("escape")
		if m.SearchQuery.Get() != "" || !m.listRef.HoldsFocus() {
			t.Fatal("list Escape did not clear search")
		}
		if key != "enter" {
			app.Key("down")
			if m.SelectedID.Get() == "c-alpha" {
				t.Fatal("list did not take arrow keys")
			}
		}
	}
	app.Key("mod+f")
	app.Type(search, "no such result")
	app.Key("enter")
	app.Key("down")
	if !m.SearchRef.HoldsFocus() {
		t.Fatal("left search with no results")
	}
}

func TestNewDraftRemountsEditor(t *testing.T) {
	app, m, _ := selectionApp(t)
	app.Press(row("Alpha"))
	app.Key("mod+e")
	app.Press("id:editor-toggle-pw")
	if app.Find("id:editor-password").Input.Masked || m.EditDirty.Get() {
		t.Fatal("expected a clean login with its password revealed")
	}

	app.Key("mod+n")
	app.Find("id:editor-type")
	name := app.Find("id:editor-name")
	if !name.Focused || !app.Find("id:editor-password").Input.Masked {
		t.Fatal("new draft did not reset password visibility and focus the name")
	}
	app.Type("id:editor-name", "New login")
	if field := app.Find("id:editor-name"); field.ID != name.ID || field.Text != "New login" {
		t.Fatal("typing replaced the name input or lost its text")
	}
}

func TestEditorEscapePriorityAndFocus(t *testing.T) {
	app, m, _ := selectionApp(t)
	app.Press(row("Alpha"))
	app.Key("mod+e")
	if !app.Find("id:editor-name").Focused {
		t.Fatal("name not focused")
	}
	app.Key("mod+f")
	app.Type("id:vault-search", "Bravo")
	app.Key("down")
	app.Key("enter")
	app.Key("escape")
	if !m.SearchRef.HoldsFocus() || !m.EditMode.Get() || m.SearchQuery.Get() != "" {
		t.Fatal("search lost priority over editor")
	}
	app.Key("escape")
	if !m.listRef.HoldsFocus() || !m.EditMode.Get() {
		t.Fatal("empty search cancelled edit")
	}
	app.Post(func() {
		m.SetSearchQuery("Alpha")
		m.EditBusy.Set(true)
	})
	app.Settle()
	app.Key("escape")
	if !m.EditMode.Get() || m.SearchQuery.Get() != "Alpha" {
		t.Fatal("Escape cancelled a save or cleared search while saving")
	}
	app.Post(func() {
		m.EditBusy.Set(false)
		m.SetSearchQuery("")
	})
	app.Settle()
	app.Focus("id:editor-name")
	app.Key("escape")
	if m.EditMode.Get() || !m.listRef.HoldsFocus() {
		t.Fatal("cancel did not restore list focus")
	}
	app.Key("mod+e")
	app.Press(row("Charlie"))
	if m.EditDraft.Get() != nil || m.EditMode.Get() || m.SelectedID.Get() != "c-charlie" {
		t.Fatal("clean draft survived item switch")
	}
	app.Key("mod+n")
	app.Press("id:editor-type")
	app.Find("id:editor-type-1")
	app.Key("escape")
	if app.Exists("id:editor-type-1") || !m.EditMode.Get() {
		t.Fatal("Escape did not dismiss only the select")
	}
	app.Press("id:editor-add-uri")
	if !app.Find("id:editor-uri-1").Focused {
		t.Fatal("new URI not focused")
	}
	app.Press("id:editor-add-field")
	if !app.Find("id:editor-field-0-name").Focused {
		t.Fatal("new field name not focused")
	}
}

func TestDeleteSkipsFilteredSelection(t *testing.T) {
	app, m, _ := selectionApp(t)
	app.Press(row("Alpha"))
	app.Key("mod+e")
	app.Key("mod+f")
	app.Type("id:vault-search", "Bravo")
	app.Press("id:editor-cancel")
	if m.ListSelection.Len() != 0 || !m.listRef.HoldsFocus() {
		t.Fatal("filtered selection survived cancel")
	}
	for _, key := range []string{"delete", "backspace"} {
		app.Post(func() { m.ListSelection.Set("c-alpha") })
		app.Settle()
		app.Key(key)
		if m.BulkDialog.Get() != nil || m.ListSelection.Len() != 0 {
			t.Fatalf("%s targeted a hidden row", key)
		}
	}
}

func TestDetailSelectionTakesCopy(t *testing.T) {
	for _, os := range []core.OS{core.OSMacOS, core.OSWindows, core.OSLinux} {
		t.Run(fmt.Sprint(os), func(t *testing.T) {
			app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
				m := NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
				m.RefreshVaultData()
				m.SelectCipher(cx, "c-github")
				return MainWindowView(cx, m)
			}, nsgotest.Size(1100, 900), nsgotest.Environment(core.Environment{OS: os, Idiom: core.IdiomDesktop}))
			app.SelectTextRange("id:detail-content", "id:detail-username", 0, "id:detail-username", 5)
			app.Key("mod+c")
			if app.Clipboard != "alice" || app.ClipboardSensitive {
				t.Fatal("Copy did not use selected text")
			}
			app.Key("escape")
			app.Key("mod+c")
			if app.Clipboard != "gh-secret-password" || !app.ClipboardSensitive {
				t.Fatal("password shortcut not restored")
			}
		})
	}
}

func TestInvalidDialogEnter(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{LocalUnlock: &localUnlockTestService{mockVaultService: svc}})
	for _, tc := range []struct {
		id      string
		open    func()
		invalid func() bool
	}{
		{"reprompt-dialog", m.StartExport, func() bool { return m.Reprompt.Get().Open && m.RepromptError.Get() != "" }},
		{"backup-dialog", func() { m.openBackupDialog(BackupExport) }, func() bool { return m.BackupDialog.Get() == BackupExport && m.BackupError.Get() != "" }},
		{"folder-dialog", m.OpenNewFolderModal, func() bool { return m.FolderDialog.Get().Open && m.FolderError.Get() != "" }},
		{"local-unlock-dialog", func() { m.openLocalUnlockSetup(false) }, func() bool { s := m.localUnlock.setup.Get(); return s != nil && s.errorText.Get() != "" }},
	} {
		app.Post(tc.open)
		app.Settle()
		app.Key("enter")
		app.Key("enter")
		if !app.Exists("id:"+tc.id) || !tc.invalid() {
			t.Fatalf("%s dismissed or no validation error", tc.id)
		}
		app.Key("escape")
		app.Advance(time.Second)
		if app.Exists("id:"+tc.id) || tc.invalid() {
			t.Fatalf("%s did not dismiss on Escape", tc.id)
		}
	}
}

func TestCancelledVerificationCannotCompleteNewPrompt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
		gate := make(chan struct{})
		m.Hooks.VerifyMasterPassword = func(string, []byte) error { <-gate; return nil }
		app.Post(m.StartExport)
		app.Settle()
		app.Type("id:reprompt-password", "test")
		app.Key("enter")
		if !m.RepromptBusy.Get() {
			t.Fatal("verification not pending")
		}
		app.Key("escape")
		if m.Reprompt.Get().Open || m.RepromptBusy.Get() {
			t.Fatal("Escape did not revoke prompt")
		}
		app.Post(m.StartExport)
		app.Settle()
		close(gate)
		synctest.Wait()
		app.Settle()
		if !m.Reprompt.Get().Open || m.RepromptBusy.Get() || m.BackupDialog.Get() != BackupNone {
			t.Fatal("cancelled verification changed the new prompt")
		}
	})
}

func TestNativePromptWindowLifetime(t *testing.T) {
	var m *AppModel
	app := nsgotest.StartApp(t, func(cx *core.Scope) {
		m = NewAppModel(cx, newMockVaultService(state.StatusUnlocked), PlatformHooks{})
		desktop.SetShutdownMode(cx, desktop.ShutdownOnExplicit)
	}, nsgotest.Environment(core.Environment{OS: core.OSMacOS, Idiom: core.IdiomDesktop}))
	open := func() *desktop.Window {
		return desktop.OpenWindow(m.Scope, desktop.WindowOptions{}, func(cx *core.Scope) core.Node {
			return MainWindowView(cx, m)
		})
	}
	app.Post(func() {
		w := open()
		endApp := m.beginNativePrompt(m.Scope)
		late := m.beginNativePrompt(m.windowScope)
		w.Close()
		if m.CanOpenSettings() {
			t.Error("closing a window released the app prompt")
		}
		endApp()
		if !m.CanOpenSettings() {
			t.Error("closed window left a pending prompt")
		}
		open()
		end := m.beginNativePrompt(m.windowScope)
		late()
		if m.CanOpenSettings() {
			t.Error("old reply released the reopened window's prompt")
		}
		end()
		end()
		if !m.CanOpenSettings() {
			t.Error("prompt not released")
		}
	})
	app.Settle()
}

func TestFilePanelsBlockSettings(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, cx := startSecurityApp(t, svc, PlatformHooks{})
	for _, panel := range []struct {
		name string
		open func()
	}{
		{"import", func() { m.StartImport(cx) }},
		{"attach", func() { m.AttachFile(cx, svc.ciphers["c-github"]) }},
		{"save", func() { m.choosePrivateFile(m.LockGeneration(), "file.txt", nil, "", nil) }},
	} {
		app.Post(func() {
			panel.open()
			m.OpenSettings()
			if m.CanOpenSettings() || m.Route.Get() != RouteVault {
				t.Errorf("%s panel did not block Settings", panel.name)
			}
		})
		app.Settle() // The headless file picker cancels by default.
		if !m.CanOpenSettings() {
			t.Errorf("Settings still blocked after cancelling %s", panel.name)
		}
	}
}

func TestCancelledBiometricReprompt(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	app, m, cx := startSecurityApp(t, svc, PlatformHooks{})
	app.BiometricAnswer = core.BiometricSuccess
	app.Post(func() {
		m.SelectCipher(cx, "c-github")
		m.BiometricKind.Set(core.BiometricFingerprint)
		m.UpdatePrefs(func(p UserPrefs) UserPrefs { p.BiometricEnabled = true; return p })
	})
	app.Settle()
	app.Post(func() {
		m.StartEditCipher(cx)
		m.CloseReprompt()
	})
	app.Settle()
	if len(app.AuthenticationRequests) != 1 || m.EditMode.Get() || m.Reprompt.Get().Open || m.pendingBiometric != nil {
		t.Fatal("cancelled biometric reprompt was not invalidated")
	}

	app.Post(func() {
		m.StartEditCipher(cx)
		m.OpenSettings()
		if m.CanOpenSettings() || m.Route.Get() != RouteVault {
			t.Error("Settings bypassed a biometric reprompt")
		}
		m.Route.Set(RouteGenerator)
	})
	app.Settle()
	if len(app.AuthenticationRequests) != 2 || m.EditMode.Get() || m.Reprompt.Get().Open || !m.CanOpenSettings() {
		t.Fatal("leaving the vault did not revoke the pending biometric edit")
	}
}

func TestNarrowScopeAndHistoryReveal(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	for i := range 80 {
		id := fmt.Sprintf("entry-%02d", i)
		svc.ciphers[id] = &state.Cipher{ID: id, Type: api.CipherTypeLogin, Name: id}
		svc.order = append(svc.order, id)
	}
	app, m, cx := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() {
		m.ListW.Set(MinListWidth)
		m.SetSidebarFilter(state.SearchFilter{Category: state.FilterFavorites})
	})
	app.Type("id:vault-search", "entry")
	for _, id := range []string{"search-scope-all", "search-scope-section"} {
		if app.Find("id:"+id).Bounds().Size.Width > 32 {
			t.Fatal("scope button did not compact")
		}
		app.Press("id:" + id)
		if !m.SearchRef.HoldsFocus() {
			t.Fatal("scope change did not restore search focus")
		}
	}
	app.Key("escape")
	app.Post(func() {
		m.SetSidebarFilter(state.SearchFilter{Category: state.FilterAll})
		m.SelectCipher(cx, "entry-79")
	})
	app.Settle()
	app.Post(func() { m.SelectCipher(cx, "entry-00") })
	app.Settle()
	check := func(id string) {
		t.Helper()
		app.Settle()
		list, item := app.Find("id:vault-item-list").Bounds(), app.Find(row(id)).Bounds()
		if m.SelectedID.Get() != id || item.Origin.Y < list.Origin.Y || item.Origin.Y+item.Size.Height > list.Origin.Y+list.Size.Height {
			t.Fatalf("%s outside viewport: %v in %v", id, item, list)
		}
	}
	app.Post(m.GoBackFromSystem)
	check("entry-79")
	app.Post(m.GoForwardFromSystem)
	check("entry-00")
	app.Post(m.GoBackFromSystem)
	app.Settle()
	app.Post(func() { m.Route.Set(RouteSettings) })
	app.Settle()
	app.Post(m.GoBackFromSystem)
	check("entry-79")
	app.Post(func() { m.SetSidebarFilter(state.SearchFilter{Category: state.FilterFavorites}) })
	app.Settle()
	app.Post(m.GoBackFromSystem)
	check("entry-79")
}

func TestLoginFocusProgression(t *testing.T) {
	app, m, _ := startSecurityApp(t, newMockVaultService(state.StatusLoggedOut), PlatformHooks{})
	for _, id := range []string{"login-server", "login-email", "login-password"} {
		if !app.Find("id:" + id).Focused {
			t.Fatalf("%s not focused", id)
		}
		app.Key("enter")
	}
	if m.LoginError.Get() == "" {
		t.Fatal("password Return did not submit")
	}
}

func TestIdentityDocumentsProtected(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	c := &state.Cipher{ID: "id", Type: api.CipherTypeIdentity, Name: "Me", Reprompt: 1, Identity: &state.Identity{PassportNumber: "P9876543", LicenseNumber: "L5551234"}}
	svc.ciphers[c.ID] = c
	svc.order = append(svc.order, c.ID)
	app, m, cx := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.SelectCipher(cx, c.ID) })
	app.Settle()
	for _, tc := range []struct{ id, value string }{{"id:detail-passportNumber", "P9876543"}, {"id:detail-licenseNumber", "L5551234"}} {
		if app.Exists("text:" + tc.value) {
			t.Fatal("document not masked")
		}
		app.Press(tc.id + "-reveal")
		verifyReprompt(app, m)
		app.Find("text:" + tc.value)
		app.Press(tc.id + "-reveal")
		app.Press(tc.id + "-copy")
		if app.Clipboard == tc.value {
			t.Fatal("unverified copy")
		}
		verifyReprompt(app, m)
		if app.Clipboard != tc.value || !app.ClipboardSensitive {
			t.Fatal("document did not use secret clipboard")
		}
	}
	app.Post(func() { c.HidePassword = true; m.RefreshVaultData() })
	app.Settle()
	for _, id := range []string{"id:detail-passportNumber", "id:detail-licenseNumber"} {
		if app.Find(id).Text != "Hidden by your organization" || app.Exists(id+"-copy") || app.Exists(id+"-reveal") {
			t.Fatalf("hidden document accessible: %s", id)
		}
	}
}
