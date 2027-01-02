package main

import (
	"slices"

	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/txchen/govault/cmd/govault/locales"
)

// Rebuild the menu when the language, available actions or accounts change.
func (s *DesktopShell) installApplicationMenu(goos string, checkUpdates func()) {
	app := s.scope
	app.Effect(func() {
		msgs := locales.For(app)
		var settings func()
		if goos == "darwin" && s.model.CanOpenSettings() {
			settings = s.openSettings
		}
		menu := applicationMenu(msgs, goos, checkUpdates, settings)
		if items := s.accountMenu(); len(items) > 0 {
			at := len(menu)
			if goos == "darwin" {
				at-- // before the Window menu
			}
			menu = slices.Insert(menu, at, desktop.MenuItem{Label: msgs.Account(), Items: items})
		}
		desktop.SetApplicationMenu(app, menu)
	})
}

func (s *DesktopShell) openSettings() {
	// A selection may arrive after the menu was built. Don't reveal a
	// locked vault, and restore the window before asking about a draft.
	if !s.model.CanOpenSettings() {
		return
	}
	s.OpenMainWindow()
	s.model.OpenSettings()
}

// applicationMenu is the menu bar for goos, in the language of msgs. Check for Updates does not depend
// on the vault, so it works while logged out or locked and without the
// tray icon.
//
// On macOS it keeps the standard app, Edit and Window menus and their
// system shortcuts. The edit roles have no handlers of their own, so they go
// down the responder chain exactly as NSGo's default menu does. Elsewhere the
// window draws the menu bar itself; it stays hidden until Alt (see
// OpenMainWindow), so it only offers the app items.
func applicationMenu(msgs locales.Messages, goos string, checkUpdates, settings func()) []desktop.MenuItem {
	update := desktop.MenuItem{Label: msgs.CheckForUpdatesMenu(), OnSelect: checkUpdates}
	if goos != "darwin" {
		return []desktop.MenuItem{{Label: "GoVault", Items: []desktop.MenuItem{
			update,
			{Separator: true},
			{Role: desktop.MenuQuit},
		}}}
	}
	return []desktop.MenuItem{
		{Label: "GoVault", Items: []desktop.MenuItem{
			{Role: desktop.MenuAbout},
			{Separator: true},
			{Label: msgs.SettingsMenu(), Shortcut: "mod+,", Disabled: settings == nil, OnSelect: settings},
			{Separator: true},
			update,
			{Separator: true},
			{Role: desktop.MenuHide},
			{Role: desktop.MenuHideOthers},
			{Role: desktop.MenuShowAll},
			{Separator: true},
			{Role: desktop.MenuQuit},
		}},
		{Label: msgs.EditMenu(), Items: []desktop.MenuItem{
			{Role: desktop.MenuUndo},
			{Role: desktop.MenuRedo},
			{Separator: true},
			{Role: desktop.MenuCut},
			{Role: desktop.MenuCopy},
			{Role: desktop.MenuPaste},
			{Role: desktop.MenuSelectAll},
		}},
		{Label: msgs.WindowMenu(), Role: desktop.MenuWindowMenu, Items: []desktop.MenuItem{
			{Role: desktop.MenuMinimize},
			{Role: desktop.MenuZoom},
			{Separator: true},
			{Role: desktop.MenuClose},
		}},
	}
}
