# Changelog

## 0.11.0 — 2027-01-02

- **Windows SSH agent:** Windows OpenSSH can use GoVault without configuration. If `\\.\pipe\openssh-ssh-agent` is busy, GoVault falls back to a pipe scoped to your logon session. Both pipes use exclusive creation and a protected DACL that grants access to your logon SID and explicitly denies NETWORK access. Connection limits and idle timeouts bound resource use (#56, thanks @Yumeo0).
- **Reorder custom fields** in the item editor. Drag a field by its grip, follow the insertion marker and press Escape to cancel. Or focus the grip and use ArrowUp or ArrowDown to keep the moved field focused and in view. Hidden fields are masked in place without interrupting IME composition. Encrypted saves and sync preserve field order in both V1 and V2 vaults (#53, thanks @Honguan).
- **Settings** is pinned above Account and Sync in the sidebar. On macOS, choose **GoVault → Settings…** (⌘,) to bring the window back and open Settings. The shortcut respects vault locks, active prompts and imports (#57, thanks @pucicu).

## 0.10.3 — 2027-01-01

- Downloaded updates now install when you quit from the tray or close the last window to exit. Tray Quit uses `RequestQuit()`. To install immediately, choose **Restart to update** in the tray or Settings (#51).
- On Linux, Settings no longer reports clipboard concealment as active. GoVault still requests concealment and clears copied secrets on schedule, but clipboard managers may retain them (#58).
- Upgraded to NSGo v0.8.0 for stronger updater security, performance improvements and pure-Go DMG creation.

## 0.10.2 — 2027-01-01

- **Bitwarden V2 account encryption**: full support for new Bitwarden Cloud and Vaultwarden 1.38.0+ accounts, including COSE user keys, Type 7 XAES-256-GCM and reading and writing V2 CBOR cipher blobs. V1 accounts and RSA organizations remain fully compatible.
- If sign-in fails after the server accepts your 2FA code, GoVault now reports which step failed instead of asking you to reuse the code (#50).

## 0.10.1 — 2026-12-20

- Collapse **Categories** and **Tools** independently in the sidebar. Both start expanded, and GoVault remembers your choices between launches.
- Refreshed the README and screenshots for v0.10.0.

## 0.10.0 — 2026-12-20

- **Team vaults**: manage organization collections from the **Collections** button in the item header or the context submenu for one or more selected items (#30, inspired by @philippdormann’s #46).
- Choose the owner and writable collections when creating any of the eight item types. Dragging onto a collection only adds editable items from the same organization. The new controls are available in all 10 locales.
- Moving a personal item to an organization is irreversible. GoVault asks for confirmation, prompts again for the master password when required, and blocks transfers of items without an item key if any data or attachments would be lost.

## 0.9.12 — 2026-12-20

- Press Escape to dismiss a dropdown, clear search or return from an empty search to the list. Down or Enter selects the first result. These shortcuts leave IME composition alone.
- Delete acts only on visible items, Copy prefers selected text, and Back and Forward scroll the selection into view. Fixed dialog validation and focus in the editor and sign-in screen. Identity items now mask passport and driver's license numbers.
- NSGo v0.7.0 brings native save dialogs (`ChooseSaveDestination`) to macOS, Windows and Linux. Copied secrets expire automatically and stay out of Windows clipboard history (Win+V) and cloud sync. Linux asks managers such as KDE Klipper not to save them. macOS keeps the concealed, host-only pasteboard.
- Restricted access to encrypted vault cache snapshots with Windows DACLs. Split large UI and state files, consolidated 2FA, snapshot and UUID helpers, cleared all NSGo localization warnings and refreshed the docs.

## 0.9.11 — 2026-12-20

- Manage Bank Account, Driver's License and Passport items (Bitwarden types 6, 7 and 8) in the desktop app and `gv` CLI. All three round-trip through JSON backups (#34, #44).
- Spot expired cards in the item list and see a weak-password hint in login details (#43).

## 0.9.10 — 2026-12-20

- Find vault search above the item list, next to a new sort menu button. Keyboard navigation, accessibility labels and the layout in narrow panes are improved (#41, #36).
- Drag one item or a selection onto a sidebar folder to move it. Cancelling a drag leaves items in place, and touch scrolling no longer starts a drag (#42, #37).

## 0.9.9 — 2026-12-20

- Set match detection separately for each URI in the login editor (#48, #47).
- Review Bitwarden CSV imports in the desktop app. Strict CSV validation catches malformed input, and imports only create new items, never overwriting existing ones (#38, #39, #31).

## 0.9.8 — 2026-12-20

- Upgrade to NSGo v0.7.0. Its built-in signed updater replaces Sparkle and WinSparkle. GoVault 0.9.7 can still update automatically through the existing appcasts.
- Keep Lock available in dialogs. Save works in the vault editor and its password and username generators, but no longer saves a draft behind an unrelated dialog.
- Update the Linux AppStream metadata test to expect the MITNC-1.0 license.

## 0.9.7 — 2026-12-09

- Add localized hover tooltips and stateful accessibility labels to the item header favorite, archive/unarchive, and clone icon buttons across all 10 locales (#29).

## 0.9.6 — 2026-12-07

- Automatically prompt for biometric unlock when the SSH agent opens or raises a locked vault with Prompt automatically enabled, while keeping Master Password / App Password fallback available if biometrics are cancelled or fail (#28).

## 0.9.5 — 2026-12-05

- Upgrade the desktop UI to NSGo v0.5.0. Icons and vault panes retain their widths, and the password generator’s scroll area can shrink when space is limited.
