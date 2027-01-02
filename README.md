<p align="center">
  <img src="cmd/govault/assets/Icon.png" width="96" height="96" alt="GoVault icon">
</p>

<h1 align="center">GoVault</h1>

<p align="center">
  A small, fast, native desktop client for <a href="https://github.com/dani-garcia/vaultwarden">Vaultwarden</a> and Bitwarden-compatible servers.
</p>

<p align="center">
  <a href="https://github.com/txchen/govault/releases/latest"><img src="https://img.shields.io/github/v/release/txchen/govault?label=release" alt="Latest release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/txchen/govault" alt="Go version"></a>
  <img src="https://img.shields.io/badge/CGO-zero-2ea44f" alt="Zero CGO">
  <img src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-0a84ff" alt="macOS, Linux and Windows">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MITNC--1.0-red.svg" alt="License: MITNC-1.0"></a>
  <a href="https://github.com/delip/declauded"><img src="https://raw.githubusercontent.com/delip/declauded/main/declauded.svg" alt="declauded"></a>
</p>

<p align="center">Built with <a href="https://nsgo.dev">NSGo v0.8.0</a>.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/vault-dark.png">
    <img src="docs/screenshots/vault-light.png" width="800" alt="GoVault main window with the sidebar, item list and item details">
  </picture>
</p>

<p align="center"><sub>Light, Dark or System appearance, chosen in Settings: <a href="docs/screenshots/vault-light.png">light</a> and <a href="docs/screenshots/vault-dark.png">dark</a>.</sub></p>

## Why GoVault?
| Metric | GoVault | Bitwarden Desktop 2026.10.4 |
|---|---|---|
| UI stack | Native Go + [NSGo](https://nsgo.dev), zero CGO (AppKit, GTK 4, Win32 with Direct2D) | Electron (Chromium + Node.js) and Angular |
| macOS download | 10.4 MB DMG (0.9.8, Apple silicon) | 350.7 MB DMG (universal) |
| macOS app on disk | 35.9 MB (0.9.8, Apple silicon) | 1,033 MB (universal: x86_64 + arm64) |
| Linux download (x86_64) | 14.5 MB `.deb`, 15.6 MB AppImage (0.9.8) | 163.7 MB `.deb`, 215.8 MB AppImage |
| Processes while idle | 1 (0.2.5) | 4 (main, GPU, network, renderer) |
| Memory, idle with the vault unlocked | 64 MB (0.2.5) | 464 MB in total |
| CPU, idle with the vault unlocked | under 0.1% (0.2.5) | about 3% in total |

<sub>Downloads are GitHub assets (GoVault 0.9.8 includes `gv`). Idle tests used GoVault 0.2.5 on Apple silicon, macOS 27.2. Both apps used the same account and vault (~440 items), idle for at least 30 seconds with no item open. Memory sums physical footprints (`footprint`) across processes. CPU uses seven `top` samples five seconds apart and CPU time over those 30 seconds (GoVault 0.02 s, Bitwarden 0.96 s).</sub>

**Scope.** Create accounts in the web vault. GoVault shows each passkey’s site and creation date and can remove it. Use the Bitwarden browser extension to create passkeys or sign in with them. GoVault has no browser extension integration or Bitwarden Send.

**Free vs. Premium.** GoVault computes TOTP codes (desktop and `gv get totp`) and runs Vault Health locally, even on free bitwarden.com accounts. The official apps reserve these features for Premium. Attachments, Archive, YubiKey and Duo setup, emergency access and file Sends still require Premium on Bitwarden’s servers.

## Install
**macOS 13+** · [Homebrew](https://brew.sh) (recommended):
```sh
brew install --cask txchen/tap/govault
```
Or download a DMG from [Releases](https://github.com/txchen/govault/releases/latest): `govault-<version>-macos-arm64.dmg` (Apple silicon) or `govault-<version>-macos-x64.dmg` (Intel). The app is signed with Developer ID and notarized by Apple. **GoVault → Check for Updates…** works before sign-in.

**Linux (x86_64 and arm64)** · Shell:
```sh
curl -fsSL https://raw.githubusercontent.com/txchen/govault/v0.11.0/scripts/install-linux.sh | sh
```
Requires GTK 4, OpenSSH 8.1+ for verification and FUSE 2 for AppImage. The script uses pacman (`.pkg.tar.gz` on Arch, Manjaro and EndeavourOS), apt (`.deb` on Debian, Ubuntu and derivatives) or AppImage with a launcher and icon elsewhere. Before installation, the script verifies `checksums.txt` with `ssh-keygen` and the [pinned release key](scripts/release-signing-key.pub), then checks the download’s SHA-256 against the signed list.

**Linux options** after `sh -s --`: `--version v0.11.0` (signed releases from v0.3.0; default: latest), `--appimage` (any distribution), `--system` (AppImage under `/usr/local` for all users), `--uninstall` (keeps cache and settings).<br>Example: `curl -fsSL https://raw.githubusercontent.com/txchen/govault/v0.11.0/scripts/install-linux.sh | sh -s -- --appimage`

**Windows (x64 and arm64)** · PowerShell:
```powershell
irm https://github.com/txchen/govault/releases/latest/download/install.ps1 | iex
```
The script detects your architecture, verifies SHA-256 and installs for your account. Or run `govault-<version>-windows-x64-setup.exe` or `govault-<version>-windows-arm64-setup.exe` from [Releases](https://github.com/txchen/govault/releases/latest). The unsigned installer may trigger SmartScreen (**More info → Run anyway**). **Check for Updates…** is in the tray and GoVault menu (Alt).

**Build from source or try the demo** · See [`go.mod`](go.mod) for the Go version.
```sh
git clone https://github.com/txchen/govault && cd govault
go run ./cmd/govault --demo        # built-in sample vault, separate settings, no server needed
CGO_ENABLED=0 go build ./cmd/govault
go tool nsgo build -target macos_arm64 -sign - ./cmd/govault   # ad-hoc signed macOS app bundle
```

## Features
### Compatible with your server
- Connect to bitwarden.com, bitwarden.eu or self-hosted Bitwarden or Vaultwarden with real-time SignalR (MessagePack) sync and offline access via the encrypted cache.
- GoVault supports PBKDF2 and Argon2id, per-item keys and AES-256-CBC with HMAC-SHA256.
### Sign-in and security
- Switch between accounts with separate security settings; switching locks the previous vault.
- Use browser SSO/OIDC on Bitwarden or Vaultwarden 1.37.4+, or sign in with your master password.
- Two-step login supports authenticator apps, email, YubiKey OTP and remembered devices; new devices can verify by email.
- Unlock with Touch ID on macOS (hardware-protected Keychain when entitled) or Windows Hello on Windows 11 (PIN, face or fingerprint).
- Windows Hello works across restarts with Microsoft Passport KSP and for one session otherwise.
- Confirm your master password to set a device-local **app password** or PIN for offline unlock.
- App passwords expire on exit unless saved in the system credential store; five failed attempts disable them.
- GoVault locks after inactivity or when your Mac sleeps or locks the screen.
- Copied secrets clear after a configurable timeout; GoVault hides them from Windows history and cloud sync, marks them concealed and transient on macOS and requests concealment on Linux. Linux clipboard managers may keep secrets in history even after auto-clear.
### Your vault
- Manage all eight types: logins, cards, identities, secure notes, bank accounts, driver’s licenses, passports and SSH keys.
- Generate usernames, passwords, passphrases and Ed25519 keys, and view login password history and live TOTP codes.
- The optional read-only local `ssh-agent` asks before signing unless you enable **Follow vault lock** to sign while unlocked.
- **Follow vault lock** keeps eligible public keys in memory while locked so you can unlock to approve matching requests.
- **Windows OpenSSH:** Enable **Settings → SSH Agent**. GoVault tries `\\.\pipe\openssh-ssh-agent` first so Windows `ssh.exe` and Git configured to use it need no setup. If the OpenSSH Authentication Agent service already owns the pipe or Windows denies access, GoVault uses its own per-logon pipe without changing the service. Choose **Copy SSH_AUTH_SOCK**, run the command in each PowerShell window, and verify with `ssh-add.exe -l`. Copy it again whenever the address changes, including after signing back in.
- **Shared PCs:** GoVault accepts only local clients in your Windows logon session, but the default pipe name is machine-wide. While GoVault holds it, other users cannot use that agent and the Windows service may fail to start. Start the service first if others need it.
- In the login editor, choose one of seven Bitwarden match modes for each URI.
- List icons flag passkeys and expired cards, and login details show inline weak-password hints.
- **Team vaults:** Create any item type in writable organization collections and manage membership from the item header’s **Collections** button or context menus.
- Drag items to a folder or **No Folder**; dropping on a collection only adds editable items from that organization.
- GoVault asks you to confirm permanent transfers of personal items to an organization and prompts again for your master password on protected items.
- **Vault Health** checks locally for weak or reused passwords, duplicate logins, expiring cards and unsecured websites.
- **Reviewed import:** Approve each change from Bitwarden JSON (create or update) or CSV (create only).
- **Encrypted backup:** Export a password-protected, Bitwarden-compatible JSON file.
- Upload, download and delete encrypted attachments; downloads use private files.
- Clone items, mark favorites, empty Trash or multi-select to move, archive, unarchive, trash, restore or permanently delete items.
### Native desktop
- Search above the item list by category or folder, or search everything with one click.
- Press `⌘F` to focus search, `Down` or `Enter` for the first result and `Esc` to clear or return to the list.
- The sort menu button offers Name (A–Z or Z–A) and Modified (newest or oldest first).
- Search includes names, usernames, sites, notes, custom fields, card and identity details, SSH fingerprints, banks, account holders and document issuers.
- Resize three panes, choose Light, Dark or System appearance and toggle website icons from your server.
- Use keyboard shortcuts, Back/Forward (including Mac mouse side buttons), an optional global show/hide shortcut, menu bar icon and launch at login.
- GoVault supports native save dialogs on all three platforms and signed automatic updates. When an update is ready, choose **Restart to update** in the tray or Settings to install it now.
- Follow the system language or choose one of [10 locales](docs/i18n.md): English, 简体中文, 繁體中文, 日本語, 한국어, Deutsch, Français, Español, Português (Brasil) and Русский.

## Command line: `gv`
GoVault includes `gv`, a headless client that matches [Bitwarden CLI](https://bitwarden.com/help/cli/) commands, options, environment variables and output for supported workflows.
```sh
gv config server https://vault.example.com
gv login you@example.com              # or: BW_CLIENTID=… BW_CLIENTSECRET=… gv login --apikey
export BW_SESSION="$(gv unlock --raw)"  # unlock once per shell
gv list items --search github
gv get password github.com
gv get totp github.com
gv sync
gv lock
```
<details><summary>How gv is added to PATH</summary>

| Install method | Location | Removal |
|---|---|---|
| Windows installer | Install folder on user PATH (open a new terminal) | Uninstall GoVault |
| Linux AppImage via script | `~/.local/bin/gv` or `/usr/local/bin/gv` with `--system`; follows updates, no FUSE needed | `install-linux.sh --uninstall` |
| Debian or pacman package | `/usr/bin/gv` | Remove package |
| Signed Mac app in `/Applications` | **Settings → Command Line → Install** links `/usr/local/bin/gv` to the app (admin password once) | **Settings → Command Line → Uninstall** |
| Homebrew | Automatic with cask | `brew uninstall --cask govault` |
</details>

`gv` supports password login, 2FA, SSO/OIDC, personal API keys, sync, item and folder CRUD, collection membership, TOTP, attachments, import/export and password generation. Unlike the desktop app, it cannot yet transfer personal items to organizations; it also lacks organization administration and Send.

`gv` has its own sign-in and profile (`GoVault CLI` in your config directory or `$BITWARDENCLI_APPDATA_DIR`) and uses the system keychain when available. The [CLI guide](docs/cli-design.md) covers JSON, CSV, encrypted backups, ZIP exports with attachments, archive and restore, `encode`, completion and differences from `bw`.

## Security
- **Encrypted cache:** GoVault writes the server’s encrypted data to an atomic JSON snapshot. It never caches plaintext or stores your master password.
- **Lock and logout:** GoVault wipes user and organization keys and decrypted items, and cancels pending network requests and secret actions.
- **Protected items:** GoVault prompts again before you edit an item, reveal or copy secrets, or view verification codes.
- **Password entry:** Short PINs lack hardware protection against guessing. On macOS, GoVault releases Secure Event Input when password fields no longer need it.
- **Privacy:** Search excludes masked bank identifiers, PINs and document numbers. Edits preserve passkeys and undisplayed fields. Collection members may gain access to transferred secrets and attachments.
- **UI-free core:** [`internal/vaultcore`](internal/vaultcore) handles cryptography, server communication and vault logic without GUI dependencies. Go build constraints select platform-specific implementations for credential storage, file permissions and SSH agent connections.

[Architecture](docs/architecture.md) · [Vault core specification](docs/vaultcore-spec.md) · [UI and state machine](docs/ui-and-state-machine.md) · [Protocol research](docs/research/official-client-and-protocol.md) · [Report issues](https://github.com/txchen/govault/issues)

## License
GoVault is released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`). Built with [NSGo](https://nsgo.dev) (Apache License 2.0). Passphrases use the [EFF large wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed under [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/) (dice numbers removed).
