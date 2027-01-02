package main

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

type ClipboardAdapter struct {
	scope     *core.Scope
	concealed *ConcealedClipboard

	owned string
	clear func(string)
}

func NewClipboardAdapter(scope *core.Scope) *ClipboardAdapter {
	c := &ClipboardAdapter{scope: scope}
	switch runtime.GOOS {
	case "darwin":
		// NSGo writes the text before the markers. Publish one marked item
		// atomically and keep its change count for synchronous quit cleanup.
		c.concealed = NewConcealedClipboard()
	case "windows":
		c.clear = clearClipboardIfOwned
	}
	return c
}

func (c *ClipboardAdapter) IsConcealed() bool {
	return clipboardConcealedOn(runtime.GOOS)
}

func clipboardConcealedOn(goos string) bool {
	// GTK 4's gdk_intern_mime_type rejects x-kde-passwordManagerHint on
	// Wayland and X11 (nsgo-dev/nsgo#5796). Still request sensitive writes.
	return goos == "darwin" || goos == "windows"
}

func (c *ClipboardAdapter) CopySecret(secret string, clearAfter time.Duration) (bool, error) {
	if c.concealed != nil {
		_, err := c.concealed.Copy(secret, clearAfter)
		return err == nil, err
	}
	c.scope.SetClipboard(secret, core.ClipboardOptions{Sensitive: true, Expire: clearAfter})
	c.owned = ""
	if c.clear != nil && clearAfter > 0 {
		c.owned = secret
	}
	return c.IsConcealed(), nil
}

func (c *ClipboardAdapter) CopyPlain(text string) {
	c.owned = ""
	if c.concealed != nil {
		c.concealed.Cancel()
	}
	c.scope.SetClipboard(text)
}

// NSGo's expiry runs only while the app is alive.
func (c *ClipboardAdapter) ClearOnQuit() {
	if c.concealed != nil {
		c.concealed.ClearPending()
	}
	if c.owned != "" {
		c.clear(c.owned)
		c.owned = ""
	}
}

func DiscoverAccountSnapshot(dataDir, preferredAccountID string) *govaultui.AccountSnapshotMeta {
	return govaultui.PreferredSnapshot(ListAccountSnapshots(dataDir), preferredAccountID)
}

// ListAccountSnapshots orders valid vaults by newest file, then by account ID.
func ListAccountSnapshots(dataDir string) []govaultui.AccountSnapshotMeta {
	fs := store.NewFileStore(dataDir)
	entries, _ := os.ReadDir(dataDir)
	var out []govaultui.AccountSnapshotMeta
	modified := make(map[string]time.Time)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, "vault_") || !strings.HasSuffix(name, ".enc.json") {
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, "vault_"), ".enc.json")
		info, err := entry.Info()
		if err != nil {
			continue
		}
		snap, err := fs.LoadSnapshot(id)
		if err != nil {
			continue
		}
		modified[id] = info.ModTime()
		kdf := snap.KDF
		out = append(out, govaultui.AccountSnapshotMeta{AccountID: id, Email: snap.Email, ServerURL: snap.ServerURL, KDF: &kdf, LastSyncAt: snap.LastSyncAt})
	}
	slices.SortFunc(out, func(a, b govaultui.AccountSnapshotMeta) int {
		if c := modified[b.AccountID].Compare(modified[a.AccountID]); c != 0 {
			return c
		}
		return cmp.Compare(a.AccountID, b.AccountID)
	})
	return out
}

func VerifyMasterPasswordOffline(dataDir, accountID string, password []byte) error {
	if accountID == "" {
		return errors.New("no active account")
	}
	snap, err := store.NewFileStore(dataDir).LoadSnapshot(accountID)
	if err != nil {
		return err
	}
	masterKey, err := crypto.DeriveKeyFromPassword(password, snap.EffectiveKDFSalt(), snap.KDF)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey[:])

	userKey, err := crypto.DecryptUserKey(snap.ProtectedKey, masterKey)
	if err != nil {
		return err
	}
	defer userKey.Zero()
	return state.CheckAccount(snap, userKey)
}

func ensureDataDir(scope *core.Scope) string {
	dir := scope.DataDir()
	if dir == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dir = filepath.Join(home, ".govault")
		} else {
			dir = os.TempDir()
		}
	}
	_ = os.MkdirAll(dir, 0o700)
	return dir
}

func deviceTypeForOS() int {
	switch runtime.GOOS {
	case "darwin":
		return 7 // macOS Desktop
	case "linux":
		return 8 // Linux Desktop
	default:
		return 6 // Windows Desktop
	}
}
