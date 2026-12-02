package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/txchen/govault/internal/browserbridge"
	"github.com/txchen/govault/internal/vaultcore/privatefile"
)

type manifestTarget struct {
	browser, path, key string
	firefox            bool
}
type manifestReceipt struct {
	Files map[string]string
	Keys  map[string]string
	undo  []func() error // transient, never serialized
}
type browserManifests struct{ dir string }

func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

// installOwned never adopts an existing file. A changed file is left alone
// on repair and on disable, even if it is at the expected manifest path.
func (r *manifestReceipt) installOwned(path string, data []byte, mode os.FileMode) error {
	var old []byte
	var oldMode os.FileMode
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || r.Files[path] == "" {
			return os.ErrExist
		}
		oldMode = info.Mode().Perm()
		old, err = os.ReadFile(path)
		if err != nil {
			return err
		}
		if digest(old) != r.Files[path] {
			return os.ErrExist
		}
		if digest(data) == r.Files[path] && info.Mode().Perm() == mode {
			return nil
		}
		if err := privatefile.WriteFile(path, data); err != nil {
			return err
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		closeErr := f.Close()
		if err := errors.Join(err, closeErr); err != nil {
			return errors.Join(err, os.Remove(path))
		}
	} else {
		return err
	}
	hash := digest(data)
	undo := func() error {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return os.ErrExist
		}
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if digest(current) != hash {
			return os.ErrExist
		}
		if old == nil {
			return os.Remove(path)
		}
		if err := privatefile.WriteFile(path, old); err != nil {
			return err
		}
		return os.Chmod(path, oldMode)
	}
	if err := os.Chmod(path, mode); err != nil {
		return errors.Join(err, undo())
	}
	r.undo = append(r.undo, undo)
	r.Files[path] = hash
	return nil
}

func (r *manifestReceipt) rollback() error {
	var err error
	for i := len(r.undo) - 1; i >= 0; i-- {
		err = errors.Join(err, r.undo[i]())
	}
	r.undo = nil
	return err
}

func (r *manifestReceipt) commit(path string) error {
	raw, err := json.Marshal(r)
	if err == nil {
		err = privatefile.WriteFile(path, raw)
	}
	if err != nil {
		return errors.Join(err, r.rollback())
	}
	r.undo = nil
	return nil
}

func (m browserManifests) apply(enable bool) (map[string]string, error) {
	receipt := filepath.Join(m.dir, browserbridge.HostName+"-registrations.json")
	r := manifestReceipt{}
	data, err := os.ReadFile(receipt)
	if err == nil {
		if err = json.Unmarshal(data, &r); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if r.Files == nil {
		r.Files = map[string]string{}
	}
	if r.Keys == nil {
		r.Keys = map[string]string{}
	}
	status := map[string]string{}
	if enable {
		targets, err := manifestTargets(m.dir)
		if err != nil {
			return nil, err
		}
		gv, err := m.companion(&r)
		if err != nil {
			return nil, err
		}
		for _, t := range targets {
			doc := map[string]any{"name": browserbridge.HostName, "description": "GoVault Browser Bridge", "path": gv, "type": "stdio"}
			if t.firefox {
				doc["allowed_extensions"] = []string{browserbridge.FirefoxID}
			} else if origins := browserbridge.ChromiumOrigins(); len(origins) > 0 {
				doc["allowed_origins"] = origins
			} else {
				status[t.browser] = "not_configured"
				continue
			}
			raw, _ := json.MarshalIndent(doc, "", "  ")
			if err := r.installOwned(t.path, raw, 0600); err != nil {
				status[t.browser] = "conflict"
				continue
			}
			if t.key != "" {
				if err := installManifestKey(t, &r); err != nil {
					status[t.browser] = "conflict"
					continue
				}
			}
			status[t.browser] = "registered"
		}
	} else {
		for key, path := range r.Keys {
			if err := removeManifestKey(key, path); err != nil {
				return nil, err
			}
			delete(r.Keys, key)
		}
		for path, hash := range r.Files {
			info, err := os.Lstat(path)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			if err == nil && info.Mode().IsRegular() {
				data, err := os.ReadFile(path)
				if err != nil {
					return nil, err
				}
				if digest(data) == hash {
					if err := os.Remove(path); err != nil {
						return nil, err
					}
				}
			}
			delete(r.Files, path)
		}
	}
	if !enable {
		err = os.Remove(receipt)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return status, err
	}
	return status, r.commit(receipt)
}

func (m browserManifests) companion(r *manifestReceipt) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	path := filepath.Join(dir, "gv")
	switch runtime.GOOS {
	case "darwin":
		if filepath.Base(dir) != "MacOS" || filepath.Base(filepath.Dir(dir)) != "Contents" {
			return "", errors.New("not running from installed bundle")
		}
	case "windows":
		path += ".exe"
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("invalid companion: %s", path)
	}
	if runtime.GOOS == "linux" && path != "/opt/govault/gv" {
		appdir := os.Getenv("APPDIR")
		if appdir == "" || filepath.Clean(appdir) != dir {
			return "", errors.New("not running from installed AppImage")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		base := os.Getenv("XDG_DATA_HOME")
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			base = filepath.Join(home, ".local", "share")
		}
		if !filepath.IsAbs(base) {
			return "", errors.New("relative data directory")
		}
		dir := filepath.Join(base, "govault", "browser")
		if browserbridge.HostName == "dev.txchen.govault.dev" {
			dir = filepath.Join(dir, "dev")
		}
		path = filepath.Join(dir, "gv")
		if err := privatefile.MkdirAll(filepath.Dir(path)); err != nil {
			return "", err
		}
		if err := r.installOwned(path, data, 0700); err != nil {
			return "", err
		}
	}
	return path, nil
}
