package main

import (
	"errors"
	"github.com/txchen/govault/internal/browserbridge"
	"golang.org/x/sys/windows/registry"
	"os"
	"path/filepath"
)

func manifestTargets(dir string) ([]manifestTarget, error) {
	var out []manifestTarget
	for browser, vendor := range map[string]string{"Chrome": `Google\Chrome`, "Chromium": "Chromium", "Brave": `BraveSoftware\Brave-Browser`, "Edge": `Microsoft\Edge`, "Vivaldi": "Vivaldi", "Firefox": "Mozilla"} {
		out = append(out, manifestTarget{browser: browser, path: filepath.Join(dir, "browser", browser, browserbridge.HostName+".json"), key: `Software\` + vendor + `\NativeMessagingHosts\` + browserbridge.HostName, firefox: browser == "Firefox"})
	}
	return out, nil
}
func installManifestKey(t manifestTarget, r *manifestReceipt) error {
	k, existing, err := registry.CreateKey(registry.CURRENT_USER, t.key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if existing {
		old, _, err := k.GetStringValue("")
		if err != nil || r.Keys[t.key] != t.path || old != t.path {
			return os.ErrExist
		}
		return nil
	}
	if err := k.SetStringValue("", t.path); err != nil {
		return errors.Join(err, registry.DeleteKey(registry.CURRENT_USER, t.key))
	}
	r.undo = append(r.undo, func() error { return removeManifestKey(t.key, t.path) })
	r.Keys[t.key] = t.path
	return nil
}
func removeManifestKey(key, path string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE|registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	old, _, err := k.GetStringValue("")
	if err != nil || old != path {
		return nil
	}
	if err := k.DeleteValue(""); err != nil {
		return err
	}
	info, err := k.Stat()
	if err != nil {
		return err
	}
	if info.ValueCount == 0 && info.SubKeyCount == 0 {
		return registry.DeleteKey(registry.CURRENT_USER, key)
	}
	return nil
}
