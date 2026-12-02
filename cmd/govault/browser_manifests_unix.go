//go:build !windows

package main

import (
	"github.com/txchen/govault/internal/browserbridge"
	"os"
	"path/filepath"
	"runtime"
)

func manifestTargets(_ string) ([]manifestTarget, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	dirs := map[string]string{"Chrome": "google-chrome", "Chromium": "chromium", "Brave": "BraveSoftware/Brave-Browser", "Edge": "microsoft-edge", "Vivaldi": "vivaldi"}
	firefox := filepath.Join(home, ".mozilla", "native-messaging-hosts")
	if runtime.GOOS == "darwin" {
		dirs["Chrome"] = "Google/Chrome"
		dirs["Chromium"] = "Chromium"
		dirs["Edge"] = "Microsoft Edge"
		dirs["Vivaldi"] = "Vivaldi"
		dirs["Arc"] = "Arc/User Data"
		firefox = filepath.Join(base, "Mozilla", "NativeMessagingHosts")
	}
	name := browserbridge.HostName + ".json"
	out := []manifestTarget{{browser: "Firefox", path: filepath.Join(firefox, name), firefox: true}}
	for browser, dir := range dirs {
		out = append(out, manifestTarget{browser: browser, path: filepath.Join(base, dir, "NativeMessagingHosts", name)})
	}
	return out, nil
}
func installManifestKey(manifestTarget, map[string]string) error { return nil }
func removeManifestKey(string, string) error                     { return nil }
