package browserbridge

import (
	"path/filepath"
	"testing"
)

func TestLaunch(t *testing.T) {
	const origin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
	path := filepath.Join(t.TempDir(), HostName+".json")
	for _, tc := range []struct {
		os   string
		args []string
		host bool
		id   string
	}{{"linux", nil, false, ""}, {"linux", []string{"get", origin}, false, ""}, {"linux", []string{origin}, true, origin}, {"linux", []string{origin + "x"}, true, ""}, {"windows", []string{origin, "--parent-window=42"}, true, origin}, {"windows", []string{origin, "--parent-window=x"}, true, ""}, {"darwin", []string{origin, "--parent-window=0"}, true, ""}, {"darwin", []string{path, FirefoxID}, true, FirefoxID}, {"darwin", []string{path, "other"}, true, ""}, {"darwin", []string{path, FirefoxID, "x"}, true, ""}} {
		h, id := launch(tc.args, tc.os, []string{origin})
		if h != tc.host || id != tc.id {
			t.Fatalf("%q => %v %q", tc.args, h, id)
		}
	}
}
