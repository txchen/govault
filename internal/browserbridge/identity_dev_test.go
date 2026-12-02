//go:build govaultdev

package browserbridge

import "testing"

func TestDevOrigins(t *testing.T) {
	const id = "abcdefghijklmnopabcdefghijklmnop"
	t.Setenv("GOVAULT_DEV_CHROMIUM_EXTENSION_ID", id+","+id)
	if got := ChromiumOrigins(); len(got) != 1 || got[0] != "chrome-extension://"+id+"/" {
		t.Fatal(got)
	}
	for _, bad := range []string{"", id + ",", id + ",invalid", id[1:], id + "/"} {
		t.Setenv("GOVAULT_DEV_CHROMIUM_EXTENSION_ID", bad)
		if len(ChromiumOrigins()) != 0 {
			t.Fatal("invalid IDs accepted")
		}
	}
	if AllowedIdentity("browser@govault.txchen.dev") {
		t.Fatal("accepted production addon")
	}
}
