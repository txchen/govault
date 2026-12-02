//go:build !govaultdev

package browserbridge

import "testing"

func TestProductionIgnoresDevIdentity(t *testing.T) {
	const id = "abcdefghijklmnopabcdefghijklmnop"
	t.Setenv("GOVAULT_DEV_CHROMIUM_EXTENSION_ID", id)
	if AllowedIdentity("chrome-extension://"+id+"/") || AllowedIdentity("browser-dev@govault.txchen.dev") {
		t.Fatal("accepted development identity")
	}
}
