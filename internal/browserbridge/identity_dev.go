//go:build govaultdev

package browserbridge

import (
	"os"
	"slices"
	"strings"
)

const HostName = "dev.txchen.govault.dev"
const FirefoxID = "browser-dev@govault.txchen.dev"

func ChromiumOrigins() []string {
	var out []string
	for _, id := range strings.Split(os.Getenv("GOVAULT_DEV_CHROMIUM_EXTENSION_ID"), ",") {
		if len(id) != 32 || strings.IndexFunc(id, func(r rune) bool { return r < 'a' || r > 'p' }) >= 0 {
			return nil
		}
		origin := "chrome-extension://" + id + "/"
		if !slices.Contains(out, origin) {
			out = append(out, origin)
		}
	}
	return out
}
