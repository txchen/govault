//go:build !govaultdev

package browserbridge

const HostName = "dev.txchen.govault"
const FirefoxID = "browser@govault.txchen.dev"

// ProductionChromiumOrigins stays empty until the stores assign extension IDs.
var ProductionChromiumOrigins []string

func ChromiumOrigins() []string { return ProductionChromiumOrigins }
