package cli

import (
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"testing"
)

func TestLoginFailureAfterAcceptedToken(t *testing.T) {
	for _, cause := range []error{crypto.ErrInvalidMAC, &api.TwoFactorRequiredError{}, &api.APIError{StatusCode: 400, Message: "private diagnostic", FactorRejected: true}} {
		result := loginFailure(api.AfterToken(api.SyncStage, cause), nil)
		if result.success || result.message != "Sign-in succeeded, but vault sync failed. Sign in again." {
			t.Fatal("downstream failure was not classified as post-token")
		}
	}
}
