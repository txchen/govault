package ui

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type spentFactorService struct {
	*mockVaultService
	failure error
	posts   atomic.Int32
}

func (s *spentFactorService) Login(ctx context.Context, req state.LoginRequest) error {
	if req.TwoFactorCode != "" || req.NewDeviceOTP != "" {
		s.posts.Add(1)
		return s.failure
	}
	return s.mockVaultService.Login(ctx, req)
}

func (s *spentFactorService) LoginSSO(ctx context.Context, req state.SSOLoginRequest) error {
	if req.TwoFactorCode != "" {
		s.posts.Add(1)
		return s.failure
	}
	return s.mockVaultService.LoginSSO(ctx, req)
}

func TestAcceptedSSOInvalidatesPendingEmail(t *testing.T) {
	svc := &spentFactorService{mockVaultService: newMockVaultService(state.StatusLoggedOut), failure: api.AfterToken(api.SyncStage, &api.TwoFactorRequiredError{})}
	svc.twoFactorCode = "246810"
	svc.twoFactorProvider = api.TwoFactorEmail
	svc.twoFactorOffered = []api.TwoFactorProvider{api.TwoFactorEmail}
	gate := make(chan struct{})
	svc.emailGate = gate
	opened := make(chan string, 1)
	var m *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		m = NewAppModel(cx, svc, PlatformHooks{OpenURL: func(u string) { opened <- u }})
		m.MainWinVisible.Set(true)
		return MainWindowView(cx, m)
	}, nsgotest.Size(1100, 900))
	app.Post(func() { m.LoginServer.Set("https://vault.example.com") })
	app.Press("id:login-sso")
	redirect, st, _, _, _ := parseSSOOpenURL(t, <-opened)
	deliverSSOCallback(redirect, "sso-spent", st)
	app.WaitFor("id:twofactor-screen", 2*time.Second)
	app.Post(func() { m.SendTwoFactorEmail(); m.TwoFactorCode.Set("246810"); m.VerifyTwoFactor() })
	app.WaitFor("id:login-screen", 2*time.Second)
	banner := m.LoginError.Get()
	close(gate)
	app.Post(func() { m.VerifyTwoFactor() })
	app.Settle()
	if banner == "" || m.LoginError.Get() != banner || m.TwoFactorNotice.Get() != "" || m.TwoFactorSending.Get() || m.pendingSSO != nil || m.TwoFactor.Get() != nil || svc.posts.Load() != 1 {
		t.Fatal("accepted SSO challenge was not retired")
	}
}

func TestRejectedGrantLeavesChallenge(t *testing.T) {
	for _, tc := range []struct {
		name        string
		sso         bool
		cause       error
		retryFactor bool
	}{
		{"expired SSO", true, &api.APIError{StatusCode: 400, Message: "Invalid code cannot retrieve sso auth"}, false},
		{"invalid grant", true, &api.APIError{StatusCode: 400, Code: "invalid_grant"}, false},
		{"rotated password", false, &api.APIError{StatusCode: 400, Message: "Username or password is incorrect"}, false},
		{"unauthorized", false, api.ErrUnauthorized, false},
		{"email token", false, &api.APIError{StatusCode: 400, Message: "Token is invalid or has expired", FactorRejected: true}, true},
		{"email not initiated", true, &api.APIError{StatusCode: 400, Message: "Email token not initiated", FactorRejected: true}, true},
		{"email attempts", true, &api.APIError{StatusCode: 400, Message: "Maximum attempts exceeded. Please request a new email token.", FactorRejected: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &spentFactorService{mockVaultService: newMockVaultService(state.StatusLoggedOut), failure: tc.cause}
			svc.twoFactorCode = "246810"
			svc.twoFactorProvider = api.TwoFactorEmail
			svc.twoFactorOffered = []api.TwoFactorProvider{api.TwoFactorEmail}
			opened := make(chan string, 1)
			var m *AppModel
			app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
				m = NewAppModel(cx, svc, PlatformHooks{OpenURL: func(u string) { opened <- u }})
				m.MainWinVisible.Set(true)
				return MainWindowView(cx, m)
			}, nsgotest.Size(1100, 900))
			app.Type("id:login-server", "https://vault.example.com")
			if tc.sso {
				app.Press("id:login-sso")
				redirect, st, _, _, _ := parseSSOOpenURL(t, <-opened)
				deliverSSOCallback(redirect, "sso-grant", st)
			} else {
				app.Type("id:login-email", "alice@example.com")
				app.Type("id:login-password", svc.password)
				app.Press("id:login-submit")
			}
			app.WaitFor("id:twofactor-screen", 2*time.Second)
			app.Type("id:twofactor-code", "123456")
			app.Press("id:twofactor-verify")
			if tc.retryFactor {
				app.WaitUntil(2*time.Second, func() bool { return !m.LoginBusy.Get() && m.LoginError.Get() != "" })
				if m.TwoFactor.Get() == nil || m.LoginError.Get() != locales.TwoFactorCodeInvalid(m.Scope) || (m.pendingSSO != nil) != tc.sso {
					t.Fatal("expected localized email retry")
				}
			} else {
				app.WaitFor("id:login-screen", 2*time.Second)
				if m.TwoFactor.Get() != nil || m.pendingSSO != nil || m.LoginPassword.Get() != "" || m.LoginError.Get() == "" {
					t.Fatal("trapped on rejected grant")
				}
				m.VerifyTwoFactor()
			}
			if m.TwoFactorCode.Get() != "" || svc.posts.Load() != 1 {
				t.Fatal("factor not cleared")
			}
		})
	}
}

func TestSpentFactorLeavesChallenge(t *testing.T) {
	for _, stage := range []api.LoginStage{api.ResponseStage, api.MetadataStage, api.IdentityStage, api.UnwrapStage, api.AccountStage, api.SyncStage, api.DecryptStage, api.PersistStage} {
		t.Run(string(stage), func(t *testing.T) {
			var cause error = crypto.ErrInvalidMAC
			switch stage {
			case api.SyncStage:
				cause = &api.TwoFactorRequiredError{}
			case api.AccountStage:
				cause = crypto.ErrUnsupportedFormat
			case api.PersistStage:
				cause = &api.APIError{StatusCode: 400, Message: "private diagnostic", FactorRejected: true}
			}
			svc := &spentFactorService{mockVaultService: newMockVaultService(state.StatusLoggedOut), failure: api.AfterToken(stage, cause)}
			device := stage == api.PersistStage
			svc.twoFactorCode = "123456"
			if device {
				svc.newDeviceCode = "123456"
			}
			var m *AppModel
			app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
				m = NewAppModel(cx, svc, PlatformHooks{})
				m.MainWinVisible.Set(true)
				return MainWindowView(cx, m)
			}, nsgotest.Size(980, 720))
			app.Type("id:login-server", "https://vault.example.com")
			app.Type("id:login-email", "alice@example.com")
			app.Type("id:login-password", svc.password)
			app.Press("id:login-submit")
			prefix := "id:twofactor-"
			if device {
				prefix = "id:newdevice-"
			}
			app.WaitFor(prefix+"screen", 2*time.Second)
			app.Type(prefix+"code", "123456")
			app.Press(prefix + "verify")
			app.WaitFor("id:login-screen", 2*time.Second)
			banner := m.LoginError.Get()
			if banner == "" || strings.Contains(banner, "private diagnostic") || strings.Contains(strings.ToLower(banner), "invalid code") || m.LoginPassword.Get() != "" || m.TwoFactorCode.Get() != "" || m.TwoFactor.Get() != nil || m.NewDevice.Get() != nil || m.LoginBusy.Get() || m.TwoFactorSending.Get() || m.pendingSSO != nil {
				t.Fatal("challenge or unsafe error remained")
			}
			m.VerifyTwoFactor()
			m.VerifyNewDevice()
			if svc.posts.Load() != 1 || m.LoginError.Get() != banner {
				t.Fatal("consumed challenge replayed")
			}
		})
	}
}
