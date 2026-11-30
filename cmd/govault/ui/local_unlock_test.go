package ui

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/state"
)

type localUnlockTestService struct {
	*mockVaultService
	localMu    sync.Mutex
	credential string
	failOnce   bool
	pending    bool
}

func (s *localUnlockTestService) LocalUnlockStatus() (state.LocalUnlockStatus, error) {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	return state.LocalUnlockStatus{Enabled: s.credential != "", RevocationPending: s.pending}, nil
}

func (s *localUnlockTestService) SetLocalUnlockPassword(_ context.Context, master, credential []byte) error {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	if string(master) != s.password {
		return errors.New("incorrect master password")
	}
	s.credential = string(credential)
	return nil
}

func (s *localUnlockTestService) DisableLocalUnlock(ctx context.Context, master []byte) error {
	return s.SetLocalUnlockPassword(ctx, master, nil)
}

func (s *localUnlockTestService) RetryLocalUnlockRevocation(_ context.Context) error {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	s.pending = false
	return nil
}

func (s *localUnlockTestService) UnlockWithLocalCredential(ctx context.Context, credential []byte) error {
	s.localMu.Lock()
	defer s.localMu.Unlock()
	if s.failOnce {
		s.failOnce = false
		return state.ErrLocalUnlockUnavailable
	}
	if s.credential == "" || string(credential) != s.credential {
		return state.ErrLocalUnlockInvalid
	}
	return s.UnlockWithUserKey(ctx, nil)
}

func TestLocalUnlockRetryOnTheLockScreen(t *testing.T) {
	svc := &localUnlockTestService{
		mockVaultService: newMockVaultService(state.StatusLocked),
		credential:       "012345", failOnce: true,
	}
	app, _, _ := startSecurityApp(t, svc.mockVaultService, PlatformHooks{LocalUnlock: svc})
	const wait = 2 * time.Second
	app.WaitFor("id:lock-switch-method", wait)
	app.Type("id:lock-password", "012345")
	app.Submit("id:lock-password")
	app.WaitFor("id:lock-error >> text:App password unlock is unavailable. Try again or use your master password.", wait)
	app.Press("id:lock-submit")
	app.WaitFor("id:vault-shell", wait)
}

func TestLocalUnlockSettingsAndLockScreen(t *testing.T) {
	svc := &localUnlockTestService{mockVaultService: newMockVaultService(state.StatusUnlocked)}
	app, m, _ := startSecurityApp(t, svc.mockVaultService, PlatformHooks{LocalUnlock: svc})
	const wait = 2 * time.Second
	app.Press("id:sidebar-settings")
	app.WaitFor("id:settings-local-unlock", wait)
	app.Press("id:settings-local-unlock")
	app.WaitFor("id:local-unlock-master", wait)
	if app.Exists("id:local-unlock-kind") {
		t.Fatal("setup still offered a credential type selector")
	}
	app.Type("id:local-unlock-master", "master-password")
	app.Type("id:local-unlock-credential", "012345")
	app.Type("id:local-unlock-confirmation", "654321")
	app.Press("id:local-unlock-save")
	app.WaitFor("id:local-unlock-error >> text:The two entries must match.", wait)
	app.Clear("id:local-unlock-confirmation")
	app.Type("id:local-unlock-confirmation", "012345")
	app.Press("id:local-unlock-save")
	app.WaitForGone("id:local-unlock-dialog", wait)
	app.WaitFor("id:settings-local-unlock-disable", wait)

	app.Post(m.Lock)
	app.WaitUntil(wait, func() bool {
		return m.usingLocalUnlock() && app.Exists("id:lock-switch-method")
	})
	app.Type("id:lock-password", "654321")
	app.Press("id:lock-submit")
	app.WaitFor("id:lock-error >> text:Incorrect app password.", wait)
	app.Press("id:lock-switch-method")
	app.WaitUntil(wait, func() bool {
		return !m.usingLocalUnlock() && app.Exists("id:lock-password")
	})
	app.Type("id:lock-password", "master-password")
	app.Submit("id:lock-password")
	app.WaitFor("id:vault-shell", wait)

	app.Post(m.Lock)
	app.WaitUntil(wait, func() bool {
		return m.usingLocalUnlock() && app.Exists("id:lock-switch-method")
	})
	app.Type("id:lock-password", "012345")
	app.Submit("id:lock-password")
	app.WaitFor("id:vault-shell", wait)

	app.Press("id:sidebar-settings")
	app.WaitFor("id:settings-local-unlock", wait)
	app.Press("id:settings-local-unlock")
	app.WaitFor("id:local-unlock-credential", wait)
	app.Type("id:local-unlock-master", "master-password")
	app.Type("id:local-unlock-credential", "coffee")
	app.Type("id:local-unlock-confirmation", "coffee")
	app.Submit("id:local-unlock-confirmation")
	app.WaitForGone("id:local-unlock-dialog", wait)
	app.Post(m.Lock)
	app.WaitFor("id:lock-switch-method", wait)
	app.Type("id:lock-password", "coffee")
	app.Submit("id:lock-password")
	app.WaitFor("id:vault-shell", wait)

	app.Press("id:sidebar-settings")
	app.WaitFor("id:settings-local-unlock-disable", wait)
	app.Press("id:settings-local-unlock-disable")
	app.WaitFor("id:local-unlock-master", wait)
	app.WaitForGone("id:local-unlock-credential", wait)
	app.Type("id:local-unlock-master", "master-password")
	app.Press("id:local-unlock-save")
	app.WaitForGone("id:local-unlock-dialog", wait)
	app.WaitFor("id:settings-local-unlock >> text:Set Up…", wait)
	app.Post(m.Lock)
	app.WaitUntil(wait, func() bool {
		return !m.usingLocalUnlock() && app.Exists("id:lock-password")
	})
	if app.Exists("id:lock-switch-method") {
		t.Fatal("lock screen still offered local unlock after disabling it")
	}
}

func TestLocalUnlockSettingsRefreshAfterSyncAndRetryCleanup(t *testing.T) {
	svc := &localUnlockTestService{mockVaultService: newMockVaultService(state.StatusUnlocked), credential: "012345"}
	app, m, _ := startSecurityApp(t, svc.mockVaultService, PlatformHooks{LocalUnlock: svc})
	const wait = 2 * time.Second
	app.Press("id:sidebar-settings")
	app.WaitFor("id:settings-local-unlock-disable", wait)
	app.Post(func() {
		svc.localMu.Lock()
		svc.credential = ""
		svc.localMu.Unlock()
		m.RefreshVaultData()
	})
	app.WaitFor("id:settings-local-unlock >> text:Set Up…", wait)
	app.Post(func() {
		svc.localMu.Lock()
		svc.pending = true
		svc.localMu.Unlock()
		m.RefreshVaultData()
	})
	app.WaitFor("id:settings-local-unlock-retry", wait)
	app.Press("id:settings-local-unlock-retry")
	app.WaitFor("id:settings-local-unlock >> text:Set Up…", wait)
}

func TestLocalUnlockLateLogoutCompletionLeavesNewSessionOpen(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	finished := make(chan struct{})
	app.Post(func() {
		m.finishLogout(errors.New("previous keyring cleanup failed"))
		close(finished)
	})
	app.WaitUntil(2*time.Second, func() bool {
		select {
		case <-finished:
			return true
		default:
			return false
		}
	})
	if svc.Status() != state.StatusUnlocked || m.LockState.Get() != state.StatusUnlocked {
		t.Fatal("previous logout completion locked the new session")
	}
}
