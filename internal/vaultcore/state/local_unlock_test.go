package state

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func localUnlockFixture(t *testing.T, ring keyring.Store) (ServiceConfig, *Service, *vaultTestEnv) {
	t.Helper()
	env := newVaultTestEnv(t)
	cfg := ServiceConfig{
		Store:            store.NewFileStore(t.TempDir()),
		LocalUnlockStore: func() (keyring.Store, error) { return ring, nil },
		AccountID:        env.profileID, HTTPClient: env.server.Client(),
	}
	svc := openLocalUnlockFixture(t, cfg)
	if err := svc.Login(context.Background(), localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	return cfg, svc, env
}

func localUnlockLogin(env *vaultTestEnv) LoginRequest {
	return LoginRequest{ServerURL: env.server.URL, Email: env.email, MasterPassword: env.password}
}

func openLocalUnlockFixture(t *testing.T, cfg ServiceConfig) *Service {
	t.Helper()
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func TestLocalUnlockLifecycle(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	password := []byte("钥匙放心使用")
	if got, err := svc.LocalUnlockStatus(); err != nil || got.Enabled {
		t.Fatalf("existing snapshot local unlock = %+v, %v", got, err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, []byte("wrong master password"), pin); err == nil {
		t.Fatal("enrolled with the wrong master password")
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, pin); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	env.server.Close()
	svc = openLocalUnlockFixture(t, cfg)
	if got, err := svc.LocalUnlockStatus(); err != nil || !got.Enabled {
		t.Fatalf("reopened local unlock = %+v, %v", got, err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatal(err)
	}
	if cipher, err := svc.GetCipher("c-1"); err != nil || cipher.Login == nil || cipher.Login.Password != "gh-secret" || !svc.LocalOnly() {
		t.Fatalf("reopened vault did not decrypt offline: %v", err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, password); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockInvalid) {
		t.Fatalf("old PIN: %v", err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, password); err != nil {
		t.Fatal(err)
	}

	if err := svc.DisableLocalUnlock(ctx, master); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.UnlockWithLocalCredential(ctx, password); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("disabled password: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, master); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, master, password); err != nil {
		t.Fatal(err)
	}
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Get(localUnlockServiceName, snap.LocalUnlock.ID); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("local unlock envelope remains after logout: %v", err)
	}
}

func TestLocalUnlockCooldownPersists(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, master, pin); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	for try := 1; try <= localUnlockAttempts; try++ {
		if try == localUnlockAttempts {
			svc = openLocalUnlockFixture(t, cfg)
		}
		want := ErrLocalUnlockInvalid
		if try == localUnlockAttempts {
			want = ErrLocalUnlockRetry
		}
		if err := svc.UnlockWithLocalCredential(ctx, []byte("654321")); !errors.Is(err, want) {
			t.Fatalf("wrong PIN on attempt %d: %v, want %v", try, err, want)
		}
	}
	svc = openLocalUnlockFixture(t, cfg)
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockRetry) {
		t.Fatalf("cooldown did not survive restart: %v", err)
	}
	if err := svc.UnlockWithPassword(ctx, master); err != nil {
		t.Fatalf("cooldown blocked master password: %v", err)
	}
	svc.Lock()
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	record, err := loadLocalUnlock(ring, snap.LocalUnlock.ID)
	if err != nil {
		t.Fatal(err)
	}
	record.RetryAfter = time.Now().Add(-time.Second)
	if err := saveLocalUnlock(ring, snap.LocalUnlock.ID, &record); err != nil {
		t.Fatal(err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatalf("correct PIN after cooldown: %v", err)
	}
}

func TestLocalUnlockRejectsStaleCredentials(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	master := env.password
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, master, pin); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	unlockAttempt := WithAuthAttempt(ctx, svc.AuthAttempt())
	svc.RevokeAuthAttempts()
	if err := svc.UnlockWithLocalCredential(unlockAttempt, pin); !errors.Is(err, ErrLocked) {
		t.Fatalf("revoked attempt: %v", err)
	}
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []struct {
		name string
		edit func(*store.Snapshot)
	}{
		{"rotated key", func(s *store.Snapshot) { s.ProtectedKey = "another protected key" }},
		{"different server", func(s *store.Snapshot) { s.ServerURL = "https://other.example.com" }},
	} {
		t.Run(change.name, func(t *testing.T) {
			modified := *snap
			change.edit(&modified)
			if err := cfg.Store.SaveSnapshot(&modified); err != nil {
				t.Fatal(err)
			}
			reopened := openLocalUnlockFixture(t, cfg)
			if got, err := reopened.LocalUnlockStatus(); err != nil || got.Enabled {
				t.Fatalf("stale credential displayed: %+v, %v", got, err)
			}
			if err := reopened.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
				t.Fatalf("stale credential used: %v", err)
			}
		})
	}
}

func TestLocalUnlockLogoutWithOrphanedKeyringRecord(t *testing.T) {
	ctx := context.Background()
	for _, test := range []struct {
		name       string
		breakStore func(*ServiceConfig, *keyring.Memory) error
	}{
		{"unavailable store", func(cfg *ServiceConfig, _ *keyring.Memory) error {
			cfg.LocalUnlockStore = nil
			return ErrLocalUnlockUnavailable
		}},
		{"failed deletion", func(_ *ServiceConfig, ring *keyring.Memory) error {
			ring.Fail = errors.New("keyring delete failed")
			return ring.Fail
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ring := keyring.NewMemory()
			cfg, svc, env := localUnlockFixture(t, ring)
			pin := []byte("012345")
			if err := svc.SetLocalUnlockPassword(ctx, env.password, pin); err != nil {
				t.Fatal(err)
			}
			before, err := cfg.Store.LoadSnapshot(cfg.AccountID)
			if err != nil {
				t.Fatal(err)
			}
			svc.Lock()
			broken := cfg
			want := test.breakStore(&broken, ring)
			svc = openLocalUnlockFixture(t, broken)
			if err := svc.Logout(ctx, nil); !errors.Is(err, want) {
				t.Fatalf("logout = %v, want %v", err, want)
			}
			ring.Fail = nil
			if _, err := ring.Get(localUnlockServiceName, before.LocalUnlock.ID); err != nil {
				t.Fatalf("expected orphaned keyring record: %v", err)
			}
			svc = openLocalUnlockFixture(t, cfg)
			if err := svc.Login(ctx, localUnlockLogin(env)); err != nil {
				t.Fatal(err)
			}
			after, err := cfg.Store.LoadSnapshot(cfg.AccountID)
			if err != nil {
				t.Fatal(err)
			}
			if before.ProtectedKey != after.ProtectedKey || after.LocalUnlock != nil {
				t.Fatal("fresh sign-in must use the same account key without inheriting enrollment")
			}
			svc.Lock()
			if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
				t.Fatalf("orphaned credential worked after sign-in: %v", err)
			}
		})
	}
}

func TestLocalUnlockEnrollmentSurvivesInPlaceSignInAndKeyringOutage(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, env.password, pin); err != nil {
		t.Fatal(err)
	}
	if err := svc.forceSync(ctx); err != nil {
		t.Fatal(err)
	}
	svc.Lock()
	if err := svc.Login(ctx, localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	svc.Lock()

	available := false
	cfg.LocalUnlockStore = func() (keyring.Store, error) {
		if !available {
			return nil, keyring.ErrUnavailable
		}
		return ring, nil
	}
	svc = openLocalUnlockFixture(t, cfg)
	if status, err := svc.LocalUnlockStatus(); err != nil || !status.Enabled {
		t.Fatalf("local unlock at startup = %+v, %v", status, err)
	}
	if err := svc.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("unavailable keyring: %v", err)
	}
	available = true
	if err := svc.UnlockWithLocalCredential(ctx, pin); err != nil {
		t.Fatalf("retry after keyring recovered: %v", err)
	}
}

type blockingLocalKeyring struct {
	*keyring.Memory
	beforeSet    func()
	beforeDelete func() error
}

func (r *blockingLocalKeyring) Set(service, account string, value []byte) error {
	if r.beforeSet != nil {
		r.beforeSet()
	}
	return r.Memory.Set(service, account, value)
}

func (r *blockingLocalKeyring) Delete(service, account string) error {
	if r.beforeDelete != nil {
		if err := r.beforeDelete(); err != nil {
			return err
		}
	}
	return r.Memory.Delete(service, account)
}

func awaitLocalUnlockTest[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(5 * time.Second):
		t.Fatal("local unlock operation blocked")
		var zero T
		return zero
	}
}

func TestLocalUnlockLockRevokesPendingReplacement(t *testing.T) {
	ctx := context.Background()
	ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
	cfg, svc, env := localUnlockFixture(t, ring)
	oldPIN, newPIN := []byte("012345"), []byte("234567")
	if err := svc.SetLocalUnlockPassword(ctx, env.password, oldPIN); err != nil {
		t.Fatal(err)
	}
	staged, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	ring.beforeSet = func() {
		close(staged)
		<-resume
	}
	done := make(chan error, 1)
	go func() { done <- svc.SetLocalUnlockPassword(ctx, env.password, newPIN) }()
	awaitLocalUnlockTest(t, staged)
	locked := make(chan struct{})
	go func() { svc.Lock(); close(locked) }()
	awaitLocalUnlockTest(t, locked)
	release()
	if err := awaitLocalUnlockTest(t, done); !errors.Is(err, ErrLocked) {
		t.Fatalf("replacement returned %v after lock", err)
	}
	ring.beforeSet = nil
	if ring.Len() != 1 {
		t.Fatal("uncommitted candidate was left in the keyring")
	}
	reopened := openLocalUnlockFixture(t, cfg)
	if err := reopened.UnlockWithLocalCredential(ctx, newPIN); !errors.Is(err, ErrLocalUnlockInvalid) {
		t.Fatalf("replacement PIN became active: %v", err)
	}
	if err := reopened.UnlockWithLocalCredential(ctx, oldPIN); err != nil {
		t.Fatalf("original PIN no longer works: %v", err)
	}
}

func TestLocalUnlockDisableCommitsBeforeKeyringCleanup(t *testing.T) {
	ctx := context.Background()
	ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
	cfg, svc, env := localUnlockFixture(t, ring)
	pin := []byte("012345")
	if err := svc.SetLocalUnlockPassword(ctx, env.password, pin); err != nil {
		t.Fatal(err)
	}
	deleting, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	ring.beforeDelete = func() error {
		close(deleting)
		<-resume
		return nil
	}
	done := make(chan error, 1)
	go func() { done <- svc.DisableLocalUnlock(ctx, env.password) }()
	awaitLocalUnlockTest(t, deleting)
	locked := make(chan struct{})
	go func() { svc.Lock(); close(locked) }()
	awaitLocalUnlockTest(t, locked)
	reopened := openLocalUnlockFixture(t, cfg)
	if err := reopened.UnlockWithLocalCredential(ctx, pin); !errors.Is(err, ErrLocalUnlockUnavailable) {
		t.Fatalf("disabled PIN works while cleanup is pending: %v", err)
	}
	release()
	if err := awaitLocalUnlockTest(t, done); err != nil {
		t.Fatalf("cleanup did not remove the old record: %v", err)
	}
	if status, err := svc.LocalUnlockStatus(); err != nil || status.RevocationPending {
		t.Fatalf("cleanup left pending revocation: %+v, %v", status, err)
	}
}

func TestValidateLocalUnlockPassword(t *testing.T) {
	for _, test := range []struct {
		password string
		valid    bool
	}{
		{"012345", true},
		{"0123456789012", true},
		{"coffee", true},
		{"钥匙放心使用", true},
		{"  abcdef  ", true},
		{strings.Repeat("界", 128), true},
		{"12345", false},
		{" abcde ", false},
		{"        ", false},
		{strings.Repeat("界", 129), false},
		{"abcdef\xff", false},
	} {
		if got := ValidateLocalUnlockPassword([]byte(test.password)) == nil; got != test.valid {
			t.Errorf("valid(%q) = %t, want %t", test.password, got, test.valid)
		}
	}
}

func TestLocalUnlockExistingEnrollments(t *testing.T) {
	ctx := context.Background()
	for _, legacy := range []struct {
		kind     string
		password string
	}{
		{"pin", "012345"},
		{"password", "  abc   "}, // The previous minimum counted surrounding spaces.
	} {
		t.Run(legacy.kind, func(t *testing.T) {
			ring := keyring.NewMemory()
			cfg, svc, env := localUnlockFixture(t, ring)
			snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
			if err != nil {
				t.Fatal(err)
			}
			enrollment := &store.LocalUnlockEnrollment{
				ID: rand.Text(), Kind: legacy.kind, Binding: localUnlockBinding(snap),
			}
			raw := env.userKey.Bytes()
			defer clear(raw[:])
			record, err := sealLocalUnlock(enrollment, raw[:], []byte(legacy.password))
			if err != nil {
				t.Fatal(err)
			}
			if err := saveLocalUnlock(ring, enrollment.ID, &record); err != nil {
				t.Fatal(err)
			}
			snap.LocalUnlock = enrollment
			svc.Lock()
			if err := cfg.Store.SaveSnapshot(snap); err != nil {
				t.Fatal(err)
			}
			svc = openLocalUnlockFixture(t, cfg)
			if status, err := svc.LocalUnlockStatus(); err != nil || !status.Enabled {
				t.Fatalf("existing enrollment advertised = %+v, %v", status, err)
			}
			if err := svc.UnlockWithLocalCredential(ctx, []byte(legacy.password)); err != nil {
				t.Fatalf("existing credential failed: %v", err)
			}
		})
	}
}

func TestLocalUnlockRestoredSnapshotCannotUseRevokedPassword(t *testing.T) {
	ctx := context.Background()
	for _, replace := range []bool{false, true} {
		name := "disable"
		if replace {
			name = "replace"
		}
		t.Run(name, func(t *testing.T) {
			ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
			cfg, svc, env := localUnlockFixture(t, ring)
			oldPassword := []byte("012345")
			if err := svc.SetLocalUnlockPassword(ctx, env.password, oldPassword); err != nil {
				t.Fatal(err)
			}
			oldSnapshot, err := cfg.Store.LoadSnapshot(cfg.AccountID)
			if err != nil {
				t.Fatal(err)
			}
			id := oldSnapshot.LocalUnlock.ID
			denied := errors.New("deletion denied")
			ring.beforeDelete = func() error { return denied }
			if replace {
				err = svc.SetLocalUnlockPassword(ctx, env.password, []byte("coffee"))
			} else {
				err = svc.DisableLocalUnlock(ctx, env.password)
			}
			if !errors.Is(err, ErrLocalUnlockRevocationPending) || !errors.Is(err, denied) {
				t.Fatalf("failed cleanup was not reported: %v", err)
			}
			if _, err := ring.Get(localUnlockServiceName, id); err != nil {
				t.Fatalf("expected the old envelope to still exist: %v", err)
			}
			backup := cfg
			backup.Store = store.NewFileStore(t.TempDir())
			if err := backup.Store.SaveSnapshot(oldSnapshot); err != nil {
				t.Fatal(err)
			}
			restored := openLocalUnlockFixture(t, backup)
			if err := restored.UnlockWithLocalCredential(ctx, oldPassword); !errors.Is(err, ErrLocalUnlockUnavailable) {
				t.Fatalf("restored snapshot accepted a revoked password: %v", err)
			}

			svc.Lock()
			svc = openLocalUnlockFixture(t, cfg)
			if status, err := svc.LocalUnlockStatus(); err != nil || status.Enabled != replace || !status.RevocationPending {
				t.Fatalf("pending cleanup after restart = %+v, %v", status, err)
			}
			if err := svc.UnlockWithPassword(ctx, env.password); err != nil {
				t.Fatal(err)
			}
			ring.beforeDelete = nil
			if err := svc.RetryLocalUnlockRevocation(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := ring.Get(localUnlockServiceName, id); !errors.Is(err, keyring.ErrNotFound) {
				t.Fatalf("retry did not remove the envelope: %v", err)
			}
			if _, err := ring.Get(localUnlockRevocationService, id); err != nil {
				t.Fatalf("trusted revocation was lost: %v", err)
			}
			if status, err := svc.LocalUnlockStatus(); err != nil || status.Enabled != replace || status.RevocationPending {
				t.Fatalf("status after cleanup = %+v, %v", status, err)
			}
		})
	}
}

func TestLocalUnlockLateLogoutPreservesNewSignIn(t *testing.T) {
	ctx := context.Background()
	ring := &blockingLocalKeyring{Memory: keyring.NewMemory()}
	cfg, svc, env := localUnlockFixture(t, ring)
	cfg.Secrets = newMemSecretStore()
	svc = openLocalUnlockFixture(t, cfg)
	if err := svc.Login(ctx, localUnlockLogin(env)); err != nil {
		t.Fatal(err)
	}
	if err := svc.SetLocalUnlockPassword(ctx, env.password, []byte("012345")); err != nil {
		t.Fatal(err)
	}

	deleting, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	ring.beforeDelete = func() error {
		close(deleting)
		<-resume
		return nil
	}
	logoutDone := make(chan error, 1)
	go func() { logoutDone <- svc.Logout(ctx, cfg.Secrets) }()
	awaitLocalUnlockTest(t, deleting)
	loginDone := make(chan error, 1)
	go func() { loginDone <- svc.Login(ctx, localUnlockLogin(env)) }()
	if err := awaitLocalUnlockTest(t, loginDone); err != nil {
		t.Fatalf("sign-in during old app password cleanup: %v", err)
	}
	release()
	if err := awaitLocalUnlockTest(t, logoutDone); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.loadRefreshToken(cfg.AccountID, env.server.URL); err != nil {
		t.Fatalf("late logout removed the new refresh token: %v", err)
	}
	if svc.TrustedServerURL(cfg.AccountID) != env.server.URL || svc.Status() != StatusUnlocked {
		t.Fatal("late logout changed the new sign-in")
	}
}

func TestLocalUnlockRetryWritesRevocationAfterKeyringRecovers(t *testing.T) {
	ctx := context.Background()
	ring := keyring.NewMemory()
	cfg, svc, env := localUnlockFixture(t, ring)
	if err := svc.SetLocalUnlockPassword(ctx, env.password, []byte("coffee")); err != nil {
		t.Fatal(err)
	}
	snap, err := cfg.Store.LoadSnapshot(cfg.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	ring.Fail = keyring.ErrUnavailable
	if err := svc.DisableLocalUnlock(ctx, env.password); !errors.Is(err, ErrLocalUnlockRevocationPending) {
		t.Fatalf("unavailable keyring was not reported as pending: %v", err)
	}
	ring.Fail = nil
	if status, err := svc.LocalUnlockStatus(); err != nil || status.Enabled || !status.RevocationPending {
		t.Fatalf("app password status after failed revocation = %+v, %v", status, err)
	}
	if err := svc.RetryLocalUnlockRevocation(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ring.Get(localUnlockRevocationService, snap.LocalUnlock.ID); err != nil {
		t.Fatalf("retry did not persist the revocation: %v", err)
	}
}
