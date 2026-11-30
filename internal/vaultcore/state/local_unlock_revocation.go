package state

import (
	"context"
	"errors"
	"fmt"

	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/store"
)

var ErrLocalUnlockRevocationPending = errors.New("state: previous local unlock credential still needs keyring cleanup")

const localUnlockRevocationService = "GoVault Local Unlock Revocation"

func checkLocalUnlockRevocation(ring keyring.Store, id string) error {
	_, err := ring.Get(localUnlockRevocationService, id)
	switch {
	case errors.Is(err, keyring.ErrNotFound):
		return nil
	case err == nil:
		return ErrLocalUnlockUnavailable
	default:
		// A keyring outage must not make a revoked envelope usable.
		return err
	}
}

func (s *Service) revokeLocalUnlock(id string) error {
	if id == "" {
		return nil
	}
	s.localUnlockMu.Lock()
	defer s.localUnlockMu.Unlock()
	ring, err := s.localUnlockStore()
	if err != nil {
		return err
	}
	// Keep the marker even after deleting the envelope. A stale process
	// or restored snapshot may still hold its ID and encrypted record.
	if err := ring.Set(localUnlockRevocationService, id, []byte{1}); err != nil {
		return err
	}
	return ring.Delete(localUnlockServiceName, id)
}

func (s *Service) revokeSnapshotLocalUnlock(snap *store.Snapshot) error {
	if snap == nil {
		return nil
	}
	err := s.revokeLocalUnlock(snap.LocalUnlockRevocation)
	if snap.LocalUnlock != nil {
		err = errors.Join(err, s.revokeLocalUnlock(snap.LocalUnlock.ID))
	}
	return err
}

func (s *Service) RetryLocalUnlockRevocation(ctx context.Context) error {
	gen := s.attemptFrom(ctx)
	s.mu.RLock()
	snap := s.snapshot
	current := s.status == StatusUnlocked && s.sessionGen == gen
	s.mu.RUnlock()
	if !current || snap == nil {
		return ErrLocked
	}
	return s.finishLocalUnlockRevocation(snap.AccountID, snap.LocalUnlockRevocation)
}

func (s *Service) finishLocalUnlockRevocation(accountID, id string) error {
	if id == "" {
		return nil
	}
	if err := s.revokeLocalUnlock(id); err != nil {
		return fmt.Errorf("%w: %w", ErrLocalUnlockRevocationPending, err)
	}

	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snapshot == nil || s.accountID != accountID || s.snapshot.LocalUnlockRevocation != id {
		return nil
	}
	updated := *s.snapshot
	updated.LocalUnlockRevocation = ""
	if err := s.cfg.Store.SaveSnapshot(&updated); err != nil {
		return fmt.Errorf("%w: %w", ErrLocalUnlockRevocationPending, err)
	}
	s.snapshot = &updated
	s.snapSeq++
	return nil
}
