package state

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/store"
)

var (
	ErrLocalUnlockUnavailable = errors.New("state: local unlock unavailable")
	ErrLocalUnlockInvalid     = errors.New("state: invalid local unlock credential")
	ErrLocalUnlockRetry       = errors.New("state: too many local unlock attempts")
)

// LocalUnlockService is the optional desktop capability for configuring
// and using a device-local credential.
type LocalUnlockService interface {
	LocalUnlockStatus() (LocalUnlockStatus, error)
	SetLocalUnlockPassword(ctx context.Context, masterPassword, password []byte) error
	DisableLocalUnlock(ctx context.Context, masterPassword []byte) error
	RetryLocalUnlockRevocation(ctx context.Context) error
	UnlockWithLocalCredential(ctx context.Context, credential []byte) error
}

type LocalUnlockStatus struct {
	Enabled           bool
	RevocationPending bool
}

const (
	localUnlockServiceName = "GoVault Local Unlock"
	localUnlockVersion     = 1
	localUnlockAttempts    = 5
	localUnlockRetryDelay  = 30 * time.Second
	localUnlockMinChars    = 6
	localUnlockMaxChars    = 128
	// The kind is part of the envelope's authenticated data. Keep opening
	// PIN enrollments made by builds that offered two separate modes.
	localUnlockPasswordKind  = "password"
	legacyLocalUnlockPINKind = "pin"
)

// Only the OS credential store holds this envelope. The vault cache alone
// therefore cannot be used to test guesses at a short PIN.
type localUnlockRecord struct {
	Version    int       `json:"version"`
	Salt       []byte    `json:"salt"`
	SealedKey  []byte    `json:"key"`
	Attempts   int       `json:"attempts,omitempty"`
	RetryAfter time.Time `json:"retryAfter,omitzero"`
}

func ValidateLocalUnlockPassword(password []byte) error {
	if !utf8.Valid(password) || utf8.RuneCount(password) > localUnlockMaxChars ||
		utf8.RuneCount(bytes.TrimSpace(password)) < localUnlockMinChars {
		return ErrLocalUnlockInvalid
	}
	return nil
}

// Bind the key to the account, server, and encrypted user key from
// enrollment. A vault whose server-side key changed needs fresh enrollment.
func localUnlockBinding(snap *store.Snapshot) [32]byte {
	return sha256.Sum256(fmt.Appendf(nil, "%q %q %q", snap.AccountID, serverOrigin(snap.ServerURL), snap.ProtectedKey))
}

func validLocalUnlock(snap *store.Snapshot) *store.LocalUnlockEnrollment {
	enrollment := snap.LocalUnlock
	if enrollment == nil || enrollment.ID == "" ||
		(enrollment.Kind != localUnlockPasswordKind && enrollment.Kind != legacyLocalUnlockPINKind) ||
		enrollment.Binding != localUnlockBinding(snap) {
		return nil
	}
	return enrollment
}

func localUnlockAD(enrollment *store.LocalUnlockEnrollment) []byte {
	return fmt.Appendf(nil, "govault/local-unlock/%d/%q/%q/%x", localUnlockVersion, enrollment.ID, enrollment.Kind, enrollment.Binding)
}

func (r *localUnlockRecord) deriveKey(credential []byte) ([32]byte, error) {
	return crypto.DeriveKeyFromPassword(credential, string(r.Salt), crypto.KDFConfig{
		Type: crypto.KDFArgon2id, Iterations: 3, MemoryMB: 64, Parallelism: 4,
	})
}

func snapshotUserKey(snap *store.Snapshot, masterPassword []byte) (*crypto.SymmetricKey, error) {
	masterKey, err := crypto.DeriveKeyFromPassword(masterPassword, snap.EffectiveKDFSalt(), snap.KDF)
	if err != nil {
		return nil, err
	}
	defer clear(masterKey[:])
	return crypto.DecryptUserKey(snap.ProtectedKey, masterKey)
}

func (s *Service) LocalUnlockStatus() (LocalUnlockStatus, error) {
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return LocalUnlockStatus{}, err
	}
	return LocalUnlockStatus{Enabled: validLocalUnlock(snap) != nil, RevocationPending: snap.LocalUnlockRevocation != ""}, nil
}

// retainLocalUnlock carries forward the enrollment on an in-place sign-in.
// A new sign-in after logout has no active snapshot to copy it from, even
// if the keyring or disk still holds data that logout failed to remove.
func (s *Service) retainLocalUnlock(snap *store.Snapshot, gen uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.status != StatusLocked || s.sessionGen != gen || s.snapshot == nil {
		return
	}
	if s.snapshot.AccountID == snap.AccountID && serverOrigin(s.snapshot.ServerURL) == serverOrigin(snap.ServerURL) {
		snap.LocalUnlockRevocation = s.snapshot.LocalUnlockRevocation
	}
	if enrollment := validLocalUnlock(s.snapshot); enrollment != nil && enrollment.Binding == localUnlockBinding(snap) {
		snap.LocalUnlock = enrollment
	}
}

func (s *Service) saveLoginSnapshot(snap *store.Snapshot, gen uint64) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	if s.attemptGen() != gen {
		return ErrLocked
	}
	s.retainLocalUnlock(snap, gen)
	return s.cfg.Store.SaveSnapshot(snap)
}

func (s *Service) SetLocalUnlockPassword(ctx context.Context, masterPassword, password []byte) error {
	if err := ValidateLocalUnlockPassword(password); err != nil {
		return err
	}
	return s.configureLocalUnlock(ctx, masterPassword, password)
}

func (s *Service) DisableLocalUnlock(ctx context.Context, masterPassword []byte) error {
	return s.configureLocalUnlock(ctx, masterPassword, nil)
}

// The master password authorizes a snapshot change. A non-nil password
// also stages a new envelope in the keyring before publishing its ID.
func (s *Service) configureLocalUnlock(ctx context.Context, masterPassword, password []byte) error {
	gen := s.attemptFrom(ctx)
	s.mu.RLock()
	if s.status != StatusUnlocked || s.sessionGen != gen || s.snapshot == nil || s.userKey == nil {
		s.mu.RUnlock()
		return ErrLocked
	}
	snap := s.snapshot
	if snap.LocalUnlockRevocation != "" {
		s.mu.RUnlock()
		return ErrLocalUnlockRevocationPending
	}
	active := s.userKey.Bytes()
	s.mu.RUnlock()
	defer clear(active[:])

	verified, err := snapshotUserKey(snap, masterPassword)
	if err != nil {
		return err
	}
	raw := verified.Bytes()
	verified.Zero()
	defer clear(raw[:])
	matches := subtle.ConstantTimeCompare(raw[:], active[:]) == 1
	clear(active[:])
	if !matches {
		return ErrAccountChanged
	}
	var candidate *store.LocalUnlockEnrollment
	var record localUnlockRecord
	if password != nil {
		candidate = &store.LocalUnlockEnrollment{ID: rand.Text(), Kind: localUnlockPasswordKind, Binding: localUnlockBinding(snap)}
		record, err = sealLocalUnlock(candidate, raw[:], password)
	}
	clear(raw[:])
	if err != nil {
		return err
	}
	if candidate != nil {
		if err := s.stageLocalUnlock(candidate.ID, &record); err != nil {
			return err
		}
	}
	if err := s.commitLocalUnlock(snap, gen, candidate); err != nil {
		if candidate != nil {
			if ring, ringErr := s.localUnlockStore(); ringErr == nil {
				_ = ring.Delete(localUnlockServiceName, candidate.ID)
			}
		}
		return err
	}
	if snap.LocalUnlock != nil {
		return s.finishLocalUnlockRevocation(snap.AccountID, snap.LocalUnlock.ID)
	}
	return nil
}

func sealLocalUnlock(candidate *store.LocalUnlockEnrollment, raw, credential []byte) (localUnlockRecord, error) {
	record := localUnlockRecord{Version: localUnlockVersion, Salt: make([]byte, 32)}
	if _, err := rand.Read(record.Salt); err != nil {
		return record, err
	}
	key, err := record.deriveKey(credential)
	if err != nil {
		return record, err
	}
	defer clear(key[:])
	record.SealedKey, err = crypto.Seal(key, raw, localUnlockAD(candidate))
	return record, err
}

func (s *Service) stageLocalUnlock(id string, record *localUnlockRecord) error {
	ring, err := s.localUnlockStore()
	if err != nil {
		return err
	}
	if err := saveLocalUnlock(ring, id, record); err != nil {
		_ = ring.Delete(localUnlockServiceName, id)
		return err
	}
	return nil
}

func (s *Service) commitLocalUnlock(original *store.Snapshot, gen uint64, enrollment *store.LocalUnlockEnrollment) error {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status != StatusUnlocked || s.sessionGen != gen || s.snapshot == nil {
		return ErrLocked
	}
	if s.snapshot.LocalUnlock != original.LocalUnlock || s.snapshot.LocalUnlockRevocation != "" ||
		localUnlockBinding(s.snapshot) != localUnlockBinding(original) {
		return ErrAccountChanged
	}
	// Only a local disk write happens under the session lock. Any system
	// credential prompt has already finished, and lock can revoke the
	// candidate while that prompt is open.
	updated := *s.snapshot
	updated.LocalUnlock = enrollment
	if original.LocalUnlock != nil {
		updated.LocalUnlockRevocation = original.LocalUnlock.ID
	}
	if err := s.cfg.Store.SaveSnapshot(&updated); err != nil {
		return err
	}
	s.snapshot = &updated
	s.snapSeq++
	return nil
}

func (s *Service) UnlockWithLocalCredential(ctx context.Context, credential []byte) error {
	gen := s.attemptFrom(ctx)
	snap, err := s.loadCurrentSnapshot()
	if err != nil {
		return err
	}
	key, err := s.openLocalUnlock(snap, gen, credential)
	if err != nil {
		return err
	}
	defer key.Zero()
	return s.unlockSnapshot(key, gen, snap)
}

func (s *Service) openLocalUnlock(snap *store.Snapshot, gen uint64, credential []byte) (*crypto.SymmetricKey, error) {
	enrollment := validLocalUnlock(snap)
	if enrollment == nil {
		return nil, ErrLocalUnlockUnavailable
	}
	// Serialize attempts and deletion. A sleep or lock can still revoke
	// the attempt while the KDF or keyring is busy.
	s.localUnlockMu.Lock()
	defer s.localUnlockMu.Unlock()
	s.mu.RLock()
	current := s.status == StatusLocked && s.sessionGen == gen
	s.mu.RUnlock()
	if !current {
		return nil, ErrLocked
	}
	ring, err := s.localUnlockStore()
	if err != nil {
		return nil, err
	}
	if err := checkLocalUnlockRevocation(ring, enrollment.ID); err != nil {
		return nil, err
	}
	record, err := loadLocalUnlock(ring, enrollment.ID)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil, ErrLocalUnlockUnavailable
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(record.RetryAfter) {
		return nil, ErrLocalUnlockRetry
	}
	// New password rules apply only at setup. Existing envelopes may hold
	// passwords whose minimum length included surrounding spaces.
	if len(credential) == 0 || len(credential) > localUnlockMaxChars*utf8.UTFMax {
		return nil, ErrLocalUnlockInvalid
	}

	// Persist the attempt before guessing so quitting or a failed write
	// cannot bypass the cooldown.
	record.Attempts++
	if record.Attempts == localUnlockAttempts {
		record.Attempts = 0
		record.RetryAfter = now.Add(localUnlockRetryDelay)
	}
	if err := saveLocalUnlock(ring, enrollment.ID, &record); err != nil {
		return nil, err
	}

	key, err := record.deriveKey(credential)
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	raw, err := crypto.Open(key, record.SealedKey, localUnlockAD(enrollment))
	if errors.Is(err, crypto.ErrSealOpen) {
		if now.Before(record.RetryAfter) {
			return nil, ErrLocalUnlockRetry
		}
		return nil, ErrLocalUnlockInvalid
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	record.Attempts, record.RetryAfter = 0, time.Time{}
	if err := saveLocalUnlock(ring, enrollment.ID, &record); err != nil {
		return nil, err
	}
	if err := checkLocalUnlockRevocation(ring, enrollment.ID); err != nil {
		return nil, err
	}
	return crypto.SymmetricKeyFromBytes(raw)
}

func loadLocalUnlock(ring keyring.Store, id string) (localUnlockRecord, error) {
	var record localUnlockRecord
	data, err := ring.Get(localUnlockServiceName, id)
	if err != nil {
		return record, err
	}
	if json.Unmarshal(data, &record) != nil || record.Version != localUnlockVersion ||
		len(record.Salt) != 32 || len(record.SealedKey) != 64+12+16 || record.Attempts < 0 || record.Attempts >= localUnlockAttempts {
		return localUnlockRecord{}, ErrLocalUnlockUnavailable
	}
	return record, nil
}

func saveLocalUnlock(ring keyring.Store, id string, record *localUnlockRecord) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return ring.Set(localUnlockServiceName, id, data)
}

func (s *Service) localUnlockStore() (keyring.Store, error) {
	if s.cfg.LocalUnlockStore == nil {
		return nil, ErrLocalUnlockUnavailable
	}
	ring, err := s.cfg.LocalUnlockStore()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrLocalUnlockUnavailable, err)
	}
	return ring, nil
}
