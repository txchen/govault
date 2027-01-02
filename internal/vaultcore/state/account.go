package state

import (
	"crypto/rsa"
	"encoding/json"
	"reflect"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

// Preserve the exact encrypted account JSON, including future properties,
// in snapshots. Project only the parts needed for verification.
type accountKeys struct {
	PublicKeyEncryptionKeyPair struct{ WrappedPrivateKey, PublicKey, SignedPublicKey string }
	SignatureKeyPair           struct{ WrappedSigningKey, VerifyingKey string }
	SecurityState              struct {
		SecurityState   string
		SecurityVersion *int
	}
}

func wrappedPrivateKey(p *api.Profile) string {
	var keys accountKeys
	_ = json.Unmarshal(p.AccountKeys, &keys)
	if s := keys.PublicKeyEncryptionKeyPair.WrappedPrivateKey; s != "" {
		return s
	}
	if p.PrivateKey != nil {
		return *p.PrivateKey
	}
	return ""
}

func accountPrivate(resp *api.SyncResponse, key *crypto.SymmetricKey) (*rsa.PrivateKey, error) {
	p := &resp.Profile
	if p.ForcePasswordReset {
		return nil, ErrSSOForcePasswordReset
	}
	var keys accountKeys
	if len(p.AccountKeys) > 0 && json.Unmarshal(p.AccountKeys, &keys) != nil {
		return nil, crypto.ErrAccountState
	}
	pair, sign, security := keys.PublicKeyEncryptionKeyPair, keys.SignatureKeyPair, keys.SecurityState
	private := wrappedPrivateKey(p)
	if p.PrivateKey != nil && *p.PrivateKey != "" && *p.PrivateKey != private {
		return nil, crypto.ErrAccountState
	}
	if key.IsXAES() {
		if !strings.HasPrefix(private, "7.") {
			return nil, crypto.ErrAccountState
		}
		return crypto.VerifyAccountState(key, crypto.AccountState{
			Private: private, Signing: sign.WrappedSigningKey, Verifying: sign.VerifyingKey,
			Public: pair.PublicKey, SignedPublic: pair.SignedPublicKey,
			Security: security.SecurityState, Version: security.SecurityVersion,
		})
	}
	if strings.HasPrefix(private, "7.") || sign.WrappedSigningKey != "" || security.SecurityState != "" ||
		security.SecurityVersion != nil && *security.SecurityVersion >= 2 || pair.SignedPublicKey != "" {
		return nil, crypto.ErrAccountState
	}
	if private == "" || len(p.Organizations) == 0 {
		return nil, nil
	}
	// Legacy personal access never depended on organization availability.
	priv, _ := crypto.DecryptPrivateKey(private, key)
	return priv, nil
}

func decryption(resp *api.SyncResponse) (api.UserDecryptionOptions, error) {
	var opt api.UserDecryptionOptions
	if len(resp.UserDecryption) > 0 && json.Unmarshal(resp.UserDecryption, &opt) != nil {
		return opt, crypto.ErrAccountState
	}
	return opt, nil
}

// Resolve an existing upgrade only by both authenticated reciprocal wraps.
// Never try arbitrary generations on vault data.
func resolveGeneration(resp *api.SyncResponse, k *crypto.SymmetricKey) error {
	opt, err := decryption(resp)
	if err != nil {
		return err
	}
	if k == nil || k.ID() == "" {
		return crypto.ErrInvalidKeyLength
	}
	originalID := k.ID()
	oldID := ""
	if t := opt.Upgrade; t != nil {
		first, second := t.WrappedUserKey2, t.WrappedUserKey1
		if k.IsXAES() {
			first, second = second, first
		}
		other, err := crypto.UnwrapKey(first, k)
		if err != nil {
			return err
		}
		defer other.Zero()
		if other.IsXAES() == k.IsXAES() {
			return crypto.ErrAccountState
		}
		back, err := crypto.UnwrapKey(second, other)
		if err != nil {
			return err
		}
		defer back.Zero()
		if !k.Equal(back) {
			return crypto.ErrAccountState
		}
		oldID = other.ID()
		if !k.IsXAES() {
			oldID = originalID
			*k = *other
		}
	}
	if opt.UserKeyID != "" && opt.UserKeyID != k.ID() {
		return crypto.ErrAccountState
	}
	if u := opt.MasterPasswordUnlock; u != nil && u.ContainedKeyID != "" && u.ContainedKeyID != k.ID() && u.ContainedKeyID != oldID {
		return crypto.ErrAccountState
	}
	return nil
}

// CheckAccount authenticates a restored session, even when the cached
// vault contains no protected items or folders.
func CheckAccount(snap *store.Snapshot, k *crypto.SymmetricKey) error {
	var resp api.SyncResponse
	if json.Unmarshal(snap.RawSyncJSON, &resp) != nil {
		return crypto.ErrAccountState
	}
	if resp.Profile.ID != "" && resp.Profile.ID != snap.AccountID && snap.AccountID != snap.Email {
		return ErrDifferentAccount
	}
	if err := resolveGeneration(&resp, k); err != nil {
		return err
	}
	priv, err := accountPrivate(&resp, k)
	crypto.ZeroPrivateKey(priv)
	return err
}

// VerifySnapshot checks an unlocked CLI session before publication, including
// empty vaults. On a verified reciprocal upgrade the owned key is promoted.
func VerifySnapshot(snap *store.Snapshot, k *crypto.SymmetricKey) error {
	var resp api.SyncResponse
	if json.Unmarshal(snap.RawSyncJSON, &resp) != nil {
		return crypto.ErrAccountState
	}
	if resp.Profile.ID != "" && resp.Profile.ID != snap.AccountID {
		return ErrDifferentAccount
	}
	data, err := decryptSyncResponse(&resp, k)
	if err != nil {
		return err
	}
	data.zero()
	return nil
}

// RefreshUnlock keeps a token-only signed state across syncs that omit
// accountKeys. A changed key generation must provide its own evidence.
func RefreshUnlock(snap *store.Snapshot, resp *api.SyncResponse, raw []byte) error {
	previous := snap.ProtectedKey
	if err := ResolveUnlock(snap, resp, nil); err != nil {
		return err
	}
	if len(resp.Profile.AccountKeys) == 0 && snap.ProtectedKey == previous {
		var old struct{ Profile api.Profile }
		if json.Unmarshal(snap.RawSyncJSON, &old) == nil && old.Profile.ID == resp.Profile.ID && strings.HasPrefix(wrappedPrivateKey(&old.Profile), "7.") {
			resp.Profile.AccountKeys = old.Profile.AccountKeys
			var err error
			raw, err = json.Marshal(resp)
			if err != nil {
				return err
			}
		}
	}
	snap.RawSyncJSON = raw
	return nil
}

func resolveAccountKeys(resp *api.SyncResponse, tok *api.TokenResponse) error {
	if len(tok.AccountKeys) > 0 && string(tok.AccountKeys) != "null" {
		if len(resp.Profile.AccountKeys) == 0 || string(resp.Profile.AccountKeys) == "null" {
			resp.Profile.AccountKeys = tok.AccountKeys
		} else {
			var a, b accountKeys
			if json.Unmarshal(tok.AccountKeys, &a) != nil || json.Unmarshal(resp.Profile.AccountKeys, &b) != nil {
				return crypto.ErrAccountState
			}
			if a.PublicKeyEncryptionKeyPair.WrappedPrivateKey != b.PublicKeyEncryptionKeyPair.WrappedPrivateKey ||
				a.PublicKeyEncryptionKeyPair.SignedPublicKey != b.PublicKeyEncryptionKeyPair.SignedPublicKey ||
				a.SignatureKeyPair.WrappedSigningKey != b.SignatureKeyPair.WrappedSigningKey ||
				a.SecurityState.SecurityState != b.SecurityState.SecurityState ||
				conflicting(a.PublicKeyEncryptionKeyPair.PublicKey, b.PublicKeyEncryptionKeyPair.PublicKey) ||
				conflicting(a.SignatureKeyPair.VerifyingKey, b.SignatureKeyPair.VerifyingKey) ||
				a.SecurityState.SecurityVersion != nil && b.SecurityState.SecurityVersion != nil && *a.SecurityState.SecurityVersion != *b.SecurityState.SecurityVersion {
				return crypto.ErrAccountState
			}
		}
	}
	if tok.PrivateKey != "" {
		if v := wrappedPrivateKey(&resp.Profile); v != "" && v != tok.PrivateKey {
			return crypto.ErrAccountState
		}
		if resp.Profile.PrivateKey == nil {
			resp.Profile.PrivateKey = &tok.PrivateKey
		}
	}

	return nil
}

func conflicting(a, b string) bool { return a != "" && b != "" && a != b }

// Select one coherent unlock tuple. Only copy encrypted unlock fields
// absent from sync, never the entire response or unrelated grants.
func resolveOptions(resp *api.SyncResponse, opt, t *api.UserDecryptionOptions) (*api.MasterPasswordUnlock, error) {
	u := opt.MasterPasswordUnlock
	if t.Upgrade != nil && opt.Upgrade != nil && *t.Upgrade != *opt.Upgrade {
		return nil, crypto.ErrAccountState
	}
	if a := t.MasterPasswordUnlock; a != nil && u != nil {
		if conflicting(a.ContainedKeyID, u.ContainedKeyID) || conflicting(a.Salt, u.Salt) {
			return nil, crypto.ErrAccountState
		}
		if a.KDF != nil && u.KDF != nil && !reflect.DeepEqual(a.KDF, u.KDF) {
			return nil, crypto.ErrAccountState
		}
		// The wrappers and any overlapping fields must agree. Either
		// projection can omit the salt or KDF of the same unlock record.
		selected := *u
		if selected.KDF == nil {
			selected.KDF = a.KDF
		}
		if selected.Salt == "" {
			selected.Salt = a.Salt
		}
		u = &selected
	}
	if conflicting(t.UserKeyID, opt.UserKeyID) {
		return nil, crypto.ErrAccountState
	}
	if u == nil {
		u = t.MasterPasswordUnlock
	}
	var m map[string]json.RawMessage
	if len(resp.UserDecryption) > 0 {
		if json.Unmarshal(resp.UserDecryption, &m) != nil {
			return nil, crypto.ErrAccountState
		}
	}
	if m == nil {
		m = map[string]json.RawMessage{}
	}
	if opt.UserKeyID == "" && t.UserKeyID != "" {
		m["userKeyId"], _ = json.Marshal(t.UserKeyID)
	}
	if opt.Upgrade == nil && t.Upgrade != nil {
		m["v2UpgradeToken"], _ = json.Marshal(t.Upgrade)
	}
	if u != nil {
		// Retain the validated generation ID even if it appeared only in
		// the token. Keep sync extensions and the original property spelling.
		name := "masterPasswordUnlock"
		for k := range m {
			if strings.EqualFold(k, name) {
				name = k
				break
			}
		}
		if opt.MasterPasswordUnlock == nil {
			m[name], _ = json.Marshal(u)
		} else if a := t.MasterPasswordUnlock; a != nil && a.ContainedKeyID != "" && opt.MasterPasswordUnlock.ContainedKeyID == "" {
			var fields map[string]json.RawMessage
			if json.Unmarshal(m[name], &fields) != nil || fields == nil {
				return nil, crypto.ErrAccountState
			}
			for k := range fields {
				if strings.EqualFold(k, "containedKeyId") {
					delete(fields, k)
				}
			}
			fields["containedKeyId"], _ = json.Marshal(a.ContainedKeyID)
			m[name], _ = json.Marshal(fields)
		}
	}
	if len(m) > 0 {
		resp.UserDecryption, _ = json.Marshal(m)
	}
	return u, nil
}

// ResolveUnlock reconciles token and sync before a password is used or
// metadata committed. An explicit salt is verbatim, never normalized.
func ResolveUnlock(snap *store.Snapshot, resp *api.SyncResponse, tok *api.TokenResponse) error {
	if resp.Profile.ForcePasswordReset || tok != nil && tok.ForcePasswordReset {
		return ErrSSOForcePasswordReset
	}
	opt, err := decryption(resp)
	if err != nil {
		return err
	}
	u := opt.MasterPasswordUnlock
	if tok != nil {
		if err := resolveAccountKeys(resp, tok); err != nil {
			return err
		}
		if t := tok.UserDecryptionOptions; t != nil {
			u, err = resolveOptions(resp, &opt, t)
			if err != nil {
				return err
			}
		}
	}
	var aliases []string
	if tok != nil {
		aliases = append(aliases, tok.Key)
		if t := tok.UserDecryptionOptions; t != nil && t.MasterPasswordUnlock != nil {
			a := t.MasterPasswordUnlock
			aliases = append(aliases, a.MasterKeyWrappedUserKey, a.MasterKeyEncryptedUserKey)
		}
	}
	aliases = append(aliases, resp.Profile.Key)
	if u := opt.MasterPasswordUnlock; u != nil {
		aliases = append(aliases, u.MasterKeyWrappedUserKey, u.MasterKeyEncryptedUserKey)
	}
	var protected string
	for _, v := range aliases {
		if v != "" {
			if protected != "" && protected != v {
				return crypto.ErrAccountState
			}
			protected = v
		}
	}
	if protected != "" && protected != snap.ProtectedKey {
		// A salt belongs to the wrapped key that supplied it. A sparse
		// refresh can omit a verbatim salt, but rotation must not inherit it.
		snap.ProtectedKey = protected
		snap.KDFSalt = ""
	}
	if snap.ProtectedKey == "" {
		return ErrSSOMasterPasswordRequired
	}
	var cfg *api.MasterPasswordUnlockKDF
	if u != nil {
		cfg = u.KDF
		if u.Salt != "" {
			snap.KDFSalt = u.Salt
		}
	}
	if cfg == nil && tok != nil && tok.KDFIters != 0 {
		cfg = &api.MasterPasswordUnlockKDF{KDFType: tok.KDF, Iterations: tok.KDFIters, Memory: tok.KDFMemory, Parallelism: tok.KDFParallel}
	}
	if cfg == nil && (snap.KDF.Iterations == 0 || tok == nil && resp.Profile.KDFIters != 0) {
		p := resp.Profile
		cfg = &api.MasterPasswordUnlockKDF{KDFType: p.KDF, Iterations: p.KDFIters, Memory: p.KDFMemory, Parallelism: p.KDFParallel}
	}
	if cfg != nil {
		snap.KDF, err = cfg.Config()
		if err != nil {
			return err
		}
	}
	if err := crypto.ValidateKDF(snap.KDF); err != nil {
		return err
	}
	if tok != nil {
		// Only encrypted account material, never the token, belongs on disk.
		snap.RawSyncJSON, err = json.Marshal(resp)
	}
	return err
}
