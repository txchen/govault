package state

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func (s *Service) Login(ctx context.Context, req LoginRequest) (result error) {
	gen := s.attemptFrom(ctx)
	serverURL, email := req.ServerURL, req.Email
	// Sign In Again goes only to the server this account last signed in to,
	// as the secret store records it; nothing, prelogin included, is sent
	// anywhere else.
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(serverURL) {
			return ErrDifferentAccount
		}
	}
	client, kdfCfg, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey[:])

	rememberKey := twoFactorRememberKey(serverURL, email)
	var twoFactor *api.TwoFactorLogin
	usedRemembered := false
	if code := strings.TrimSpace(req.TwoFactorCode); code != "" {
		twoFactor = &api.TwoFactorLogin{Provider: req.TwoFactorProvider, Token: code, Remember: req.RememberDevice}
	} else if s.cfg.Secrets != nil {
		if remembered, ok, _ := s.cfg.Secrets.Get(rememberKey); ok && remembered != "" {
			twoFactor = &api.TwoFactorLogin{Provider: api.TwoFactorRemember, Token: remembered}
			usedRemembered = true
		}
	}

	tok, err := client.LoginPasswordWith(ctx, email, pwHash, api.PasswordLoginOptions{TwoFactor: twoFactor, NewDeviceOTP: req.NewDeviceOTP})
	if err != nil {
		if usedRemembered && errors.Is(err, api.ErrTwoFactorRequired) {
			_ = s.cfg.Secrets.Delete(rememberKey)
		}
		return err
	}

	stage := api.SyncStage
	defer func() { result = api.AfterToken(stage, result) }()
	if tok.ForcePasswordReset {
		return api.AfterToken(api.MetadataStage, ErrSSOForcePasswordReset)
	}
	revDate, _ := client.RevisionDate(ctx, tok.AccessToken)
	resp, raw, err := client.Sync(ctx, tok.AccessToken)
	if err != nil {
		return err
	}
	stage = api.IdentityStage
	accountID := resp.Profile.ID
	if accountID == "" {
		accountID = crypto.NormalizeEmail(email)
	}
	if want := req.SameAccount; want != nil && (want.ID != accountID || serverOrigin(want.ServerURL) != serverOrigin(serverURL)) {
		return ErrDifferentAccount
	}
	if resp.Profile.Email != "" && crypto.NormalizeEmail(resp.Profile.Email) != crypto.NormalizeEmail(email) {
		return ErrDifferentAccount
	}
	if strings.Count(tok.AccessToken, ".") == 2 {
		sub, err := api.TokenSubject(tok.AccessToken)
		if err != nil || sub != accountID {
			return ErrDifferentAccount
		}
	}
	stage = api.MetadataStage
	snap := &store.Snapshot{
		SchemaVersion: store.CurrentSchemaVersion, AccountID: accountID,
		ServerURL: strings.TrimRight(strings.TrimSpace(serverURL), "/"), Email: crypto.NormalizeEmail(email),
		KDF: kdfCfg, RevisionDate: revDate, LastSyncAt: time.Now().UTC(), RawSyncJSON: raw,
	}
	if err := ResolveUnlock(snap, resp, tok); err != nil {
		return err
	}
	if snap.KDF != kdfCfg || snap.EffectiveKDFSalt() != snap.Email {
		clear(masterKey[:])
		masterKey, err = crypto.DeriveKeyFromPassword(req.MasterPassword, snap.EffectiveKDFSalt(), snap.KDF)
		if err != nil {
			return err
		}
	}
	stage = api.UnwrapStage
	userKey, err := crypto.DecryptUserKey(snap.ProtectedKey, masterKey)
	if err != nil {
		return err
	}
	stage = api.AccountStage
	data, err := decryptSyncResponse(resp, userKey)
	if err != nil {
		userKey.Zero()
		if !errors.Is(err, crypto.ErrAccountState) && !errors.Is(err, crypto.ErrUnsupportedFormat) {
			stage = api.DecryptStage
		}
		return err
	}
	committed := false
	defer func() {
		if !committed {
			data.zero()
			userKey.Zero()
		}
	}()
	stage = api.PersistStage
	if err := s.waitForLogoutCleanup(ctx, gen); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err = s.commitLoginDurable(gen, client, accountID, serverURL, email, snap, tok, userKey, data); err != nil {
		return err
	}
	committed = true
	s.notifyStatus(StatusUnlocked, gen+1)
	s.notifyUpdated()
	return nil
}

// LoginSSO exchanges an SSO authorization code and PKCE verifier for a
// signed-in session and saves the encrypted vault snapshot. Because SSO
// does not supply the master password, the vault enters StatusLocked so
// the caller can unlock it with UnlockWithPassword.
func (s *Service) LoginSSO(ctx context.Context, req SSOLoginRequest) (result error) {
	gen := s.attemptFrom(ctx)
	serverURL := req.ServerURL
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(serverURL) {
			return ErrDifferentAccount
		}
	}
	client, err := s.newAPIClient(serverURL)
	if err != nil {
		return err
	}

	var twoFactor *api.TwoFactorLogin
	usedRemembered := false
	rememberKey := ""
	if code := strings.TrimSpace(req.TwoFactorCode); code != "" {
		twoFactor = &api.TwoFactorLogin{Provider: req.TwoFactorProvider, Token: code, Remember: req.RememberDevice}
	} else if s.cfg.Secrets != nil && strings.TrimSpace(req.Email) != "" {
		rememberKey = twoFactorRememberKey(serverURL, req.Email)
		if remembered, ok, _ := s.cfg.Secrets.Get(rememberKey); ok && remembered != "" {
			twoFactor = &api.TwoFactorLogin{Provider: api.TwoFactorRemember, Token: remembered}
			usedRemembered = true
		}
	}

	tok, err := client.LoginSSO(ctx, api.SSOLoginOptions{
		Code:         req.Code,
		CodeVerifier: req.CodeVerifier,
		RedirectURI:  req.RedirectURI,
		TwoFactor:    twoFactor,
	})
	if err != nil {
		if usedRemembered && rememberKey != "" && errors.Is(err, api.ErrTwoFactorRequired) {
			_ = s.cfg.Secrets.Delete(rememberKey)
		}
		return err
	}

	stage := api.MetadataStage
	defer func() { result = api.AfterToken(stage, result) }()
	if err := checkSSODecryptionSupport(tok); err != nil {
		return err
	}
	stage = api.IdentityStage
	sub, err := api.TokenSubject(tok.AccessToken)
	if err != nil {
		return err
	}

	stage = api.SyncStage
	revDate, _ := client.RevisionDate(ctx, tok.AccessToken)
	syncResp, rawSync, err := client.Sync(ctx, tok.AccessToken)
	if err != nil {
		return err
	}

	stage = api.IdentityStage
	if syncResp.Profile.ID != "" && syncResp.Profile.ID != sub {
		return ErrDifferentAccount
	}
	email := crypto.NormalizeEmail(syncResp.Profile.Email)
	if email == "" {
		email = crypto.NormalizeEmail(req.Email)
	}
	accountID := syncResp.Profile.ID
	if accountID == "" {
		accountID = sub
	}
	if accountID == "" {
		accountID = email
	}
	if want := req.SameAccount; want != nil && (want.ID != accountID || serverOrigin(want.ServerURL) != serverOrigin(serverURL)) {
		return ErrDifferentAccount
	}

	stage = api.MetadataStage
	snap := &store.Snapshot{
		SchemaVersion: store.CurrentSchemaVersion,
		AccountID:     accountID,
		ServerURL:     strings.TrimRight(strings.TrimSpace(serverURL), "/"),
		Email:         email,
		RevisionDate:  revDate,
		LastSyncAt:    time.Now().UTC(),
		RawSyncJSON:   rawSync,
	}

	if err := ResolveUnlock(snap, syncResp, tok); err != nil {
		return err
	}
	stage = api.PersistStage
	// Serialize durable writes with persistMu and secretMu so revocation or
	// a failing secret store cannot leave a half-written account on disk.
	if err := s.waitForLogoutCleanup(ctx, gen); err != nil {
		return err
	}
	prevStatus, err := s.commitSSODurable(gen, client, accountID, serverURL, email, snap, tok)
	if err != nil {
		return err
	}

	// Only notify if an unlocked session was actually left; on normal SSO
	// login (LoggedOut -> Locked) and ReSignIn (Locked -> Locked), the
	// caller drives the transition to the unlock screen without triggering
	// the production shell's "left unlocked" revocation handler.
	if prevStatus == StatusUnlocked {
		s.notifyStatus(StatusLocked, gen+1)
	}
	return nil
}

func (s *Service) commitSSODurable(gen uint64, client *api.Client, accountID, serverURL, email string, snap *store.Snapshot, tok *api.TokenResponse) (LockStatus, error) {
	return s.commitLoginDurable(gen, client, accountID, serverURL, email, snap, tok, nil, nil)
}

func (s *Service) commitLoginDurable(gen uint64, client *api.Client, accountID, serverURL, email string, snap *store.Snapshot, tok *api.TokenResponse, key *crypto.SymmetricKey, data *vaultData) (LockStatus, error) {
	s.persistMu.Lock()
	defer s.persistMu.Unlock()
	s.secretMu.Lock()
	defer s.secretMu.Unlock()

	if s.attemptGen() != gen {
		return StatusLoggedOut, ErrLocked
	}
	// Positively read existing durable state (or confirm not-found) before
	// writing anything, so rollback can never delete data it failed to read.
	prevSnap, err := s.previousSnapshot(snap)
	if err != nil {
		return StatusLoggedOut, err
	}
	hadPrevSnap := prevSnap != nil
	restoreSnap := func() error {
		if hadPrevSnap {
			return s.cfg.Store.SaveSnapshot(prevSnap)
		}
		return s.cfg.Store.DeleteSnapshot(accountID)
	}

	var prevRefresh, prevSignIn string
	var hadRefresh, hadSignIn bool
	if s.cfg.Secrets != nil {
		var err error
		if prevRefresh, hadRefresh, err = s.cfg.Secrets.Get(refreshTokenKeyPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
		if prevSignIn, hadSignIn, err = s.cfg.Secrets.Get(signInRecordPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
	}
	restoreSecrets := func() error {
		if s.cfg.Secrets == nil {
			return nil
		}
		var rErr, sErr error
		if hadRefresh {
			rErr = s.cfg.Secrets.Set(refreshTokenKeyPrefix+accountID, prevRefresh)
		} else {
			rErr = s.cfg.Secrets.Delete(refreshTokenKeyPrefix + accountID)
		}
		if hadSignIn {
			sErr = s.cfg.Secrets.Set(signInRecordPrefix+accountID, prevSignIn)
		} else {
			sErr = s.cfg.Secrets.Delete(signInRecordPrefix + accountID)
		}
		return errors.Join(rErr, sErr)
	}

	// The trusted record, unlike the editable snapshot, can remember a
	// verified minimum across locks and subsequent sign-ins (including SSO).
	var previous signInRecord
	if hadSignIn {
		_ = json.Unmarshal([]byte(prevSignIn), &previous)
	}
	minimum := previous.MinimumVersion
	if minimum > 2 {
		return StatusLoggedOut, crypto.ErrUnsupportedFormat
	}
	if key.IsXAES() {
		minimum = 2
	} else if key != nil && minimum >= 2 {
		return StatusLoggedOut, crypto.ErrAccountState
	}
	if hadPrevSnap && prevSnap.ProtectedKey != snap.ProtectedKey && s.cfg.Secrets != nil {
		if err := s.cfg.Secrets.Delete(userKeyPrefix + accountID); err != nil {
			return StatusLoggedOut, err
		}
	}
	if err := s.retainLocalUnlock(snap, prevSnap, gen); err != nil {
		return StatusLoggedOut, err
	}
	if err := s.cfg.Store.SaveSnapshot(snap); err != nil {
		return StatusLoggedOut, err
	}
	if s.cfg.Secrets != nil && (tok.RefreshToken != "" || minimum >= 2) {
		if tok.RefreshToken != "" {
			if err := s.saveRefreshToken(accountID, snap.ServerURL, tok.RefreshToken); err != nil {
				return StatusLoggedOut, errors.Join(err, restoreSecrets(), restoreSnap())
			}
		}
		if err := s.saveSignInRecord(accountID, snap.ServerURL, minimum); err != nil {
			return StatusLoggedOut, errors.Join(err, restoreSecrets(), restoreSnap())
		}
	}

	s.mu.Lock()
	if s.sessionGen != gen {
		s.mu.Unlock()
		return StatusLoggedOut, errors.Join(ErrLocked, restoreSecrets(), restoreSnap())
	}
	prevStatus := s.status
	s.stopRealtimeLocked()
	if key == nil {
		s.endSessionLocked()
	} else {
		s.startSessionLocked()
	}
	if s.userKey != nil {
		s.userKey.Zero()
		s.userKey = nil
	}
	s.clearDataLocked()
	s.accountID = accountID
	s.snapshot = snap
	s.apiClient = client
	s.localOnly = false
	s.credsUnsaved = false
	s.status = StatusLocked
	if key != nil {
		s.status = StatusUnlocked
		s.accessToken = tok.AccessToken
		s.userKey = key
		s.applyDataLocked(data)
	}
	s.mu.Unlock()

	if s.cfg.Secrets != nil && tok.TwoFactorToken != "" && email != "" {
		_ = s.cfg.Secrets.Set(twoFactorRememberKey(serverURL, email), tok.TwoFactorToken)
	}
	return prevStatus, nil
}

func checkSSODecryptionSupport(tok *api.TokenResponse) error {
	if tok == nil {
		return nil
	}
	if tok.ForcePasswordReset {
		return ErrSSOForcePasswordReset
	}
	if tok.UserDecryptionOptions == nil || tok.UserDecryptionOptions.HasMasterPassword {
		return nil
	}
	opt := tok.UserDecryptionOptions
	if opt.KeyConnectorOption != nil {
		return ErrSSOKeyConnectorUnsupported
	}
	if opt.TrustedDeviceOption != nil {
		return ErrSSOTrustedDeviceUnsupported
	}
	return ErrSSOMasterPasswordRequired
}

func (s *Service) SendEmailTwoFactorCode(ctx context.Context, req LoginRequest) error {
	client, _, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	crypto.ZeroBytes(masterKey[:])
	return client.SendEmailTwoFactorLogin(ctx, req.Email, pwHash)
}

func (s *Service) SendEmailTwoFactorCodeSSO(ctx context.Context, serverURL, email, ssoSessionToken string) error {
	client, err := s.newAPIClient(serverURL)
	if err != nil {
		return err
	}
	return client.SendEmailTwoFactorLoginSSO(ctx, email, ssoSessionToken)
}

func (s *Service) ResendNewDeviceOTP(ctx context.Context, req LoginRequest) error {
	if want := req.SameAccount; want != nil {
		if trusted := s.TrustedServerURL(want.ID); trusted != "" && serverOrigin(trusted) != serverOrigin(req.ServerURL) {
			return ErrDifferentAccount
		}
	}
	client, _, masterKey, pwHash, err := s.prepareLogin(ctx, req)
	if err != nil {
		return err
	}
	crypto.ZeroBytes(masterKey[:])
	return client.ResendNewDeviceOTP(ctx, req.Email, pwHash)
}

func (s *Service) prepareLogin(ctx context.Context, req LoginRequest) (*api.Client, crypto.KDFConfig, [32]byte, string, error) {
	client, err := s.newAPIClient(req.ServerURL)
	if err != nil {
		return nil, crypto.KDFConfig{}, [32]byte{}, "", err
	}
	kdfCfg, err := client.Prelogin(ctx, req.Email)
	if err != nil {
		return nil, kdfCfg, [32]byte{}, "", err
	}
	masterKey, err := crypto.DeriveMasterKey(req.MasterPassword, req.Email, kdfCfg)
	if err != nil {
		return nil, kdfCfg, [32]byte{}, "", err
	}
	return client, kdfCfg, masterKey, crypto.HashMasterPasswordForServer(masterKey, req.MasterPassword), nil
}

func twoFactorRememberKey(serverURL, email string) string {
	return twoFactorRememberPrefix + strings.TrimRight(strings.TrimSpace(serverURL), "/") + "|" + crypto.NormalizeEmail(email)
}

// attemptGen is the session generation an unlock or login starts under.
// Lock, logout and a system sleep advance it, so an attempt still running
// then can never publish an unlocked vault afterwards.
func (s *Service) attemptGen() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessionGen
}

// AuthAttempt names a sign-in or unlock about to start. Passed in its
// context (WithAuthAttempt), it lets the service refuse to publish an
// attempt that a sleep, lock or logout revoked before it finished.
func (s *Service) AuthAttempt() uint64 { return s.attemptGen() }

// RevokeAuthAttempts ends every sign-in and unlock in progress, for a
// sleep, lock, logout or Back to Unlock while the user sees no unlocked
// vault. One that already committed its session in the meantime, before
// the UI heard of it, is locked again: either way nothing it started
// stays open.
func (s *Service) RevokeAuthAttempts() {
	s.mu.Lock()
	if s.status == StatusUnlocked {
		s.mu.Unlock()
		s.Lock()
		return
	}
	s.endSessionLocked()
	s.mu.Unlock()
}

// Account is the account of the vault on this device: the one open, or
// else the one whose snapshot would be unlocked. Its server is left out:
// the snapshot is editable, so where to sign in comes only from
// TrustedServerURL.
func (s *Service) Account() Account {
	snap, err := s.loadCurrentSnapshot()
	if err != nil || snap == nil {
		return Account{}
	}
	return Account{ID: snap.AccountID, Email: snap.Email}
}

// TrustedServerURL is the server accountID last signed in to, from the
// record each sign-in keeps in the secret store, or "" when there is none
// (such as after an upgrade from a version that kept no record).
func (s *Service) TrustedServerURL(accountID string) string {
	url, _ := s.signInServer(accountID)
	return url
}

func (s *Service) signInServer(accountID string) (string, error) {
	if s.cfg.Secrets == nil || accountID == "" {
		return "", nil
	}
	raw, ok, err := s.cfg.Secrets.Get(signInRecordPrefix + accountID)
	if err != nil || !ok {
		return "", err
	}
	var rec signInRecord
	if json.Unmarshal([]byte(raw), &rec) != nil || rec.AccountID != accountID || serverOrigin(rec.ServerURL) == "" {
		return "", errors.New("invalid sign-in record")
	}
	return rec.ServerURL, nil
}

const signInRecordPrefix = "signin:"

// signInRecord is where an account signed in, kept apart from its refresh
// token so it survives token problems.
type signInRecord struct {
	MinimumVersion int    `json:"minimumVersion,omitempty"`
	ServerURL      string `json:"server"`
	AccountID      string `json:"account"`
}

func (s *Service) saveSignInRecord(accountID, serverURL string, minimum int) error {
	raw, err := json.Marshal(signInRecord{ServerURL: serverURL, AccountID: accountID, MinimumVersion: minimum})
	if err != nil {
		return err
	}
	return s.cfg.Secrets.Set(signInRecordPrefix+accountID, string(raw))
}

type authAttemptKey struct{}

// WithAuthAttempt binds a sign-in or unlock to the attempt captured when
// the user started it.
func WithAuthAttempt(ctx context.Context, attempt uint64) context.Context {
	return context.WithValue(ctx, authAttemptKey{}, attempt)
}

func (s *Service) attemptFrom(ctx context.Context) uint64 {
	if a, ok := ctx.Value(authAttemptKey{}).(uint64); ok {
		return a
	}
	return s.attemptGen()
}

// LocalOnly reports an unlocked vault whose saved sign-in could not be
// validated, so it does not sync until the user signs in again.
func (s *Service) LocalOnly() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == StatusUnlocked && s.localOnly
}

// CredentialsNotSaved reports that the server issued a new sign-in this
// session that could not be saved, so after locking the user must sign in
// again. It stays set until a later save succeeds or the user signs in.
func (s *Service) CredentialsNotSaved() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.status == StatusUnlocked && s.credsUnsaved
}
