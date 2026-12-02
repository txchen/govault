package state

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/txchen/govault/internal/vaultcore/totp"
	"github.com/txchen/govault/internal/vaultcore/uri"
)

// BrowserAccount identifies the grant's account, never an account selected by a page.
type BrowserAccount struct{ ID, ServerOrigin string }

// BrowserAccountForDisplay normalizes the Settings account for listing grant labels.
// It does not authenticate an account; browser operations use lockBrowserAccount.
func BrowserAccountForDisplay(id, serverURL string) BrowserAccount {
	return BrowserAccount{id, serverOrigin(serverURL)}
}

// BrowserStatus snapshots the account binding and lock generation together.
func (s *Service) BrowserStatus() (BrowserAccount, string, LockStatus, uint64) {
	account := s.lockBrowserAccount()
	defer s.mu.RUnlock()
	if account.ID == "" {
		return BrowserAccount{}, "", s.status, s.sessionGen
	}
	return account, s.snapshot.Email, s.status, s.sessionGen
}

// lockBrowserAccount returns with s.mu read-locked, including on failure.
// A locked OS credential store must not prevent vault lock or account switch.
func (s *Service) lockBrowserAccount() BrowserAccount {
	s.mu.RLock()
	id, gen := s.accountID, s.sessionGen
	if s.snapshot == nil || id == "" {
		return BrowserAccount{}
	}
	s.mu.RUnlock()
	trusted := serverOrigin(s.TrustedServerURL(id))
	s.mu.RLock()
	if s.accountID != id || s.sessionGen != gen || s.snapshot == nil || trusted == "" || trusted != serverOrigin(s.snapshot.ServerURL) {
		return BrowserAccount{}
	}
	return BrowserAccount{s.accountID, trusted}
}

type BrowserMatch struct {
	ID       string `json:"id"`
	Revision string `json:"revision"`
	Name     string `json:"name"`
	Username string `json:"username"`
	HasTOTP  bool   `json:"hasTotp"`
	Reprompt bool   `json:"reprompt"`
}

type BrowserSecret struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
type BrowserCode struct {
	Code      string `json:"code"`
	ExpiresAt int64  `json:"expiresAt"`
}

var ErrBrowserUnavailable = errors.New("browser fill unavailable")

func (s *Service) browserSession(ctx context.Context, account, current BrowserAccount, target string) bool {
	gen, ok := ctx.Value(sessionGenKey{}).(uint64)
	if !ok || gen != s.sessionGen || ctx.Err() != nil || s.status != StatusUnlocked || account.ID == "" || account != current {
		return false
	}
	u, err := url.Parse(target)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil && !strings.Contains(target, "\\")
}

func (s *Service) browserVisible(c *Cipher, target string, def int, limits map[int][]string) bool {
	if c == nil || c.RevisionDate == nil || !matchesActiveLogin(c, target, def, limits, uri.Hostname) {
		return false
	}
	for _, id := range c.CollectionIDs {
		if _, ok := s.collections[id]; !ok {
			return false
		}
	}
	_, hidden := s.effectiveAccessLocked(c)
	return !hidden
}

// BrowserMatches needs a SessionContext tied to the connection's grant. No
// decrypted item or URI leaves the service. Hidden-secret items are omitted.
func (s *Service) BrowserMatches(ctx context.Context, account BrowserAccount, target string) ([]BrowserMatch, error) {
	current := s.lockBrowserAccount()
	defer s.mu.RUnlock()
	if !s.browserSession(ctx, account, current, target) {
		return nil, ErrBrowserUnavailable
	}
	limits, def := s.policySet.Restrictions(), s.policySet.DefaultURIMatch()
	out := []BrowserMatch{}
	for _, c := range s.ciphers {
		if s.browserVisible(c, target, def, limits) {
			out = append(out, BrowserMatch{ID: c.ID, Revision: c.RevisionDate.UTC().Format(time.RFC3339Nano), Name: c.Name, Username: c.Login.Username, HasTOTP: c.Login.TOTP != "", Reprompt: c.Reprompt != 0})
		}
	}
	slices.SortFunc(out, func(a, b BrowserMatch) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// BrowserSelection binds a single fill to the match the user chose.
type BrowserSelection struct {
	Account           BrowserAccount
	URL, ID, Revision string
}
type BrowserReprompt func(context.Context, string) bool

func (s *Service) browserFill(ctx context.Context, sel BrowserSelection, prompt BrowserReprompt, release func(*Login) error) error {
	lookup := func(current BrowserAccount) *Cipher {
		if !s.browserSession(ctx, sel.Account, current, sel.URL) {
			return nil
		}
		c := s.ciphers[sel.ID]
		if !s.browserVisible(c, sel.URL, s.policySet.DefaultURIMatch(), s.policySet.Restrictions()) || c.RevisionDate.UTC().Format(time.RFC3339Nano) != sel.Revision {
			return nil
		}
		return c
	}
	c := lookup(s.lockBrowserAccount())
	if c == nil {
		s.mu.RUnlock()
		return ErrBrowserUnavailable
	}
	if c.Reprompt != 0 {
		s.mu.RUnlock()
		if prompt == nil || !prompt(ctx, sel.ID) {
			return ErrBrowserUnavailable
		}
		c = lookup(s.lockBrowserAccount())
	}
	defer s.mu.RUnlock()
	if c == nil {
		return ErrBrowserUnavailable
	}
	return release(c.Login)
}

func (s *Service) BrowserSecret(ctx context.Context, sel BrowserSelection, prompt BrowserReprompt) (out BrowserSecret, err error) {
	err = s.browserFill(ctx, sel, prompt, func(login *Login) error {
		out = BrowserSecret{Username: login.Username, Password: login.Password}
		return nil
	})
	return
}
func (s *Service) BrowserTOTP(ctx context.Context, sel BrowserSelection, prompt BrowserReprompt) (out BrowserCode, err error) {
	err = s.browserFill(ctx, sel, prompt, func(login *Login) error {
		cfg, err := totp.ParseTOTP(login.TOTP)
		if err != nil {
			return ErrBrowserUnavailable
		}
		now := time.Now()
		code, remaining, _, err := totp.Generate(cfg, now)
		if err != nil {
			return ErrBrowserUnavailable
		}
		out = BrowserCode{Code: code, ExpiresAt: now.Unix() + int64(remaining)}
		return nil
	})
	return
}
