package state

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/store"
	"github.com/txchen/govault/internal/vaultcore/uri"
)

func TestLoginURIModes(t *testing.T) {
	for _, tc := range []struct {
		mode        int
		uri, target string
		want        bool
	}{
		{0, "https://accounts.example.org", "https://example.org:123", true},
		{0, "https://accounts.google.com", "https://script.google.com:8080", false},
		{1, "https://example.org:443/a", "https://example.org/b", true},
		{1, "https://example.org:444/a", "https://example.org/b", false},
		{2, "https://example.org/a/", "https://example.org/a/b", true},
		{3, "https://example.org/a", "https://example.org/b", false},
		{4, `^https://example\.org/a[0-9]+$`, "https://example.org/a2", true},
		{5, "https://example.org", "https://example.org", false},
	} {
		if got := matchesURL(LoginURI{URI: tc.uri, Match: &tc.mode}, tc.target, 0, uri.Hostname); got != tc.want {
			t.Errorf("mode %d: %v", tc.mode, got)
		}
	}
}

func TestPortSensitiveCLIExclusion(t *testing.T) {
	c := &Cipher{Type: api.CipherTypeLogin, Login: &Login{URIs: []LoginURI{{URI: "https://google.com"}}}}
	if !MatchesActiveLogin(c, "https://script.google.com:8080", 0, nil) || MatchesActiveLogin(c, "https://script.google.com", 0, nil) {
		t.Fatal("CLI port handling changed")
	}
}

type blockingBrowserSecrets struct {
	store.SecretStore
	entered, release chan struct{}
}

func (b blockingBrowserSecrets) Get(id string) (string, bool, error) {
	close(b.entered)
	<-b.release
	return b.SecretStore.Get(id)
}

func TestVaultLockDuringTrustedBrowserOriginLookup(t *testing.T) {
	secrets := blockingBrowserSecrets{newMemSecretStore(), make(chan struct{}), make(chan struct{})}
	s := &Service{cfg: ServiceConfig{Secrets: secrets}, status: StatusUnlocked, accountID: "one", snapshot: &store.Snapshot{ServerURL: "https://example.org"}}
	if err := s.saveSignInRecord("one", s.snapshot.ServerURL); err != nil {
		t.Fatal(err)
	}
	done := make(chan BrowserAccount, 1)
	go func() { a, _, _, _ := s.BrowserStatus(); done <- a }()
	<-secrets.entered
	// The OS read is still blocked. Lock must complete before we unblock it.
	s.Lock()
	close(secrets.release)
	if a := <-done; a != (BrowserAccount{}) {
		t.Fatal("accepted a lookup from the previous session")
	}
}

func TestBrowserReleaseRechecks(t *testing.T) {
	rev := time.Unix(12345, 0)
	const target = "https://example.org/path"
	const seed = "SECRETVALUE"
	account := BrowserAccount{ID: "one", ServerOrigin: "https://vault.example"}
	for _, change := range []string{"allow", "deny", "revision", "url", "session", "grant", "switch", "origin", "policy", "trash", "archive", "collection"} {
		t.Run(change, func(t *testing.T) {
			c := &Cipher{ID: "a", Name: "login", Type: api.CipherTypeLogin, RevisionDate: &rev, Reprompt: 1, Login: &Login{Username: "user", Password: "sensitive", TOTP: seed, URIs: []LoginURI{{URI: target}}}}
			s := &Service{status: StatusUnlocked, accountID: "one", snapshot: &store.Snapshot{ServerURL: account.ServerOrigin}, sessionCtx: context.Background(), ciphers: map[string]*Cipher{"a": c}}
			s.cfg.Secrets = newMemSecretStore()
			if got, _, _, _ := s.BrowserStatus(); got.ID != "" {
				t.Fatal("trusted missing record")
			}
			if err := s.saveSignInRecord(account.ID, account.ServerOrigin); err != nil {
				t.Fatal(err)
			}
			ctx, cancel, err := s.SessionContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			matches, err := s.BrowserMatches(ctx, account, target)
			if err != nil || len(matches) != 1 {
				t.Fatal("missing initial match", err)
			}
			p, _ := json.Marshal(matches)
			if strings.Contains(string(p), seed) || strings.Contains(string(p), "sensitive") {
				t.Fatal("secret in metadata")
			}
			sel := BrowserSelection{Account: account, URL: target, ID: "a", Revision: matches[0].Revision}
			prompt := func(context.Context, string) bool {
				switch change {
				case "deny":
					return false
				case "revision":
					n := rev.Add(time.Second)
					c.RevisionDate = &n
				case "url":
					c.Login.URIs = nil
				case "session":
					s.sessionGen++
				case "grant":
					cancel()
				case "switch":
					s.accountID = "two"
				case "origin":
					s.snapshot.ServerURL = "https://other"
					if got, _, _, _ := s.BrowserStatus(); got.ID != "" {
						t.Fatal("pairing trusted modified snapshot")
					}
					if got, _ := s.BrowserMatches(ctx, BrowserAccount{account.ID, "https://other"}, target); len(got) > 0 {
						t.Fatal("fill trusted modified snapshot")
					}
				case "policy":
					s.policySet = PolicySet{Organizations: []ViewOrganization{{ID: "org", Status: 2}}, Policies: []Policy{{OrganizationID: "org", Type: 15, Enabled: true, Data: json.RawMessage(`[1]`)}}}
				case "trash":
					c.DeletedDate = &rev
				case "archive":
					c.ArchivedDate = &rev
				case "collection":
					c.CollectionIDs = []string{"col"}
					s.collections = map[string]Collection{"col": {HidePasswords: true}}
				}
				return true
			}
			secret, err := s.BrowserSecret(ctx, sel, prompt)
			if change == "allow" {
				if err != nil || secret.Password != "sensitive" {
					t.Fatal("valid release failed")
				}
				_, err = s.BrowserTOTP(ctx, sel, nil)
				if err == nil {
					t.Fatal("ungated code")
				}
				return
			}
			if err != ErrBrowserUnavailable || secret != (BrowserSecret{}) {
				t.Fatal("released after", change)
			}
			if change != "deny" && change != "revision" {
				got, _ := s.BrowserMatches(ctx, account, target)
				if len(got) != 0 {
					t.Fatal("still visible")
				}
			}
		})
	}
}
