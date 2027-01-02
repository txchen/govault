package state

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

// Use the real HTTP client. Only the token POST changes the provenance
// of a failure; even a challenge-shaped response from sync is post-token.
func TestAcceptedFactorFailureStages(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stage  api.LoginStage
		status int
	}{
		{"truncated", api.ResponseStage, 0}, {"metadata", api.MetadataStage, 0},
		{"unwrap", api.UnwrapStage, 0}, {"identity", api.IdentityStage, 0},
		{"signature", api.AccountStage, 0}, {"sync400", api.SyncStage, 400},
		{"sync401", api.SyncStage, 401}, {"sync500", api.SyncStage, 500},
		{"decrypt", api.DecryptStage, 0}, {"persistence", api.PersistStage, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var accepted atomic.Int32
			const email = "fixture@example.com"
			password := []byte("fixture")
			cfg := crypto.KDFConfig{Iterations: 5000}
			mk, err := crypto.DeriveMasterKey(password, email, cfg)
			if err != nil {
				t.Fatal(err)
			}
			stretched, _ := crypto.StretchMasterKey(mk)
			k, _ := crypto.GenerateSymmetricKey()
			wrapped, err := crypto.WrapKey(k, stretched)
			if err != nil {
				t.Fatal(err)
			}
			challenge := []byte(`{"error":"invalid_grant","TwoFactorProviders":["0"]}`)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/identity/accounts/prelogin":
					json.NewEncoder(w).Encode(cfg)
				case "/identity/connect/token":
					if r.FormValue("twoFactorToken") == "" {
						w.WriteHeader(400)
						w.Write(challenge)
						return
					}
					accepted.Add(1)
					if tc.stage == api.ResponseStage {
						w.Header().Set("Content-Length", "20")
						w.Write([]byte("{"))
						return
					}
					tok := api.TokenResponse{Key: wrapped, AccessToken: "access", RefreshToken: "refresh", TwoFactorToken: "remember"}
					switch tc.stage {
					case api.UnwrapStage:
						tok.Key = "invalid"
					case api.MetadataStage:
						tok.KDFIters = -1
					}
					json.NewEncoder(w).Encode(tok)
				case "/api/sync":
					if tc.status != 0 {
						w.WriteHeader(tc.status)
						w.Write(challenge)
						return
					}
					resp := api.SyncResponse{Profile: api.Profile{ID: "account", Email: email}}
					switch tc.stage {
					case api.IdentityStage:
						resp.Profile.Email = "other@example.com"
					case api.AccountStage:
						resp.Profile.PrivateKey = new("7.invalid")
					case api.DecryptStage:
						resp.Folders = []api.EncryptedFolder{{ID: "bad", Name: "malformed"}}
					}
					json.NewEncoder(w).Encode(resp)
				default:
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			disk := store.NewFileStore(t.TempDir())
			secrets := &failingSecrets{memSecretStore: newMemSecretStore(), fail: tc.stage == api.PersistStage}
			s, err := NewService(ServiceConfig{Store: disk, Secrets: secrets, HTTPClient: server.Client()})
			if err != nil {
				t.Fatal(err)
			}
			req := LoginRequest{ServerURL: server.URL, Email: email, MasterPassword: password}
			err = s.Login(context.Background(), req)
			if !errors.Is(err, api.ErrTwoFactorRequired) || api.Accepted(err) {
				t.Fatal("expected initial challenge", err)
			}
			req.TwoFactorCode = "123456"
			err = s.Login(context.Background(), req)
			var post *api.PostTokenError
			if !errors.As(err, &post) || post.Stage != tc.stage || accepted.Load() != 1 {
				t.Fatal("wrong post-token transition", err)
			}
			if s.Status() == StatusUnlocked || len(secrets.m) != 0 || strings.Contains(err.Error(), "123456") {
				t.Fatal("published failed login")
			}
			if snap, _ := disk.LoadSnapshot("account"); snap != nil {
				t.Fatal("snapshot remained after failed login")
			}
		})
	}
}
