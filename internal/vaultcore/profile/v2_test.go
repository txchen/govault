package profile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"github.com/txchen/govault/internal/vaultcore/state"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func TestV2PasswordSession(t *testing.T) {
	var v struct {
		UserKey             []byte
		AccountKeys         json.RawMessage
		EncryptedFolderName string
		Ciphers             []struct{ Encrypted api.EncryptedCipher }
	}
	raw, err := os.ReadFile("../crypto/testdata/v2-pbkdf2-blob.json")
	if err != nil || json.Unmarshal(raw, &v) != nil {
		t.Fatal("vector")
	}
	key, err := crypto.SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	const salt = "Verbatim Salt"
	const email = "test@example.org"
	pw := []byte("fixture")
	mk, _ := crypto.DeriveKeyFromPassword(pw, salt, crypto.KDFConfig{Iterations: 7000})
	stretched, _ := crypto.StretchMasterKey(mk)
	wrapped, _ := crypto.WrapKey(key, stretched)
	token := api.TokenResponse{AccessToken: "a." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"account"}`)) + ".b", RefreshToken: "refresh", ExpiresIn: 3600, AccountKeys: v.AccountKeys,
		UserDecryptionOptions: &api.UserDecryptionOptions{HasMasterPassword: true, UserKeyID: key.ID(), MasterPasswordUnlock: &api.MasterPasswordUnlock{Salt: salt, MasterKeyWrappedUserKey: wrapped, KDF: &api.MasterPasswordUnlockKDF{Iterations: 7000}}}}
	var mu sync.Mutex
	var created *api.EncryptedCipher
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/ciphers", "/api/ciphers/created":
			if r.Method == "GET" {
				json.NewEncoder(w).Encode(created)
				return
			}
			var enc api.EncryptedCipher
			if json.NewDecoder(r.Body).Decode(&enc) != nil || enc.Key == nil || len(enc.Data) == 0 || enc.Name != "" || enc.Login != nil ||
				enc.EncryptedByKeyID == nil || *enc.EncryptedByKeyID != key.ID() || enc.EncryptedFor == nil || *enc.EncryptedFor != "account" {
				w.WriteHeader(400)
				return
			}
			enc.ID = "created"
			enc.RevisionDate = new(time.Now().UTC())
			created = &enc
			json.NewEncoder(w).Encode(created)
		case "/identity/accounts/prelogin":
			json.NewEncoder(w).Encode(crypto.KDFConfig{Iterations: 5000})
		case "/identity/connect/token":
			json.NewEncoder(w).Encode(token)
		case "/api/sync":
			json.NewEncoder(w).Encode(api.SyncResponse{Profile: api.Profile{ID: "account", Email: email}, Folders: []api.EncryptedFolder{{ID: "f", Name: v.EncryptedFolderName}}, Ciphers: []api.EncryptedCipher{v.Ciphers[0].Encrypted}})
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	open := func() *Profile {
		p, err := Open(dir, Options{HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := open()
	if err := p.SetServer(srv.URL); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	l, err := p.BeginPasswordLogin(ctx, email, pw)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	session, err := l.CompleteWithPassword(ctx, api.PasswordLoginOptions{}, pw)
	if err != nil {
		t.Fatal(err)
	}
	check := func() {
		secret, err := base64.StdEncoding.DecodeString(session)
		if err != nil || len(secret) != 64 {
			t.Fatal("bearer format")
		}
		if err := open().Read(session, nil, func(v *Vault) error {
			if len(v.Ciphers) != 1 || len(v.Folders) != 1 || len(v.Unreadable) > 0 {
				t.Fatal("vault coverage")
			}
			validation, err := v.ExportValidation()
			if err != nil {
				t.Fatal(err)
			}
			items, folders := v.PersonalEncrypted()
			_, _, err = v.OpenAccountExport(validation, items, folders)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	check()
	if err := p.Sync(ctx, SyncRequest{SessionKey: session, Force: true}); err != nil {
		t.Fatal(err)
	}
	check()
	if err := p.Lock(); err != nil {
		t.Fatal(err)
	}
	session, err = open().Unlock(ctx, UnlockRequest{Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	check()
	if err := open().Write(ctx, session, nil, func(w *Writer) error {
		c, err := w.SaveCipher(ctx, &state.Cipher{Type: api.CipherTypeLogin, Name: "original", Login: &state.Login{Username: "first", HTTPAuthenticationEnabled: true}})
		if err != nil {
			return err
		}
		c.Name = "updated"
		c.Login.Username = ""
		_, err = w.SaveCipher(ctx, c)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := open().Read(session, nil, func(v *Vault) error {
		for _, c := range v.Ciphers {
			if c.ID == "created" && c.Name == "updated" && c.Login.Username == "" && c.Login.HTTPAuthenticationEnabled {
				return nil
			}
		}
		t.Fatal("profile did not preserve the V2 edit")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
