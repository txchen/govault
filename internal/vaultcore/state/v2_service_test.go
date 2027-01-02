package state

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

type sdkAccount struct {
	UserKey, OrgPlain           []byte
	AccountKeys                 json.RawMessage
	OrgKey, EncryptedFolderName string
	Ciphers                     []sdkItem
}

func sdkVault(t *testing.T) (sdkAccount, *crypto.SymmetricKey) {
	t.Helper()
	var v sdkAccount
	loadSDK(t, "v2-argon2id-blob", &v)
	k, err := crypto.SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Zero)
	return v, k
}

func TestCompositePQRejected(t *testing.T) {
	var pq sdkAccount
	loadSDK(t, "v2-argon2id-pq", &pq)
	k, err := crypto.SymmetricKeyFromBytes(pq.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	var keys accountKeys
	if err := json.Unmarshal(pq.AccountKeys, &keys); err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.DecryptPrivateKey(keys.PublicKeyEncryptionKeyPair.WrappedPrivateKey, k); !errors.Is(err, crypto.ErrUnsupportedFormat) {
		t.Fatal("composite private key", err)
	}
	resp := &api.SyncResponse{Profile: api.Profile{AccountKeys: pq.AccountKeys}}
	if _, err := decryptSyncResponse(resp, k); !errors.Is(err, crypto.ErrUnsupportedFormat) {
		t.Fatal("composite signed account key", err)
	}
	v, owner := sdkVault(t)
	var org api.ProfileOrganization
	loadSDK(t, "pq-members-org", &org)
	org.ID, org.Enabled = team, true
	resp.Profile = api.Profile{AccountKeys: v.AccountKeys, Organizations: []api.ProfileOrganization{org}}
	if _, err := decryptSyncResponse(resp, owner); !errors.Is(err, crypto.ErrUnsupportedFormat) {
		t.Fatal("composite membership", err)
	}
}

func damageBlob(t *testing.T, c api.EncryptedCipher, kind string) api.EncryptedCipher {
	t.Helper()
	b, err := parseBlob(c.Data)
	if err != nil || b == nil {
		t.Fatal("expected SDK blob")
	}
	switch kind {
	case "key":
		c.Key = new("7.invalid")
	case "wrapped":
		b.Wrapped = "2.invalid"
	case "base64":
		b.Envelope = "!"
	case "tag":
		raw, err := base64.StdEncoding.DecodeString(b.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-1] ^= 1
		b.Envelope = base64.StdEncoding.EncodeToString(raw)
	case "version":
		b.Version++
	case "attachment":
		c.Attachments = slices.Clone(c.Attachments)
		c.Attachments[0].FileName = "bad"
	default:
		t.Fatal("unknown corruption")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	c.Data, err = json.Marshal(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestV2IsolatesCorruptCipher(t *testing.T) {
	v, k := sdkVault(t)
	good := v.Ciphers[0].Encrypted
	for _, kind := range []string{"key", "wrapped", "base64", "tag", "version", "attachment"} {
		t.Run(kind, func(t *testing.T) {
			bad := damageBlob(t, v.Ciphers[1].Encrypted, kind)
			resp := &api.SyncResponse{Profile: api.Profile{AccountKeys: v.AccountKeys}, Ciphers: []api.EncryptedCipher{good, bad}}
			d, err := decryptSyncResponse(resp, k)
			if err != nil {
				t.Fatal(err)
			}
			defer d.zero()
			if len(d.ciphers) != 1 || d.ciphers[good.ID] == nil || !slices.Equal(d.unreadable, []string{bad.ID}) {
				t.Fatal("item was not isolated")
			}
		})
	}
}

const sdkPassword = "local test wrapper"

// Use the real login, HTTP and snapshot paths, with a low-cost synthetic
// password wrapper around the public SDK account key.
func loginSDK(t *testing.T, k *crypto.SymmetricKey, resp api.SyncResponse, extra http.Handler) *Service {
	t.Helper()
	const email = "test@example.org"
	cfg := crypto.KDFConfig{Iterations: 5000}
	mk, err := crypto.DeriveMasterKey([]byte(sdkPassword), email, cfg)
	if err != nil {
		t.Fatal(err)
	}
	stretched, _ := crypto.StretchMasterKey(mk)
	wrapped, err := crypto.WrapKey(k, stretched)
	if err != nil {
		t.Fatal(err)
	}
	resp.Profile.ID, resp.Profile.Email, resp.Profile.Key = "test", email, wrapped
	mux := http.NewServeMux()
	mux.HandleFunc("POST /identity/accounts/prelogin", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(cfg) })
	mux.HandleFunc("POST /identity/connect/token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.TokenResponse{AccessToken: "access", RefreshToken: "refresh", Key: wrapped})
	})
	mux.HandleFunc("GET /api/sync", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(resp) })
	if extra != nil {
		mux.Handle("/", extra)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s, err := NewService(ServiceConfig{Store: store.NewFileStore(t.TempDir()), HTTPClient: srv.Client(), Secrets: newMemSecretStore(), DeviceID: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Lock)
	if err := s.Login(t.Context(), LoginRequest{ServerURL: srv.URL, Email: email, MasterPassword: []byte(sdkPassword)}); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestV2CorruptCipherLoginSyncUnlock(t *testing.T) {
	v, k := sdkVault(t)
	bad := damageBlob(t, v.Ciphers[1].Encrypted, "tag")
	for _, tc := range []struct {
		name  string
		items []api.EncryptedCipher
	}{
		{"only unreadable", []api.EncryptedCipher{bad}},
		{"mixed", []api.EncryptedCipher{bad, v.Ciphers[0].Encrypted}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := loginSDK(t, k, api.SyncResponse{Profile: api.Profile{AccountKeys: v.AccountKeys}, Ciphers: tc.items, Folders: []api.EncryptedFolder{{ID: "folder", Name: v.EncryptedFolderName}}}, nil)
			check := func() {
				t.Helper()
				backup := s.BackupData()
				if s.Status() != StatusUnlocked || len(backup.Ciphers) != len(tc.items)-1 || len(backup.Folders) != 1 || !slices.Equal(backup.Unreadable, []string{bad.ID}) {
					t.Fatal("incomplete vault not reported")
				}
			}
			check()
			if err := s.forceSync(t.Context()); err != nil {
				t.Fatal(err)
			}
			check()
			s.Lock()
			if err := s.UnlockWithPassword(t.Context(), []byte(sdkPassword)); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}

func TestV2ShareCipherToRSAOrganization(t *testing.T) {
	v, k := sdkVault(t)
	org, err := crypto.SymmetricKeyFromBytes(v.OrgPlain)
	if err != nil {
		t.Fatal(err)
	}
	defer org.Zero()
	name, err := crypto.EncryptString("Team", org)
	if err != nil {
		t.Fatal(err)
	}
	item := v.Ciphers[1]
	src := item.Encrypted
	c, err := decryptCipher(&src, k)
	if err != nil {
		t.Fatal(err)
	}
	const website = "https://example.org"
	c.Login.URIs = []LoginURI{{URI: website}}
	p, err := encryptCipherPayload(c, k)
	if err != nil {
		t.Fatal(err)
	}
	src.Data, err = json.Marshal(p.Data)
	if err != nil {
		t.Fatal(err)
	}
	src.Key = p.Key
	att := src.Attachments[0]
	file := item.Keys.Attachments[att.ID].Contents
	resp := api.SyncResponse{
		Profile:     api.Profile{AccountKeys: v.AccountKeys, Organizations: []api.ProfileOrganization{{ID: team, Key: v.OrgKey, Enabled: true}}},
		Collections: []api.EncryptedCollection{{ID: eng, OrganizationID: team, Name: name}},
		Ciphers:     []api.EncryptedCipher{src},
	}
	requests := make(chan api.CipherPayload, 1)
	mux := http.NewServeMux()
	path := "/api/ciphers/" + src.ID
	mux.HandleFunc("GET "+path+"/details", func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(src) })
	mux.HandleFunc("PUT "+path+"/share", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Cipher        api.CipherPayload
			CollectionIDs []string
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(400)
			return
		}
		payload := req.Cipher
		requests <- payload
		a := payload.Attachments2[att.ID]
		json.NewEncoder(w).Encode(api.EncryptedCipher{
			ID: src.ID, Type: payload.Type, Key: payload.Key, Name: payload.Name, Login: payload.Login,
			Edit: new(true), ViewPassword: new(true),
			OrganizationID: payload.OrganizationID, CollectionIDs: req.CollectionIDs, RevisionDate: src.RevisionDate,
			Attachments: []api.EncryptedAttachment{{ID: att.ID, FileName: a.FileName, Key: &a.Key}},
		})
	})
	mux.HandleFunc("GET "+path+"/attachment/"+att.ID, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(api.EncryptedAttachment{ID: att.ID, URL: "/file"})
	})
	mux.HandleFunc("GET /file", func(w http.ResponseWriter, r *http.Request) { w.Write(file.Encrypted) })
	s := loginSDK(t, k, resp, mux)
	got, err := s.ShareCipher(t.Context(), src.ID, team, []string{eng})
	if err != nil {
		t.Fatal(err)
	}
	payload := <-requests
	if payload.Data != "" || payload.Key == nil || !strings.HasPrefix(*payload.Key, "2.") || payload.EncryptedByKeyID == nil || *payload.EncryptedByKeyID != org.ID() {
		t.Fatal("not an RSA organization field payload")
	}
	ik, err := crypto.UnwrapKey(*payload.Key, org)
	if err != nil || base64.StdEncoding.EncodeToString(ik.Serialized()) != item.Keys.CipherKey {
		t.Fatal("item key was not rewrapped")
	}
	defer ik.Zero()
	if payload.Login == nil || len(payload.Login.URIs) != 1 || payload.Login.URIs[0].URIChecksum == nil {
		t.Fatal("missing legacy checksum")
	}
	sum, err := crypto.DecryptString(*payload.Login.URIs[0].URIChecksum, ik)
	if err != nil || sum != checksumPlain(website) || len(got.Login.URIs) != 1 || got.Login.URIs[0].URI != website {
		t.Fatal("bad shared URI")
	}
	if payload.Attachments[att.ID] != att.FileName || payload.Attachments2[att.ID].Key != *att.Key {
		t.Fatal("lost attachment metadata")
	}
	body, filename, err := s.DownloadAttachment(t.Context(), src.ID, att.ID)
	if err != nil || filename != c.Attachments[0].FileName || len(body) == 0 || !bytes.Equal(body, file.Decrypted) {
		t.Fatal("unreadable shared attachment", err)
	}
}
