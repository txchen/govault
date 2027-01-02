package state

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func TestV2OfflineAndMixedAccounts(t *testing.T) {
	var v struct {
		UserKey             []byte
		AccountKeys         json.RawMessage
		EncryptedFolderName string
		Ciphers             []sdkItem
	}
	loadSDK(t, "v2-pbkdf2-blob", &v)
	modern, err := crypto.SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := crypto.GenerateSymmetricKey()
	disk := store.NewFileStore(t.TempDir())
	const server = "https://same.example.org"
	password := []byte("fixture password")
	salt := "Verbatim-Salt"
	cfg := crypto.KDFConfig{Iterations: 5000}
	mk, _ := crypto.DeriveKeyFromPassword(password, salt, cfg)
	stretched, _ := crypto.StretchMasterKey(mk)
	legacyItem := &Cipher{Type: api.CipherTypeSecureNote, Name: "legacy", SecureNote: &SecureNote{}}
	p, err := encryptCipherPayload(legacyItem, legacy)
	if err != nil || p.Data != "" || p.Name[:2] != "2." {
		t.Fatal("V1 policy")
	}
	ik, _ := crypto.GenerateSymmetricKey()
	mixed, _ := encryptCipherFields(legacyItem, ik)
	wrapped, _ := crypto.WrapKey(ik, modern)
	for id, key := range map[string]*crypto.SymmetricKey{"modern": modern, "legacy": legacy} {
		protected, _ := crypto.WrapKey(key, stretched)
		resp := api.SyncResponse{Profile: api.Profile{ID: id, Key: protected}}
		if key.IsXAES() {
			resp.Profile.AccountKeys = v.AccountKeys
			resp.Folders = []api.EncryptedFolder{{ID: "f", Name: v.EncryptedFolderName}}
			resp.Ciphers = []api.EncryptedCipher{v.Ciphers[0].Encrypted, {ID: "old", Key: &wrapped, Name: mixed.Name, Type: legacyItem.Type, SecureNote: mixed.SecureNote}}
		} else {
			resp.Ciphers = []api.EncryptedCipher{{ID: "old", Name: p.Name, Type: p.Type, SecureNote: p.SecureNote}}
		}
		raw, err := json.Marshal(resp)
		if err != nil {
			t.Fatal(err)
		}
		if err = disk.SaveSnapshot(&store.Snapshot{SchemaVersion: store.CurrentSchemaVersion, AccountID: id, Email: id + "@example.org", ServerURL: server, KDF: cfg, KDFSalt: salt, ProtectedKey: protected, RawSyncJSON: raw}); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewService(ServiceConfig{AccountID: "modern", Store: disk, Secrets: newMemSecretStore()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, id := range []string{"modern", "legacy", "modern"} {
		if _, err := s.SwitchAccount(id); err != nil {
			t.Fatal(err)
		}
		if err := s.UnlockWithPassword(ctx, password); err != nil {
			t.Fatal(err)
		}
		if s.userKey.IsXAES() != (id == "modern") {
			t.Fatal("wrong policy after switch")
		}
		if id == "modern" && (len(s.AllCiphers()) != 2 || len(s.Folders()) != 1) {
			t.Fatal("mixed coverage")
		}
		probe := new(sessionKeyProbe)
		if err := s.EnableBiometricUnlock(probe); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(probe.saved, s.userKey.Serialized()) || !bytes.Equal(probe.input, make([]byte, len(probe.saved))) {
			t.Fatal("biometric encoding")
		}
		s.Lock()
		key, err := crypto.SymmetricKeyFromBytes(probe.saved)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UnlockWithUserKey(ctx, key); err != nil {
			t.Fatal(err)
		}
		if err := s.SetLocalUnlockPassword(ctx, password, []byte("123456"), false); err != nil {
			t.Fatal(err)
		}
		s.Lock()
		if err := s.UnlockWithLocalCredential(ctx, []byte("123456")); err != nil {
			t.Fatal(err)
		}
		s.Lock()
	}
}

func TestV2UpgradeAndEmptyVault(t *testing.T) {
	var v struct {
		UserKey     []byte
		AccountKeys json.RawMessage
	}
	loadSDK(t, "v2-pbkdf2-blob", &v)
	modern, _ := crypto.SymmetricKeyFromBytes(v.UserKey)
	old, _ := crypto.GenerateSymmetricKey()
	w1, _ := crypto.WrapKey(old, modern)
	w2, _ := crypto.WrapKey(modern, old)
	opt := api.UserDecryptionOptions{UserKeyID: modern.ID(), Upgrade: &api.UpgradeToken{WrappedUserKey1: w1, WrappedUserKey2: w2}}
	resp := api.SyncResponse{Profile: api.Profile{AccountKeys: v.AccountKeys}}
	resp.UserDecryption, _ = json.Marshal(opt)
	for _, k := range []*crypto.SymmetricKey{old.Clone(), modern.Clone()} {
		data, err := decryptSyncResponse(&resp, k)
		if err != nil || !modern.Equal(k) {
			t.Fatal("upgrade failed", err)
		}
		data.zero()
	}
	bad, _ := crypto.GenerateSymmetricKey()
	opt.Upgrade.WrappedUserKey1, _ = crypto.WrapKey(bad, modern)
	resp.UserDecryption, _ = json.Marshal(opt)
	if _, err := decryptSyncResponse(&resp, old.Clone()); !errors.Is(err, crypto.ErrAccountState) {
		t.Fatal("nonreciprocal upgrade")
	}
	resp.UserDecryption = nil
	if _, err := decryptSyncResponse(&resp, old); err == nil {
		t.Fatal("unverified downgrade")
	}
	resp.Profile.AccountKeys = nil
	if _, err := decryptSyncResponse(&resp, modern); err == nil {
		t.Fatal("unverified empty vault")
	}
}

func TestBlobEditPreservesExtensions(t *testing.T) {
	var v struct{ UserKey []byte }
	loadSDK(t, "v2-pbkdf2-blob", &v)
	owner, _ := crypto.SymmetricKeyFromBytes(v.UserKey)
	ik, _ := crypto.GenerateSymmetricKey()
	key, _ := crypto.WrapKey(ik, owner)
	data := blobMap{"type": "login", "username": "", "password": nil, "autofillOnPageLoad": true, "httpAuthenticationEnabled": true,
		"uris": []any{blobMap{"uri": "https://example.org", "extension": []byte{1, 2, 3}}}, "future": "hidden"}
	root := blobMap{"version": "1", "future": true, "content": blobMap{"name": "before", "typeData": data}}
	raw, _ := crypto.EncodeCBOR(root)
	w, e, err := crypto.SealVaultItem(ik, raw)
	if err != nil {
		t.Fatal(err)
	}
	blob, _ := json.Marshal(sealedBlob{1, w, e})
	wire, _ := json.Marshal(string(blob))
	c, err := decryptCipher(&api.EncryptedCipher{ID: "id", Type: api.CipherTypeLogin, Data: wire, Key: &key}, owner)
	if err != nil || !c.UnknownBlobFields {
		t.Fatal("extensions not detected", err)
	}
	clone := cloneCipher(c)
	clone.ID, clone.Key = "", nil
	if _, err := encryptCipherPayload(clone, owner); !errors.Is(err, ErrSealedField) {
		t.Fatal("clone lost hidden fields")
	}
	if !errors.Is(c.checkShare(), ErrSealedField) {
		t.Fatal("share offered despite unknown fields")
	}
	c = cloneCipher(c)
	c.Name = "after"
	payload, err := encryptCipherPayload(c, owner)
	if err != nil {
		t.Fatal(err)
	}
	var b sealedBlob
	if json.Unmarshal([]byte(payload.Data), &b) != nil || b.Wrapped == w || b.Envelope == e {
		t.Fatal("CEK reused")
	}
	next, err := b.open(ik)
	if err != nil {
		t.Fatal(err)
	}
	root["content"].(blobMap)["name"] = "after"
	want, _ := crypto.EncodeCBOR(root)
	got, _ := crypto.EncodeCBOR(next)
	if !bytes.Equal(got, want) {
		t.Fatal("edit changed hidden data")
	}
	c.Login.URIs = nil
	if _, err := encryptCipherPayload(c, owner); !errors.Is(err, ErrSealedField) {
		t.Fatal("ambiguous array change")
	}
}

func TestV2CloneUsesFreshKeyDespiteResidualData(t *testing.T) {
	var v struct {
		UserKey []byte
		Ciphers []sdkItem
	}
	loadSDK(t, "v2-pbkdf2-blob", &v)
	owner, err := crypto.SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := decryptCipher(&v.Ciphers[0].Encrypted, owner)
	if err != nil {
		t.Fatal(err)
	}
	c.ID, c.Key = "", nil
	c.Name = "new"
	p, err := encryptCipherPayload(c, owner)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var enc api.EncryptedCipher
	if err := json.Unmarshal(wire, &enc); err != nil {
		t.Fatal(err)
	}
	got, err := decryptCipher(&enc, owner)
	if err != nil || got.Name != "new" || got.SealedKeyID == c.SealedKeyID || bytes.Equal(enc.Data, c.Data) {
		t.Fatal("stale source reused", err)
	}
}

func TestLegacyURIIntegrity(t *testing.T) {
	var v struct{ UserKey []byte }
	loadSDK(t, "v2-pbkdf2-blob", &v)
	modern, _ := crypto.SymmetricKeyFromBytes(v.UserKey)
	legacy, _ := crypto.GenerateSymmetricKey()
	ik, _ := crypto.GenerateSymmetricKey()
	p, err := encryptCipherFields(&Cipher{Type: api.CipherTypeLogin, Name: "login", Login: &Login{URIs: []LoginURI{
		{URI: "https://no-checksum.test"}, {URI: "https://bad-checksum.test"}, {URI: "https://valid.test"},
	}}}, ik)
	if err != nil {
		t.Fatal(err)
	}
	p.Login.URIs[0].URIChecksum = nil
	p.Login.URIs[1].URIChecksum = p.Login.URIs[2].URIChecksum
	for _, owner := range []*crypto.SymmetricKey{legacy, modern} {
		wrapped, err := crypto.WrapKey(ik, owner)
		if err != nil {
			t.Fatal(err)
		}
		c, err := decryptCipher(&api.EncryptedCipher{Key: &wrapped, Type: p.Type, Name: p.Name, Login: p.Login}, owner)
		if err != nil {
			t.Fatal(err)
		}
		want := 2
		if owner.IsXAES() {
			want = 1
		}
		if len(c.Login.URIs) != want || c.Login.URIs[want-1].URI != "https://valid.test" || want == 2 && c.Login.URIs[0].URI != "https://no-checksum.test" {
			t.Fatal("incorrect checksum policy")
		}
	}
}

func TestRefreshUnlockTracksWrapperAndSalt(t *testing.T) {
	const email = "test@example.org"
	const salt = "Verbatim Salt"
	pw := []byte("test")
	key, err := crypto.GenerateSymmetricKey()
	if err != nil {
		t.Fatal(err)
	}
	wrap := func(s string, n uint32) string {
		mk, err := crypto.DeriveKeyFromPassword(pw, s, crypto.KDFConfig{Iterations: n})
		if err != nil {
			t.Fatal(err)
		}
		stretched, _ := crypto.StretchMasterKey(mk)
		w, err := crypto.WrapKey(key, stretched)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	w := wrap(salt, 5000)
	snap := &store.Snapshot{Email: email}
	resp := &api.SyncResponse{Profile: api.Profile{Key: w}, UserDecryption: json.RawMessage(`{"masterPasswordUnlock":{"kdf":{"kdfType":0,"iterations":5000}}}`)}
	tok := &api.TokenResponse{UserDecryptionOptions: &api.UserDecryptionOptions{MasterPasswordUnlock: &api.MasterPasswordUnlock{Salt: salt, MasterKeyWrappedUserKey: w}}}
	if err := ResolveUnlock(snap, resp, tok); err != nil {
		t.Fatal(err)
	}
	check := func(wantSalt string, iters uint32) {
		t.Helper()
		if snap.KDFSalt != wantSalt || snap.KDF.Iterations != iters {
			t.Fatal("stale unlock parameters")
		}
		got, err := snapshotUserKey(snap, pw)
		if err != nil || !key.Equal(got) {
			t.Fatal("offline unlock failed", err)
		}
	}
	check(salt, 5000)
	refresh := func(r *api.SyncResponse) {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := RefreshUnlock(snap, r, raw); err != nil {
			t.Fatal(err)
		}
	}
	refresh(&api.SyncResponse{Profile: api.Profile{Key: w}, UserDecryption: json.RawMessage(`{"masterPasswordUnlock":{}}`)})
	check(salt, 5000)
	refresh(&api.SyncResponse{Profile: api.Profile{Key: wrap(email, 8000), KDFIters: 8000}})
	check("", 8000)
}

func FuzzBlobInput(f *testing.F) {
	f.Add([]byte(`"{}"`))
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = parseBlob(b)
		if root, err := decodeBlob(b); err == nil {
			c := &Cipher{Type: api.CipherTypeLogin}
			if new(blobCodec).apply(root, c) == nil {
				_, _ = encodeBlob(c, root)
			}
		}
	})
}
