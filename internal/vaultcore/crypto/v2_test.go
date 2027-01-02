package crypto

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestXAES(t *testing.T) {
	n := []byte("ABCDEFGHIJKLMNOPQRSTUVWX")
	for _, v := range []struct {
		k         byte
		aad, want string
	}{
		{1, "", "ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271"},
		{3, "c2sp.org/XAES-256-GCM", "986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d"},
	} {
		a, err := xaesGCM(bytes.Repeat([]byte{v.k}, 32), n[:12])
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(a.Seal(nil, n[12:], []byte("XAES-256-GCM"), []byte(v.aad))) != v.want {
			t.Fatal("XAES KAT")
		}
	}
}

func vector(t *testing.T, file string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + file + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
func decode64(t *testing.T, s string) []byte {
	t.Helper()
	v, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
func checkHex(t *testing.T, b []byte, want string) {
	t.Helper()
	if hex.EncodeToString(b) != want {
		t.Fatal("SDK bytes differ")
	}
}

type wireCheckpoint struct{ Protected, IV, AAD, Tag string }

func checkEnvelope(t *testing.T, raw []byte, k *SymmetricKey, plain []byte, v *wireCheckpoint) {
	t.Helper()
	e, err := parseEncrypt0(raw)
	if err != nil {
		t.Fatal(err)
	}
	nonce := e.Unprotected[5]
	if v != nil {
		checkHex(t, e.Protected, v.Protected)
		checkHex(t, nonce, v.IV)
		checkHex(t, encStructure(e.Protected), v.AAD)
		checkHex(t, e.Ciphertext[len(e.Ciphertext)-16:], v.Tag)
	}
	a, err := k.aead(nonce)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sealEncrypt0(a, nonce, e.Protected, plain), raw) {
		t.Fatal("SDK reseal mismatch")
	}
}

func TestSDKAccounts(t *testing.T) {
	for _, name := range []string{"v2-argon2id-blob", "v2-pbkdf2-blob"} {
		t.Run(name, func(t *testing.T) {
			var v struct {
				Password, MasterPasswordAuthenticationHash, UserKeyID, EncryptedFolderName, ExpectedFolderName, EncryptedCipherKey, EncryptedData, PrivateKey, SigningKey, OrgKey, OrgPlain string
				MasterPasswordUnlock                                                                                                                                                        struct{ Salt, MasterKeyWrappedUserKey string }
				ExpectedHex                                                                                                                                                                 struct{ MK, Enc, Mac, UK string }
				ExpectedCipherAndFolderCheckpoints                                                                                                                                          struct {
					Folder, Item, BlobHeader wireCheckpoint
					IK, CEK, BlobBytes       string
				}
				AccountKeys struct {
					PublicKeyEncryptionKeyPair struct{ WrappedPrivateKey, PublicKey, SignedPublicKey string }
					SignatureKeyPair           struct{ WrappedSigningKey, VerifyingKey string }
					SecurityState              struct{ SecurityState string }
				}
			}
			vector(t, name, &v)
			cfg := KDFConfig{Iterations: 600000}
			if name == "v2-argon2id-blob" {
				cfg = KDFConfig{Type: KDFArgon2id, Iterations: 6, MemoryMB: 32, Parallelism: 4}
			}
			u := v.MasterPasswordUnlock
			mk, err := DeriveKeyFromPassword([]byte(v.Password), u.Salt, cfg)
			if err != nil {
				t.Fatal(err)
			}
			checkHex(t, mk[:], v.ExpectedHex.MK)
			if HashMasterPasswordForServer(mk, []byte(v.Password)) != v.MasterPasswordAuthenticationHash {
				t.Fatal("server hash")
			}
			stretched, _ := StretchMasterKey(mk)
			checkHex(t, stretched.Enc[:], v.ExpectedHex.Enc)
			checkHex(t, stretched.Mac[:], v.ExpectedHex.Mac)
			k, err := DecryptUserKey(u.MasterKeyWrappedUserKey, mk)
			if err != nil {
				t.Fatal(err)
			}
			checkHex(t, k.Serialized(), v.ExpectedHex.UK)
			if k.ID() != v.UserKeyID {
				t.Fatal("key ID")
			}
			wrapper, _ := ParseEncString(u.MasterKeyWrappedUserKey)
			again, err := EncryptBytesWithIV(k.Serialized(), wrapper.IV, stretched)
			if err != nil || again.String() != u.MasterKeyWrappedUserKey {
				t.Fatal("master wrapper")
			}
			pair, sign := v.AccountKeys.PublicKeyEncryptionKeyPair, v.AccountKeys.SignatureKeyPair
			account := AccountState{Private: pair.WrappedPrivateKey, Signing: sign.WrappedSigningKey, Verifying: sign.VerifyingKey, Public: pair.PublicKey, SignedPublic: pair.SignedPublicKey, Security: v.AccountKeys.SecurityState.SecurityState, Version: new(2)}
			priv, err := VerifyAccountState(k, account)
			if err != nil {
				t.Fatal(err)
			}
			der, err := x509.MarshalPKCS8PrivateKey(priv)
			if err != nil || !bytes.Equal(der, decode64(t, v.PrivateKey)) {
				t.Fatal("private key")
			}
			signing, _ := ParseEncString(account.Signing)
			sk, err := openCOSE(signing.COSE, k, uint64(101))
			if err != nil || !bytes.Equal(sk, decode64(t, v.SigningKey)) {
				t.Fatal("signing key")
			}
			if v.OrgKey != "" {
				org, err := DecryptOrgKey(v.OrgKey, priv)
				if err != nil || !bytes.Equal(org.Serialized(), decode64(t, v.OrgPlain)) {
					t.Fatal("organization key")
				}
			}
			for _, change := range []func(*AccountState){
				func(s *AccountState) { s.Security = s.SignedPublic },
				func(s *AccountState) { s.Version = new(1) },
				func(s *AccountState) { s.SignedPublic = "" },
				func(s *AccountState) { s.Verifying = s.Public },
				func(s *AccountState) { s.Public = "invalid" },
				func(s *AccountState) { s.Private = s.Signing },
				func(s *AccountState) {
					raw := decode64(t, s.Security)
					raw[len(raw)-1] ^= 1
					s.Security = base64.StdEncoding.EncodeToString(raw)
				},
			} {
				changed := account
				change(&changed)
				if _, err := VerifyAccountState(k, changed); err == nil {
					t.Fatal("accepted invalid account state")
				}
			}
			cp := v.ExpectedCipherAndFolderCheckpoints
			folder, err := DecryptString(v.EncryptedFolderName, k)
			if err != nil || folder != v.ExpectedFolderName {
				t.Fatal("folder")
			}
			e, _ := ParseEncString(v.EncryptedFolderName)
			checkEnvelope(t, e.COSE, k, pkcs7Pad([]byte(folder), 32), &cp.Folder)
			ik, err := UnwrapKey(v.EncryptedCipherKey, k)
			if err != nil {
				t.Fatal(err)
			}
			checkHex(t, ik.Serialized(), cp.IK)
			e, _ = ParseEncString(v.EncryptedCipherKey)
			checkEnvelope(t, e.COSE, k, ik.Serialized(), &cp.Item)
			var data struct {
				Wrapped  string `json:"wrapped_cek"`
				Envelope string
			}
			if json.Unmarshal([]byte(v.EncryptedData), &data) != nil {
				t.Fatal("data")
			}
			e, _ = ParseEncString(data.Wrapped)
			cek, err := DecryptBytes(e, ik)
			if err != nil {
				t.Fatal(err)
			}
			checkHex(t, cek, cp.CEK)
			b, _ := unpadMin(cek, 65)
			key, err := parseCOSEKey(b, gcm)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := OpenVaultItem(ik, data.Wrapped, data.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			padded := padMin(pt, 64)
			checkHex(t, padded, cp.BlobBytes)
			checkEnvelope(t, decode64(t, data.Envelope), key, padded, &cp.BlobHeader)
		})
	}
}

func TestSDKDataEnvelopes(t *testing.T) {
	var vectors []struct{ Type, CEK, Envelope, CBORSHA256, PaddedSHA256 string }
	vector(t, "blobs", &vectors)
	if len(vectors) != 8 {
		t.Fatal("missing vectors")
	}
	for _, v := range vectors {
		t.Run(v.Type, func(t *testing.T) {
			raw := decode64(t, v.CEK)
			pt, err := OpenDataEnvelope(raw, v.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(pt)
			checkHex(t, digest[:], v.CBORSHA256)
			padded := padMin(pt, 64)
			digest = sha256.Sum256(padded)
			checkHex(t, digest[:], v.PaddedSHA256)
			b, _ := unpadMin(raw, 65)
			k, err := parseCOSEKey(b, gcm)
			if err != nil {
				t.Fatal(err)
			}
			wire := decode64(t, v.Envelope)
			checkEnvelope(t, wire, k, padded, nil)
			if _, err := SymmetricKeyFromBytes(raw); err == nil {
				t.Fatal("CEK accepted as account key")
			}
			for _, i := range []int{6, 50, len(wire) - 1} {
				wire[i] ^= 1
				if _, err := OpenDataEnvelope(raw, base64.StdEncoding.EncodeToString(wire)); err == nil {
					t.Fatal("tampering accepted")
				}
				wire[i] ^= 1
			}
		})
	}
}
