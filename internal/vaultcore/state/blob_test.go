package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func loadSDK(t *testing.T, name string, out any) {
	t.Helper()
	b, err := os.ReadFile("../crypto/testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatal(err)
	}
}
func TestSDKBlobSchema(t *testing.T) {
	var vs []struct {
		Type, CEK, Envelope string
		Expected            json.RawMessage
	}
	loadSDK(t, "blobs", &vs)
	for _, v := range vs {
		t.Run(v.Type, func(t *testing.T) {
			raw, _ := base64.StdEncoding.DecodeString(v.CEK)
			pt, err := crypto.OpenDataEnvelope(raw, v.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			root, err := decodeBlob(pt)
			if err != nil {
				t.Fatal(err)
			}
			variant := root["content"].(blobMap)["typeData"].(blobMap)["type"].(string)
			c := &Cipher{Type: api.CipherType(slices.Index(variants[:], variant))}
			if err := new(blobCodec).apply(root, c); err != nil || c.UnknownBlobFields {
				t.Fatal("schema", err)
			}
			out, err := encodeBlob(c, blobMap{})
			if err != nil {
				t.Fatal(err)
			}
			m, err := decodeBlob(out)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := json.Marshal(m)
			var want blobMap
			if json.Unmarshal(v.Expected, &want) != nil {
				t.Fatal("expected map")
			}
			expected, _ := json.Marshal(want)
			if !bytes.Equal(got, expected) {
				t.Fatal("schema mismatch")
			}
			root["future"] = []byte{1, 2, 3}
			root["content"].(blobMap)["typeData"].(blobMap)["newField"] = "preserve"
			c.Name = "edited"
			out, err = encodeBlob(c, root)
			if err != nil {
				t.Fatal(err)
			}
			m, _ = decodeBlob(out)
			if !bytes.Equal(m["future"].([]byte), []byte{1, 2, 3}) || m["content"].(blobMap)["typeData"].(blobMap)["newField"] != "preserve" {
				t.Fatal("unknown fields dropped")
			}
		})
	}
}

type sdkItem struct {
	Encrypted api.EncryptedCipher
	Decrypted struct {
		Name, Notes string
		Login       *Login
		Attachments []struct{ FileName, Key string }
	}
	Keys struct {
		CipherKey   string
		Attachments map[string]struct {
			Contents struct{ Encrypted, Decrypted []byte }
		}
	}
}

func TestSDKVault(t *testing.T) {
	for _, name := range []string{"v2-pbkdf2-blob", "v2-argon2id-blob"} {
		t.Run(name, func(t *testing.T) {
			var v struct {
				AccountKeys                       json.RawMessage
				UserKey                           []byte
				Ciphers, OrgCiphers               []sdkItem
				OrgKey, AttachmentPlaintextSHA256 string
			}
			loadSDK(t, name, &v)
			k, err := crypto.SymmetricKeyFromBytes(v.UserKey)
			if err != nil {
				t.Fatal(err)
			}
			resp := api.SyncResponse{Profile: api.Profile{AccountKeys: v.AccountKeys}}
			if v.OrgKey != "" {
				resp.Profile.Organizations = []api.ProfileOrganization{{ID: "org", Key: v.OrgKey, Enabled: true}}
			}
			data, err := decryptSyncResponse(&resp, k)
			if err != nil {
				t.Fatal(err)
			}
			defer data.zero()
			for _, it := range v.OrgCiphers {
				got, err := decryptCipher(&it.Encrypted, data.orgKeys["org"])
				if err != nil || got.Name != it.Decrypted.Name {
					t.Fatal("org", err)
				}
			}
			for _, it := range v.Ciphers {
				got, err := decryptCipher(&it.Encrypted, k)
				if err != nil {
					t.Fatal(err)
				}
				if got.Name != it.Decrypted.Name || got.Notes != it.Decrypted.Notes || got.Login == nil || got.Login.Username != it.Decrypted.Login.Username || got.Login.Password != it.Decrypted.Login.Password {
					t.Fatal("login mismatch")
				}
				ik, err := crypto.UnwrapKey(*got.Key, k)
				if err != nil || base64.StdEncoding.EncodeToString(ik.Serialized()) != it.Keys.CipherKey {
					t.Fatal("cipher key")
				}
				for i, att := range got.Attachments {
					ak, err := attachmentKey(att.Key, ik)
					if err != nil || att.FileName != it.Decrypted.Attachments[i].FileName || base64.StdEncoding.EncodeToString(ak.Serialized()) != it.Decrypted.Attachments[i].Key {
						t.Fatal("attachment key or name")
					}
					file := it.Keys.Attachments[att.ID].Contents
					pt, err := crypto.DecryptBuffer(file.Encrypted, ak)
					h := sha256.Sum256(pt)
					if err != nil || !bytes.Equal(pt, file.Decrypted) || hex.EncodeToString(h[:]) != v.AttachmentPlaintextSHA256 {
						t.Fatal("file")
					}
				}
				got.Name = "edited"
				p, err := encryptCipherPayload(got, k)
				if err != nil {
					t.Fatal(err)
				}
				if len(p.Attachments2) != len(got.Attachments) {
					t.Fatal("attachment payload")
				}
				// The response uses an array, not the request's ID maps.
				p.Attachments = nil
				p.Attachments2 = nil
				wire, err := json.Marshal(p)
				if err != nil || !bytes.Contains(wire, []byte(`"name":null`)) {
					t.Fatal("payload")
				}
				var enc api.EncryptedCipher
				if json.Unmarshal(wire, &enc) != nil {
					t.Fatal("wire")
				}
				again, err := decryptCipher(&enc, k)
				if err != nil || again.Name != "edited" || again.Login.Username != got.Login.Username {
					t.Fatal("edit", err)
				}
			}
		})
	}
}
