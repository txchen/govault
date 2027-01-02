package state

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

func TestFieldReorderSaveAndSync(t *testing.T) {
	for _, version := range []string{"V1", "V2"} {
		t.Run(version, func(t *testing.T) {
			var owner *crypto.SymmetricKey
			var resp api.SyncResponse
			item := &Cipher{Type: api.CipherTypeLogin, Name: "fields", Login: &Login{}, Fields: []CustomField{
				{Name: "duplicate", Type: 1, Value: "hidden-value"},
				{Name: "duplicate", Value: "text"}, {}, {Type: 2, Value: "true"}, {Type: 3, LinkedID: new(101)},
			}}
			if version == "V2" {
				account, key := sdkVault(t)
				owner, resp.Profile.AccountKeys = key, account.AccountKeys
			} else {
				key, err := crypto.GenerateSymmetricKey()
				if err != nil {
					t.Fatal(err)
				}
				defer key.Zero()
				owner = key
				item.Fields[0].Extra = map[string]json.RawMessage{"extension": json.RawMessage(`42`)}
			}
			payload, err := encryptCipherPayload(item, owner)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			resp.Ciphers = make([]api.EncryptedCipher, 1)
			wire := &resp.Ciphers[0]
			if err := json.Unmarshal(raw, wire); err != nil {
				t.Fatal(err)
			}
			wire.ID, wire.RevisionDate = "item", new(time.Now().UTC())
			// Serve the last encrypted PUT on the next /sync, not the editor's
			// plaintext copy. SaveCipher also reads the current item before PUT.
			mux := http.NewServeMux()
			mux.HandleFunc("/api/ciphers/item", func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut {
					var updated api.EncryptedCipher
					if err := json.NewDecoder(r.Body).Decode(&updated); err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					updated.ID, updated.RevisionDate = wire.ID, new(time.Now().UTC())
					*wire = updated
				}
				json.NewEncoder(w).Encode(wire)
			})
			svc := loginSDK(t, owner, resp, mux)
			c, err := svc.GetCipher("item")
			if err != nil || len(c.Fields) != 5 || c.Fields[0].Value != "hidden-value" || c.Fields[4].LinkedID == nil || *c.Fields[4].LinkedID != 101 {
				t.Fatal("initial sync", err)
			}
			if version == "V1" && string(c.Fields[0].Extra["extension"]) != "42" {
				t.Fatal("initial sync lost V1 field extension")
			}
			f := c.Fields
			want := []CustomField{f[4], f[1], f[2], f[3], f[0]}
			c.Fields = want
			saved, err := svc.SaveCipher(t.Context(), c)
			if err != nil || !reflect.DeepEqual(saved.Fields, want) {
				t.Fatal("save lost field order or metadata", err)
			}
			if err := svc.forceSync(t.Context()); err != nil {
				t.Fatal(err)
			}
			got, err := svc.GetCipher("item")
			if err != nil || !reflect.DeepEqual(got.Fields, want) {
				t.Fatal("sync lost field order or metadata", err)
			}
		})
	}
}

func TestFieldReorderV2Extensions(t *testing.T) {
	for _, extendedRow := range []bool{false, true} {
		rows := []any{blobMap{"type": uint64(0), "name": "first"}, blobMap{"type": uint64(1), "name": "second"}}
		root := blobMap{"version": "1", "future": "preserve", "content": blobMap{
			"name": "item", "typeData": blobMap{"type": "login"}, "fields": rows,
		}}
		if extendedRow {
			rows[0].(blobMap)["future"] = "row metadata"
		}
		c := &Cipher{Type: api.CipherTypeLogin}
		if err := new(blobCodec).apply(root, c); err != nil || !c.UnknownBlobFields {
			t.Fatal("extensions not detected", err)
		}
		c.Fields[0], c.Fields[1] = c.Fields[1], c.Fields[0]
		raw, err := encodeBlob(c, root)
		if extendedRow {
			// V2 row extensions are positional: never silently reassign them.
			if !errors.Is(err, ErrSealedField) || raw != nil {
				t.Fatal("expected refusal to rewrite extended rows", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		got, err := decodeBlob(raw)
		if err != nil || got["future"] != "preserve" {
			t.Fatal("item extension lost", err)
		}
		out := &Cipher{Type: c.Type}
		if err := new(blobCodec).apply(got, out); err != nil || !reflect.DeepEqual(out.Fields, c.Fields) {
			t.Fatal("field order lost", err)
		}
	}
}
