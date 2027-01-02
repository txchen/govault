package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/txchen/govault/internal/fakeserver"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/profile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestKeyedV1LoginSearchWithoutChecksums(t *testing.T) {
	g := newGV(t)
	cases := map[string]string{fakeserver.ItemEmpty: "legacy-personal.test", fakeserver.ItemOrgShared: "legacy-team.test"}
	for id, host := range cases {
		g.srv.SetLegacyLoginURI(id, "https://"+host)
	}
	g.login()
	for id, host := range cases {
		for flag, value := range map[string]string{"--search": host, "--url": "https://" + host} {
			out := g.mustRun("list", "items", flag, value)
			var items []struct{ ID string }
			if json.Unmarshal([]byte(out), &items) != nil || len(items) != 1 || items[0].ID != id {
				t.Errorf("%s did not match %s", flag, host)
			}
		}
	}
}

func TestV2AccountExportCarriesBlob(t *testing.T) {
	raw, err := os.ReadFile("../vaultcore/crypto/testdata/v2-pbkdf2-blob.json")
	var v struct {
		UserKey     []byte
		AccountKeys json.RawMessage
		Ciphers     []struct{ Encrypted api.EncryptedCipher }
	}
	if err != nil || json.Unmarshal(raw, &v) != nil {
		t.Fatal("fixture")
	}
	k, err := crypto.SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	item := v.Ciphers[0].Encrypted
	item.EncryptedFor = new("user")
	item.EncryptedByKeyID = new(k.ID())
	wire, err := json.Marshal(api.SyncResponse{Profile: api.Profile{AccountKeys: v.AccountKeys}, Ciphers: []api.EncryptedCipher{item}})
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct{ Ciphers []map[string]json.RawMessage }
	if json.Unmarshal(wire, &snapshot) != nil || len(snapshot.Ciphers) != 1 || string(snapshot.Ciphers[0]["name"]) != "null" {
		t.Fatal("blob must not serialize an empty EncString")
	}
	view, err := state.OpenVault(wire, k)
	if err != nil {
		t.Fatal(err)
	}
	defer view.Close()
	data, err := new(app).exportAccount(&profile.Vault{VaultView: view})
	if err != nil || !bytes.Contains(data, []byte(`"data"`)) {
		t.Fatal("missing sealed data", err)
	}
	var backup struct{ Items []map[string]json.RawMessage }
	if json.Unmarshal(data, &backup) != nil || len(backup.Items) != 1 {
		t.Fatal("bad account export")
	}
	fields := backup.Items[0]
	if name, ok := fields["name"]; ok && string(name) != "null" {
		t.Fatal("export includes a legacy name")
	}
	if fields["encryptedFor"] == nil || fields["encryptedByKeyId"] == nil {
		t.Fatal("lost blob key metadata")
	}
	got, err := openAccountExport(&profile.Writer{View: view}, data)
	if err != nil || len(got.Items) != 1 || got.Items[0].Name != view.Ciphers[0].Name || got.Items[0].Login == nil {
		t.Fatal("incomplete encrypted export", err)
	}
}
