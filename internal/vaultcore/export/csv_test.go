package export

import (
	"errors"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
)

const sampleCSV = "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n" +
	"Work,1,login,GitHub,Primary,\"Recovery: a7f2-9c1e\nPin: 1234\",0,,https://github.com,alice@gh.example.com,gh-secret,JBSWY3DPEHPK3PXP\r\n" +
	"Work,,note,Scratch,,0,,,\r\n" +
	",,login,Bank Server,,PIN: 99,1,2026-01-02T03:04:05Z,https://bank.example.com,alice,,\r\n"

func TestReadCSV(t *testing.T) {
	v, err := ReadCSV([]byte(sampleCSV))
	if err != nil {
		t.Fatalf("ReadCSV: %v", err)
	}
	if len(v.Folders) != 1 || v.Folders[0].Name != "Work" {
		t.Fatalf("folders = %+v", v.Folders)
	}
	if len(v.Items) != 3 {
		t.Fatalf("items = %+v", v.Items)
	}
	it := v.Items[0]
	if it.Type != api.CipherTypeLogin || it.Name != "GitHub" || !it.Favorite || it.Notes == nil || *it.Notes != "Primary" {
		t.Fatalf("item 0 = %+v", it)
	}
	if it.Login == nil || it.Login.Username == nil || *it.Login.Username != "alice@gh.example.com" || it.Login.Password == nil || *it.Login.Password != "gh-secret" {
		t.Fatalf("login = %+v", it.Login)
	}
	if len(it.Login.URIs) != 1 || it.Login.URIs[0].URI == nil || *it.Login.URIs[0].URI != "https://github.com" {
		t.Fatalf("uris = %+v", it.Login.URIs)
	}
	if len(it.Fields) != 2 || it.Fields[0].Name == nil || *it.Fields[0].Name != "Recovery" || it.Fields[1].Value == nil || *it.Fields[1].Value != "1234" {
		t.Fatalf("fields = %+v", it.Fields)
	}
	if it.FolderID == nil || *it.FolderID != v.Folders[0].ID {
		t.Fatalf("folder = %v", it.FolderID)
	}
	if note := v.Items[1]; note.Type != api.CipherTypeSecureNote || note.SecureNote == nil {
		t.Fatalf("note = %+v", note)
	}
	third := v.Items[2]
	if third.Reprompt != 1 || third.ArchivedDate == nil || third.FolderID != nil {
		t.Fatalf("third = %+v", third)
	}
}

func TestReadCSVRejectsNonCSV(t *testing.T) {
	for _, data := range []string{"", "a,b\n1,2\n", "{not csv"} {
		if _, err := ReadCSV([]byte(data)); !errors.Is(err, ErrNotBitwardenCSV) {
			t.Fatalf("ReadCSV(%q) err = %v", data, err)
		}
	}
}
