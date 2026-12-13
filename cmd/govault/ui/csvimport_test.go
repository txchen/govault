package ui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/export"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const csvImportSample = "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\r\n" +
	"Work,1,login,GitHub,,,0,,https://github.com,alice@work.example.com,csv-secret,\r\n" +
	"Work,,note,Scratch,,0,,,\r\n"

func TestCSVImportReviewAndApply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.csv")
	if err := os.WriteFile(path, []byte(csvImportSample), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.PickFiles = func(nsgotest.FilePick) []core.File {
		return []core.File{{Name: "vault.csv", Path: path}}
	}
	app.Post(func() { m.StartImport(m.Scope) })
	app.WaitFor("id:import-view", 2*time.Second)

	sess := m.ImportSession.Get()
	if sess == nil || len(sess.Plan.Entries) != 2 {
		t.Fatalf("session = %+v", sess)
	}
	for _, e := range sess.Plan.Entries {
		if e.Class != export.ClassNew || e.Action != export.ActionCreate {
			t.Fatalf("entry %s = class %v action %v, want new/create", e.Item.Name, e.Class, e.Action)
		}
	}
	if sess.Plan.Entries[0].FolderName != "Work" {
		t.Fatalf("folder name = %q", sess.Plan.Entries[0].FolderName)
	}

	app.Post(func() { m.ApplyImport() })
	app.WaitUntil(2*time.Second, func() bool { return m.ImportSession.Get() == nil })

	svc.mu.RLock()
	defer svc.mu.RUnlock()
	var login *state.Cipher
	note := false
	for _, c := range svc.ciphers {
		if c.Login != nil && c.Login.Username == "alice@work.example.com" {
			login = c
		}
		if c.Name == "Scratch" && c.SecureNote != nil {
			note = true
		}
	}
	if login == nil || login.Login.Password != "csv-secret" {
		t.Fatalf("imported login = %+v", login)
	}
	if login.FolderID == nil {
		t.Fatal("imported login has no folder")
	}
	var folder *state.Folder
	for i := range svc.folders {
		if svc.folders[i].ID == *login.FolderID {
			folder = &svc.folders[i]
		}
	}
	if folder == nil || folder.Name != "Work" {
		t.Fatalf("folder = %+v", folder)
	}
	if !note {
		t.Fatal("imported note missing")
	}
}
