package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestHealthViewCountsAndOpensFlaggedItem(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "c-gitlab", Type: api.CipherTypeLogin, Name: "GitLab", Login: &state.Login{Password: "gh-secret-password"}})
	add(&state.Cipher{ID: "c-router", Type: api.CipherTypeLogin, Name: "Router", Login: &state.Login{Password: "admin", URIs: []state.LoginURI{{URI: "http://router.example.net"}}}})
	add(&state.Cipher{ID: "c-old-card", Type: api.CipherTypeCard, Name: "Old Card", Card: &state.Card{ExpMonth: "1", ExpYear: "2020"}})

	var model *AppModel
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		model = NewAppModel(cx, svc, PlatformHooks{})
		model.MainWinVisible.Set(true)
		model.RefreshVaultData()
		return MainWindowView(cx, model)
	}, nsgotest.Size(1100, 900))

	app.WaitFor("id:sidebar-health >> text:8", 2*time.Second)
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	for id, want := range map[string]string{"reused": "2", "weak": "1", "cards": "1", "unsecured": "1"} {
		app.Find("id:health-count-" + id + " >> text:" + want)
	}
	app.Find("id:health-view >> text:Expired 01/2020")
	if app.Exists("id:health-view >> text:gh-secret-password") {
		t.Fatal("health view shows a raw password")
	}

	app.Press("id:health-view >> text:Router >> nth=0")
	app.WaitUntil(2*time.Second, func() bool { c := model.ActiveCipher.Get(); return c != nil && c.ID == "c-router" })
	app.WaitFor("id:detail-view >> text:Router", 2*time.Second)
	if model.Route.Get() != RouteVault || model.SelectedID.Get() != "c-router" {
		t.Fatalf("route=%v selected=%q", model.Route.Get(), model.SelectedID.Get())
	}

	app.Post(func() {
		svc.ciphers["c-router"].Login.Password = "x7#Kq9!vLm2@Pz4w&Rt8"
		svc.ciphers["c-router"].Login.TOTP = "JBSWY3DPEHPK3PXP"
		svc.ciphers["c-router"].Login.URIs = []state.LoginURI{{URI: "https://router.example.net"}}
		svc.ciphers["c-gitlab"].Login.Password = "Unique-Strong-Pass-123!"
		svc.ciphers["c-gitlab"].Login.TOTP = "JBSWY3DPEHPK3PXP"
		svc.ciphers["c-gitlab"].Login.URIs = []state.LoginURI{{URI: "https://gitlab.example.com"}}
		svc.ciphers["c-old-card"].DeletedDate = &time.Time{}
		model.RefreshVaultData()
		model.Route.Set(RouteHealth)
	})
	app.WaitFor("id:health-all-clear", 2*time.Second)
	if app.Exists("id:sidebar-health-badge") {
		t.Fatal("badge shown with no issues")
	}
}

func TestHealthMergeDuplicates(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(24 * time.Hour)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID: "dup-old", Type: api.CipherTypeLogin, Name: "Example (old)", Notes: "other note",
		RevisionDate: &older,
		Login: &state.Login{
			Username: "sam@example.com", Password: "x7#Kq9!vLm2@Other8#Rt",
			URIs: []state.LoginURI{{URI: "https://example.com"}, {URI: "https://gist.example.com"}},
		},
	})
	add(&state.Cipher{
		ID: "dup-new", Type: api.CipherTypeLogin, Name: "Example", Notes: "keeper note",
		RevisionDate: &newer,
		Login: &state.Login{
			Username: "sam@example.com", Password: "K7#vLm2@Pz4wKeeper9!",
			URIs: []state.LoginURI{{URI: "https://example.com"}},
		},
	})
	// A read-only duplicate pair may not merge.
	for _, id := range []string{"ro-1", "ro-2"} {
		add(&state.Cipher{
			ID: id, Type: api.CipherTypeLogin, Name: "Shared " + id, ReadOnly: true,
			Login: &state.Login{Username: "lee", Password: "Shared-Password-123!",
				URIs: []state.LoginURI{{URI: "https://readonly.example.org"}}},
		})
	}

	app, _, _ := startSecurityApp(t, svc, PlatformHooks{})

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	app.WaitFor("id:health-merge-duplicates >> nth=0", 2*time.Second)
	if !app.Enabled("id:health-merge-duplicates >> nth=0") {
		t.Fatal("merge button disabled for a mergeable duplicate group")
	}
	if app.Enabled("id:health-merge-duplicates >> nth=1") {
		t.Fatal("merge button enabled for a read-only duplicate group")
	}
	// The newest row is badged as kept, the other shows its differing
	// password, and the read-only group says why it cannot merge.
	app.Find("id:health-view >> text:Kept · newest >> nth=0")
	app.Find("id:health-view >> text:Different password")
	app.Find("id:health-view >> text:This item is read-only.")

	// Cancelling the preview changes nothing.
	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitFor("id:merge-dialog", 2*time.Second)
	if !app.Exists("id:merge-dialog >> text:Its password goes to history") {
		t.Fatal("merge preview does not say where the other password goes")
	}
	app.Press("id:merge-cancel")
	app.Settle()
	if c, _ := svc.GetCipher("dup-old"); c.DeletedDate != nil {
		t.Fatal("cancelled merge still trashed the other login")
	}

	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitFor("id:merge-confirm", 2*time.Second)
	app.Press("id:merge-confirm")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-old")
		return err == nil && c.DeletedDate != nil
	})
	keeper, err := svc.GetCipher("dup-new")
	if err != nil {
		t.Fatal(err)
	}
	if keeper.Login.Password != "K7#vLm2@Pz4wKeeper9!" {
		t.Fatal("merged login does not keep the newest password")
	}
	if !strings.Contains(keeper.Notes, "keeper note") || !strings.Contains(keeper.Notes, "other note") {
		t.Fatalf("merged notes = %q", keeper.Notes)
	}
	if len(keeper.Login.URIs) != 2 {
		t.Fatalf("merged URIs = %+v", keeper.Login.URIs)
	}
	found := false
	for _, h := range keeper.PasswordHistory {
		found = found || h.Password == "x7#Kq9!vLm2@Other8#Rt"
	}
	if !found {
		t.Fatalf("merged password history = %+v", keeper.PasswordHistory)
	}
	app.WaitUntil(2*time.Second, func() bool {
		return !app.Exists("id:health-view >> text:Example (old)")
	})
}

func TestHealthMergeDialogChoicesAndUndo(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(24 * time.Hour)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID: "dup-old", Type: api.CipherTypeLogin, Name: "Example (old)", Notes: "old note",
		RevisionDate: &older,
		Attachments:  []state.Attachment{{ID: "att-1", FileName: "keys.txt"}},
		Login: &state.Login{
			Username: "sam@example.com", Password: "x7#Kq9!vLm2@Other8#Rt", TOTP: "old-totp-secret",
			URIs: []state.LoginURI{{URI: "https://example.com"}, {URI: "https://gist.example.com"}},
		},
	})
	add(&state.Cipher{
		ID: "dup-new", Type: api.CipherTypeLogin, Name: "Example", Notes: "new note",
		RevisionDate: &newer,
		Login: &state.Login{
			Username: "sam@example.com", Password: "K7#vLm2@Pz4wKeeper9!", TOTP: "new-totp-secret",
			URIs: []state.LoginURI{{URI: "https://example.com"}},
		},
	})
	snapshot, err := svc.GetCipher("dup-old")
	if err != nil {
		t.Fatal(err)
	}

	app, model, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-merge-duplicates >> nth=0", 2*time.Second)
	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitFor("id:merge-dialog", 2*time.Second)
	// The older item's attachment is not copied and says so in the preview.
	app.Find("id:merge-dialog >> text:1 attachment not copied")

	// Keep the older item, but keep the newer password active.
	app.Press("id:merge-keeper-dup-old")
	app.WaitUntil(2*time.Second, func() bool {
		d := model.MergeDialog.Get()
		return d != nil && d.KeeperID == "dup-old" && d.PasswordID == "dup-old"
	})
	app.Press("id:merge-password-dup-new")
	app.WaitUntil(2*time.Second, func() bool {
		d := model.MergeDialog.Get()
		return d != nil && d.PasswordID == "dup-new"
	})
	app.Press("id:merge-confirm")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-new")
		return err == nil && c.DeletedDate != nil
	})

	keeper, err := svc.GetCipher("dup-old")
	if err != nil {
		t.Fatal(err)
	}
	if keeper.Login.Password != "K7#vLm2@Pz4wKeeper9!" {
		t.Fatalf("merged password = %q, want the chosen newer one", keeper.Login.Password)
	}
	if keeper.Login.TOTP != "old-totp-secret" {
		t.Fatalf("kept authenticator key = %q", keeper.Login.TOTP)
	}
	foundField, foundHistory := false, false
	for _, f := range keeper.Fields {
		foundField = foundField || f.Value == "new-totp-secret"
	}
	for _, h := range keeper.PasswordHistory {
		foundHistory = foundHistory || h.Password == "x7#Kq9!vLm2@Other8#Rt"
	}
	if !foundField || !foundHistory {
		t.Fatalf("merged fields=%+v history=%+v", keeper.Fields, keeper.PasswordHistory)
	}
	if len(keeper.Attachments) != 1 {
		t.Fatalf("keeper attachments = %+v, want its own kept", keeper.Attachments)
	}

	// Undo restores the other item and the keeper as it was.
	app.Post(func() { model.undoMerge(snapshot, []string{"dup-new"}) })
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-new")
		return err == nil && c.DeletedDate == nil
	})
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-old")
		return err == nil && c.Login.Password == "x7#Kq9!vLm2@Other8#Rt" && c.Notes == "old note"
	})
}

func TestHealthMergeRepromptAfterPreview(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID: "dup-a", Type: api.CipherTypeLogin, Name: "Example A", Reprompt: 1,
		Login: &state.Login{Username: "sam", Password: "x7#Kq9!vLm2@Other8#Rt",
			URIs: []state.LoginURI{{URI: "https://example.com"}}},
	})
	add(&state.Cipher{
		ID: "dup-b", Type: api.CipherTypeLogin, Name: "Example B",
		Login: &state.Login{Username: "sam", Password: "K7#vLm2@Pz4wKeeper9!",
			URIs: []state.LoginURI{{URI: "https://example.com"}}},
	})

	app, model, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-merge-duplicates >> nth=0", 2*time.Second)
	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitFor("id:merge-dialog", 2*time.Second)
	if model.Reprompt.Get().Open {
		t.Fatal("master password asked before the merge preview")
	}
	app.Press("id:merge-confirm")
	verifyReprompt(app, model)
	// Neither item has a revision date, so the first stays keeper.
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("dup-b")
		return err == nil && c.DeletedDate != nil
	})
}

func TestMergeDialogRevealsSecrets(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{
		ID: "dup-a", Type: api.CipherTypeLogin, Name: "Example A", Reprompt: 1,
		Login: &state.Login{Username: "sam", Password: "x7#Kq9!vLm2@Other8#Rt", TOTP: "JBSWY3DPEHPK3PXP",
			URIs: []state.LoginURI{{URI: "https://example.com"}}},
	})
	add(&state.Cipher{
		ID: "dup-b", Type: api.CipherTypeLogin, Name: "Example B",
		Login: &state.Login{Username: "sam", Password: "K7#vLm2@Pz4wKeeper9!", TOTP: "KRSXG5CTMVRXEZLUKN2XAZLSKRUGS3TH",
			URIs: []state.LoginURI{{URI: "https://example.com"}}},
	})

	app, model, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Press("id:sidebar-health")
	app.WaitFor("id:health-merge-duplicates >> nth=0", 2*time.Second)
	app.Press("id:health-merge-duplicates >> nth=0")
	app.WaitFor("id:merge-dialog", 2*time.Second)

	// An unprotected password reveals at once, no reprompt.
	if app.Exists("id:merge-dialog >> text:K7#vLm2@Pz4wKeeper9!") {
		t.Fatal("password shown before its reveal")
	}
	app.Press("id:merge-reveal-password-dup-b")
	app.WaitUntil(2*time.Second, func() bool {
		return app.Exists("id:merge-dialog >> text:K7#vLm2@Pz4wKeeper9!")
	})
	if model.Reprompt.Get().Open {
		t.Fatal("unprotected reveal asked for the master password")
	}

	// A protected password stays masked until the reprompt allows it.
	if app.Exists("id:merge-dialog >> text:x7#Kq9!vLm2@Other8#Rt") {
		t.Fatal("protected password shown before the reprompt")
	}
	app.Press("id:merge-reveal-password-dup-a")
	verifyReprompt(app, model)
	app.WaitUntil(2*time.Second, func() bool {
		return app.Exists("id:merge-dialog >> text:x7#Kq9!vLm2@Other8#Rt")
	})

	// The unprotected item's live code is already showing; the
	// protected item's stays masked until its own reveal.
	codeOf := func(id string) string {
		c, err := svc.GetCipher(id)
		if err != nil {
			return ""
		}
		return mergeTOTPCode(c)
	}
	app.WaitUntil(2*time.Second, func() bool {
		code := codeOf("dup-b")
		return code != "" && app.Exists("id:merge-dialog >> text:"+code)
	})
	if app.Exists("id:merge-dialog >> text:" + codeOf("dup-a")) {
		t.Fatal("protected authenticator code shown before its reveal")
	}
	app.Press("id:merge-reveal-totp-dup-a")
	verifyReprompt(app, model)
	app.WaitUntil(2*time.Second, func() bool {
		code := codeOf("dup-a")
		return code != "" && app.Exists("id:merge-dialog >> text:"+code)
	})
}

func TestHealthFixActions(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "weak-one", Type: api.CipherTypeLogin, Name: "Weak One",
		Login: &state.Login{Username: "bob@example.com", Password: "admin123", URIs: []state.LoginURI{{URI: "https://weak.example.com"}}}})
	add(&state.Cipher{ID: "plain-one", Type: api.CipherTypeLogin, Name: "Plain One",
		Login: &state.Login{Username: "carol@example.com", Password: "Plain-Strong-Pass-99!", URIs: []state.LoginURI{{URI: "http://plain.example.com/login"}}}})
	add(&state.Cipher{ID: "card-old", Type: api.CipherTypeCard, Name: "Old Card",
		Card: &state.Card{ExpMonth: "1", ExpYear: "2020"}})

	app, model, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.OnAlert = func(core.AlertConfig) int { return 1 }

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	app.WaitFor("id:health-action-switch-https >> nth=0", 2*time.Second)
	app.WaitFor("id:health-action-archive >> nth=0", 2*time.Second)
	app.WaitFor("id:health-action-new-password >> nth=0", 2*time.Second)

	// Switch to HTTPS rewrites the URI and clears the finding.
	app.Press("id:health-action-switch-https >> nth=0")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("plain-one")
		return err == nil && len(c.Login.URIs) == 1 && c.Login.URIs[0].URI == "https://plain.example.com/login"
	})

	// Archiving the expired card settles its finding.
	app.Press("id:health-action-archive >> nth=0")
	app.WaitUntil(2*time.Second, func() bool {
		c, err := svc.GetCipher("card-old")
		return err == nil && c.ArchivedDate != nil
	})

	// New password opens the editor with a generated password filled in.
	app.Press("id:health-action-new-password >> nth=0")
	app.WaitUntil(2*time.Second, func() bool {
		d := model.EditDraft.Get()
		return model.EditMode.Get() && d != nil && d.ID == "weak-one" && d.Password != "" && d.Password != "admin123"
	})
	if model.Route.Get() != RouteVault {
		t.Fatalf("route = %v, want the editor on the vault route", model.Route.Get())
	}
}

func TestDetailShowsWeakPasswordHint(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "weak-one", Type: api.CipherTypeLogin, Name: "Weak One",
		Login: &state.Login{Username: "bob@example.com", Password: "admin123", URIs: []state.LoginURI{{URI: "https://weak.example.com"}}}})
	add(&state.Cipher{ID: "strong-one", Type: api.CipherTypeLogin, Name: "Strong One",
		Login: &state.Login{Username: "bob@example.com", Password: "Unique-Strong-Pass-123!", URIs: []state.LoginURI{{URI: "https://strong.example.com"}}}})

	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	app.Post(func() { m.SelectCipher(root, "weak-one") })
	app.WaitFor("id:detail-weak-password", 2*time.Second)
	app.Find("id:detail-weak-password >> text:Weak password:")
	if app.Exists("id:detail-view >> text:admin123") {
		t.Fatal("detail pane shows the weak password itself")
	}

	app.Post(func() { m.SelectCipher(root, "strong-one") })
	app.WaitForGone("id:detail-weak-password", 2*time.Second)
}

func TestListShowsExpiredCardIcon(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "card-expired", Type: api.CipherTypeCard, Name: "Old Card",
		Card: &state.Card{Brand: "Visa", ExpMonth: "1", ExpYear: "2020"}})
	add(&state.Cipher{ID: "card-valid", Type: api.CipherTypeCard, Name: "Good Card",
		Card: &state.Card{Brand: "Visa", ExpMonth: "12", ExpYear: "2099"}})

	app, _, _ := startSecurityApp(t, svc, PlatformHooks{})
	// Both cards are in All Items; only the expired one carries the icon.
	app.WaitFor("id:vault-row-card-expired", 2*time.Second)
	if app.Exists("id:vault-row-card-expired >> nth=1") {
		t.Fatal("more than one expired card icon in the list")
	}
}

func TestDetailShowsExpiredBadge(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "card-expired", Type: api.CipherTypeCard, Name: "Old Card",
		Card: &state.Card{ExpMonth: "1", ExpYear: "2020"}})
	add(&state.Cipher{ID: "card-valid", Type: api.CipherTypeCard, Name: "Good Card",
		Card: &state.Card{ExpMonth: "12", ExpYear: "2099"}})
	add(&state.Cipher{ID: "pass-expired", Type: api.CipherTypePassport, Name: "Old Passport",
		Passport: &state.Passport{ExpirationDate: "2024-03-09"}})
	add(&state.Cipher{ID: "pass-valid", Type: api.CipherTypePassport, Name: "Good Passport",
		Passport: &state.Passport{ExpirationDate: "2032-03-09"}})
	add(&state.Cipher{ID: "lic-expired", Type: api.CipherTypeDriversLicense, Name: "Old License",
		DriversLicense: &state.DriversLicense{ExpirationDate: "2025-06-01"}})
	add(&state.Cipher{ID: "lic-valid", Type: api.CipherTypeDriversLicense, Name: "Good License",
		DriversLicense: &state.DriversLicense{ExpirationDate: "2032-06-01"}})

	app, m, root := startSecurityApp(t, svc, PlatformHooks{})
	for _, id := range []string{"card-expired", "pass-expired", "lic-expired"} {
		app.Post(func() { m.SelectCipher(root, id) })
		app.WaitFor("id:detail-expired >> text:Expired", 2*time.Second)
	}
	for _, id := range []string{"card-valid", "pass-valid", "lic-valid"} {
		app.Post(func() { m.SelectCipher(root, id) })
		app.WaitForGone("id:detail-expired", 2*time.Second)
	}
}

func TestHealthExpiringDocuments(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	add := func(c *state.Cipher) {
		svc.ciphers[c.ID] = c
		svc.order = append(svc.order, c.ID)
	}
	add(&state.Cipher{ID: "pass-expired", Type: api.CipherTypePassport, Name: "Passport",
		Passport: &state.Passport{GivenName: "Alex", Surname: "Doe", ExpirationDate: "2024-03-09"}})
	add(&state.Cipher{ID: "lic-expired", Type: api.CipherTypeDriversLicense, Name: "License",
		DriversLicense: &state.DriversLicense{FirstName: "Alex", LastName: "Doe", ExpirationDate: "2025-06-01"}})
	add(&state.Cipher{ID: "pass-valid", Type: api.CipherTypePassport, Name: "New Passport",
		Passport: &state.Passport{GivenName: "Alex", Surname: "Doe", ExpirationDate: "2032-03-09"}})

	app, _, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.WaitFor("id:vault-row-document-expired >> nth=0", 2*time.Second)
	app.Find("id:vault-row-document-expired >> nth=1")
	if app.Exists("id:vault-row-document-expired >> nth=2") {
		t.Fatal("more than two expired document icons in the list")
	}

	app.Press("id:sidebar-health")
	app.WaitFor("id:health-view", 2*time.Second)
	app.Find("id:health-count-documents >> text:2")
	app.Find("id:health-view >> text:Expired 2024-03-09")
}

func TestTrashExpiringSoonNotice(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	old := time.Now().Add(-26 * 24 * time.Hour)
	recent := time.Now().Add(-24 * time.Hour)
	for id, when := range map[string]time.Time{"gone-soon": old, "gone-recent": recent} {
		svc.ciphers[id] = &state.Cipher{ID: id, Type: api.CipherTypeLogin, Name: id, DeletedDate: &when,
			Login: &state.Login{Username: "u", Password: "x"}}
		svc.order = append(svc.order, id)
	}
	app, _, _ := startSecurityApp(t, svc, PlatformHooks{})
	app.Press("id:sidebar-trash")
	app.WaitFor("id:trash-expiring-soon", 2*time.Second)
	app.Find("id:trash-expiring-soon >> text:will be deleted permanently soon")
}
