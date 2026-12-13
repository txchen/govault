package ui

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// The editor for the newer item types keeps what the editor does not show:
// unknown fields inside the type body survive a draft round trip.
func TestNewTypeDraftRoundTripKeepsUnknownFields(t *testing.T) {
	bank := &state.Cipher{
		ID: "c-bank", Type: api.CipherTypeBankAccount, Name: "Checking",
		BankAccount: &state.BankAccount{
			BankName: "First Bank", AccountNumber: "12345", Pin: "4321",
			Extra: map[string]json.RawMessage{"futureField": json.RawMessage(`"x"`)},
		},
	}
	lic := &state.Cipher{
		ID: "c-lic", Type: api.CipherTypeDriversLicense, Name: "License",
		DriversLicense: &state.DriversLicense{FirstName: "Alice", LastName: "Doe", LicenseNumber: "D123", IssuingState: "CA"},
	}
	pass := &state.Cipher{
		ID: "c-pass", Type: api.CipherTypePassport, Name: "Passport",
		Passport: &state.Passport{Surname: "Doe", GivenName: "Alice", PassportNumber: "P987", IssuingCountry: "US"},
	}
	for _, c := range []*state.Cipher{bank, lic, pass} {
		d := draftFromCipher(c)
		d.Name = "Renamed"
		saved := cipherFromDraft(d)
		if saved.Name != "Renamed" || saved.Type != c.Type {
			t.Fatalf("%s: saved header = %+v", c.ID, saved)
		}
		switch c.Type {
		case api.CipherTypeBankAccount:
			if saved.BankAccount == nil || saved.BankAccount.BankName != "First Bank" || saved.BankAccount.AccountNumber != "12345" || saved.BankAccount.Pin != "4321" {
				t.Fatalf("bank = %+v", saved.BankAccount)
			}
			if string(saved.BankAccount.Extra["futureField"]) != `"x"` {
				t.Fatalf("unknown bank field lost: %v", saved.BankAccount.Extra)
			}
		case api.CipherTypeDriversLicense:
			if saved.DriversLicense == nil || saved.DriversLicense.LicenseNumber != "D123" || saved.DriversLicense.IssuingState != "CA" {
				t.Fatalf("license = %+v", saved.DriversLicense)
			}
		case api.CipherTypePassport:
			if saved.Passport == nil || saved.Passport.PassportNumber != "P987" || saved.Passport.Surname != "Doe" {
				t.Fatalf("passport = %+v", saved.Passport)
			}
		}
	}
}

func TestNewTypeDetailAndEditor(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-bank"] = &state.Cipher{
		ID: "c-bank", Type: api.CipherTypeBankAccount, Name: "Checking",
		BankAccount: &state.BankAccount{BankName: "First Bank", AccountNumber: "12345", Pin: "4321"},
	}
	svc.order = append(svc.order, "c-bank")
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-bank") })
	app.WaitFor("id:detail-bank-account-number-reveal", 2*time.Second)
	app.Find("text:First Bank")

	app.Press("id:detail-edit")
	app.WaitFor("id:editor-bank-account-number", 2*time.Second)
	app.Post(func() {
		m.MutateDraft(func(d *EditDraft) { d.BankName = "Second Bank" })
		m.SaveDraft(root)
	})
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		c := svc.ciphers["c-bank"]
		return c != nil && c.BankAccount != nil && c.BankAccount.BankName == "Second Bank" && c.BankAccount.AccountNumber == "12345"
	})
}
