package state

import (
	"context"
	"strings"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func TestService_NewTypeCiphersRoundTrip(t *testing.T) {
	t.Run("bank account", func(t *testing.T) {
		env := newVaultTestEnv(t)
		svc := loggedInTestService(t, env)
		bank := &BankAccount{BankName: "First Bank", NameOnAccount: "Alice Doe", AccountType: "checking", AccountNumber: "12345", RoutingNumber: "021000021", Pin: "4321"}
		created, err := svc.SaveCipher(context.Background(), &Cipher{Type: api.CipherTypeBankAccount, Name: "Everyday", BankAccount: bank})
		if err != nil {
			t.Fatalf("SaveCipher: %v", err)
		}
		if created.BankAccount == nil || created.BankAccount.BankName != bank.BankName || created.BankAccount.AccountNumber != bank.AccountNumber || created.BankAccount.Pin != bank.Pin {
			t.Fatalf("created BankAccount = %+v", created.BankAccount)
		}
		env.mu.Lock()
		enc := env.ciphers[created.ID].BankAccount
		env.mu.Unlock()
		if enc == nil || enc.AccountNumber == nil || strings.Contains(*enc.AccountNumber, "12345") {
			t.Fatalf("account number not encrypted: %+v", enc)
		}
		bankType := api.CipherTypeBankAccount
		got := svc.Search("", SearchFilter{Type: &bankType})
		if len(got) != 1 || got[0].ID != created.ID || got[0].Subtitle != "First Bank" {
			t.Fatalf("Search(BankAccount) = %+v", got)
		}
		if found := svc.Search("first bank", SearchFilter{}); len(found) == 0 || found[0].ID != created.ID {
			t.Fatalf("Search(first bank) = %+v", found)
		}
	})

	t.Run("drivers license", func(t *testing.T) {
		env := newVaultTestEnv(t)
		svc := loggedInTestService(t, env)
		lic := &DriversLicense{FirstName: "Alice", LastName: "Doe", LicenseNumber: "D123", IssuingState: "CA"}
		created, err := svc.SaveCipher(context.Background(), &Cipher{Type: api.CipherTypeDriversLicense, Name: "License", DriversLicense: lic})
		if err != nil {
			t.Fatalf("SaveCipher: %v", err)
		}
		if created.DriversLicense == nil || created.DriversLicense.LicenseNumber != lic.LicenseNumber || created.DriversLicense.IssuingState != lic.IssuingState {
			t.Fatalf("created DriversLicense = %+v", created.DriversLicense)
		}
		licType := api.CipherTypeDriversLicense
		got := svc.Search("", SearchFilter{Type: &licType})
		if len(got) != 1 || got[0].ID != created.ID || got[0].Subtitle != "Alice Doe, CA" {
			t.Fatalf("Search(DriversLicense) = %+v", got)
		}
		if found := svc.Search("D123", SearchFilter{}); len(found) == 0 || found[0].ID != created.ID {
			t.Fatalf("Search(D123) = %+v", found)
		}
	})

	t.Run("passport", func(t *testing.T) {
		env := newVaultTestEnv(t)
		svc := loggedInTestService(t, env)
		pass := &Passport{Surname: "Doe", GivenName: "Alice", PassportNumber: "P987", IssuingCountry: "US"}
		created, err := svc.SaveCipher(context.Background(), &Cipher{Type: api.CipherTypePassport, Name: "Passport", Passport: pass})
		if err != nil {
			t.Fatalf("SaveCipher: %v", err)
		}
		if created.Passport == nil || created.Passport.PassportNumber != pass.PassportNumber || created.Passport.Surname != pass.Surname {
			t.Fatalf("created Passport = %+v", created.Passport)
		}
		passType := api.CipherTypePassport
		got := svc.Search("", SearchFilter{Type: &passType})
		if len(got) != 1 || got[0].ID != created.ID || got[0].Subtitle != "Alice Doe, US" {
			t.Fatalf("Search(Passport) = %+v", got)
		}
		if found := svc.Search("P987", SearchFilter{}); len(found) == 0 || found[0].ID != created.ID {
			t.Fatalf("Search(P987) = %+v", found)
		}
	})
}
