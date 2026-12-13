package health

import (
	"strings"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func strongLogin(id, user, pw string, uris ...string) *state.Cipher {
	c := login(id, pw, uris...)
	c.Login.Username = user
	return c
}

// No authenticator key: neither TOTP nor passkey counts. Passwordless
// logins still count; hidden ones do not.
func TestNoAuthenticator(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	withTOTP := strongLogin("totp", "u@example.com", "Unique-Strong-Pass-123!", "https://totp.example.com")
	withTOTP.Login.TOTP = "JBSWY3DPEHPK3PXP"
	withPasskey := strongLogin("passkey", "u@example.com", "Unique-Strong-Pass-124!", "https://passkey.example.com")
	withPasskey.Login.Fido2Credentials = []state.Fido2Credential{{CredentialID: "1"}}
	hidden := strongLogin("hidden", "u@example.com", "Unique-Strong-Pass-125!", "https://hidden.example.com")
	hidden.HidePassword = true
	r := Analyze([]*state.Cipher{
		withTOTP, withPasskey, hidden,
		strongLogin("none", "u@example.com", "Unique-Strong-Pass-126!", "https://none.example.com"),
		strongLogin("nopw", "u@example.com", "", "https://nopw.example.com"),
	}, now)
	if got := ids(r.NoAuthenticator); len(got) != 2 || got[0] != "none" || got[1] != "nopw" {
		t.Fatalf("NoAuthenticator = %v", got)
	}
}

// Incomplete: no password, no website, or neither. Hidden logins are
// left out because their password cannot be judged.
func TestIncomplete(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	hidden := strongLogin("hidden", "u@example.com", "", "")
	hidden.HidePassword = true
	r := Analyze([]*state.Cipher{
		strongLogin("both", "u@example.com", ""),
		strongLogin("nopw", "u@example.com", "", "https://a.example.com"),
		strongLogin("nouri", "u@example.com", "Unique-Strong-Pass-123!"),
		strongLogin("blankuri", "u@example.com", "Unique-Strong-Pass-124!", " "),
		strongLogin("ok", "u@example.com", "Unique-Strong-Pass-125!", "https://ok.example.com"),
		hidden,
	}, now)
	type expect struct {
		id                string
		noPassword, noURI bool
	}
	var got []expect
	for _, it := range r.Incomplete {
		got = append(got, expect{it.CipherID, it.NoPassword, it.NoWebsite})
	}
	want := []expect{
		{"blankuri", false, true},
		{"both", true, true},
		{"nopw", true, false},
		{"nouri", false, true},
	}
	if len(got) != len(want) {
		t.Fatalf("Incomplete = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("Incomplete[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// Stale passwords: set (or created) five or more years ago. A password
// revision date wins over the creation date.
func TestStalePasswords(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	ago := func(years int) *time.Time {
		tm := now.AddDate(-years, 0, 0)
		return &tm
	}
	old := strongLogin("old", "u@example.com", "Unique-Strong-Pass-123!", "https://old.example.com")
	old.CreationDate = ago(9)
	old.Login.PasswordRevisionDate = ago(6)
	recent := strongLogin("recent", "u@example.com", "Unique-Strong-Pass-124!", "https://recent.example.com")
	recent.CreationDate = ago(9)
	recent.Login.PasswordRevisionDate = ago(4)
	created := strongLogin("created", "u@example.com", "Unique-Strong-Pass-125!", "https://created.example.com")
	created.CreationDate = ago(7)
	r := Analyze([]*state.Cipher{old, recent, created}, now)
	if len(r.Stale) != 2 || r.Stale[0].CipherID != "created" || r.Stale[0].Since != 2019 ||
		r.Stale[1].CipherID != "old" || r.Stale[1].Since != 2020 {
		t.Fatalf("Stale = %+v", r.Stale)
	}
}

// Personal passwords: the username, a part of it, or the site name
// inside an otherwise strong password. Short pieces do not count.
func TestPersonalPassword(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	r := Analyze([]*state.Cipher{
		strongLogin("byuser", "alex.morgan@northwind.dev", "Morgan-Strong-Pass-99!", "https://example.com"),
		strongLogin("bysite", "someone@elsewhere.dev", "GitHub-Strong-Pass-99!", "https://github.com"),
		strongLogin("shorty", "lee@example.com", "lee-Strong-Pass-99!!", "https://example.com"),
		strongLogin("clean", "alex@northwind.dev", "Unique-Strong-Pass-123!", "https://example.com"),
	}, now)
	if len(r.Weak) != 2 {
		t.Fatalf("Weak = %+v", r.Weak)
	}
	for _, it := range r.Weak {
		if it.Weakness != WeakPersonal {
			t.Fatalf("Weak = %+v", r.Weak)
		}
	}
	if r.Weak[0].CipherID != "bysite" || r.Weak[1].CipherID != "byuser" {
		t.Fatalf("Weak = %+v", r.Weak)
	}
}

func TestWeaknessOfCipher(t *testing.T) {
	if got := WeaknessOfCipher(nil); got != NotWeak {
		t.Fatalf("nil cipher weakness = %v", got)
	}
	cases := []struct {
		cipher *state.Cipher
		want   Weakness
	}{
		{strongLogin("empty", "u@example.com", ""), NotWeak},
		{strongLogin("common", "u@example.com", "P@ssw0rd"), WeakCommon},
		{strongLogin("personal", "alex.morgan@northwind.dev", "Morgan-Strong-Pass-99!"), WeakPersonal},
		{strongLogin("clean", "alex@northwind.dev", "Unique-Strong-Pass-123!"), NotWeak},
	}
	for _, tc := range cases {
		if got := WeaknessOfCipher(tc.cipher); got != tc.want {
			t.Errorf("%s weakness = %v, want %v", tc.cipher.ID, got, tc.want)
		}
	}
}

// Passport and license expiration dates flag expired and soon-expiring
// documents; a document is valid through its expiration date.
func TestExpiringDocuments(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	when := now.AddDate(0, 0, -1)
	archived := &state.Cipher{
		ID: "arch", Name: "Old Passport", Type: api.CipherTypePassport, ArchivedDate: &when,
		Passport: &state.Passport{Surname: "Doe", GivenName: "Alice", ExpirationDate: "2020-01-01"},
	}
	r := Analyze([]*state.Cipher{
		{ID: "expired-pass", Name: "Passport", Type: api.CipherTypePassport,
			Passport: &state.Passport{Surname: "Doe", GivenName: "Alice", ExpirationDate: "2024-03-09"}},
		{ID: "expired-month", Name: "License", Type: api.CipherTypeDriversLicense,
			DriversLicense: &state.DriversLicense{FirstName: "Bob", LastName: "Doe", ExpirationDate: "2026-11"}},
		{ID: "soon", Name: "License soon", Type: api.CipherTypeDriversLicense,
			DriversLicense: &state.DriversLicense{FirstName: "Carol", LastName: "Doe", ExpirationDate: "2027-01-10"}},
		{ID: "today", Name: "License today", Type: api.CipherTypeDriversLicense,
			DriversLicense: &state.DriversLicense{FirstName: "Dan", LastName: "Doe", ExpirationDate: "2026-12-13"}},
		{ID: "bad-date", Name: "Passport ?", Type: api.CipherTypePassport,
			Passport: &state.Passport{Surname: "Doe", GivenName: "Eve", ExpirationDate: "someday"}},
		{ID: "far", Name: "Passport far", Type: api.CipherTypePassport,
			Passport: &state.Passport{Surname: "Doe", GivenName: "Fred", ExpirationDate: "2032-03-09"}},
		archived,
	}, now)
	if len(r.Documents) != 4 {
		t.Fatalf("Documents = %+v", r.Documents)
	}
	// Expired first (by name), then expiring soon: the license expiring
	// today is valid through today and counts as expiring, not expired.
	var got []string
	for _, d := range r.Documents {
		got = append(got, d.CipherID)
	}
	want := []string{"expired-month", "expired-pass", "soon", "today"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Documents order = %v, want %v", got, want)
	}
	if !r.Documents[0].Expired || !r.Documents[1].Expired || r.Documents[2].Expired || r.Documents[3].Expired {
		t.Fatalf("expired flags = %+v", r.Documents)
	}
	if r.Documents[1].Expires != "2024-03-09" || r.Documents[1].Subtitle != "Alice Doe" {
		t.Fatalf("Documents[1] = %+v", r.Documents[1])
	}
	if r.TotalIssues() != 4 {
		t.Fatalf("TotalIssues = %d", r.TotalIssues())
	}
	// The date writ large: valid through the expiration day itself.
	if state.DocumentExpired(&state.Cipher{Type: api.CipherTypePassport, Passport: &state.Passport{ExpirationDate: "2999-01-01"}}) {
		t.Fatal("far-future passport expired")
	}
}

// Archived items settle every finding: they are out of the report.
func TestArchivedItemsSkipped(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	when := now.AddDate(-8, 0, 0)
	archived := strongLogin("arch", "u@example.com", "qwerty", "http://arch.example.com")
	archived.ArchivedDate = &when
	archived.CreationDate = &when
	archived.Type = api.CipherTypeLogin
	r := Analyze([]*state.Cipher{archived}, now)
	if r.TotalIssues() != 0 {
		t.Fatalf("archived item reported: %+v", r)
	}
}
