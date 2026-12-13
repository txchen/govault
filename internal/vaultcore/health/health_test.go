package health

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func login(id, password string, uris ...string) *state.Cipher {
	l := &state.Login{Username: id + "@example.com", Password: password}
	for _, u := range uris {
		l.URIs = append(l.URIs, state.LoginURI{URI: u})
	}
	return &state.Cipher{ID: id, Name: id, Type: api.CipherTypeLogin, Login: l}
}

func card(id, month, year string) *state.Cipher {
	return &state.Cipher{ID: id, Name: id, Type: api.CipherTypeCard, Card: &state.Card{Brand: "Visa", ExpMonth: month, ExpYear: year}}
}

func ids(items []Issue) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.CipherID
	}
	return out
}

func TestWeakReason(t *testing.T) {
	weak := map[string]Weakness{
		"P@ssw0rd":           WeakCommon,
		"Summer2024!":        WeakCommon,
		"Xk9#mQ":             WeakShort,
		"abcdefghij1":        WeakPattern,
		"aaaaaaaaaaaaaa":     WeakPattern,
		"9182736450":         WeakOneClass,
		"kitchenwindow":      WeakOneClass,
		"abababababababab12": WeakGuessable,
	}
	for pw, want := range weak {
		if got := WeaknessOf(pw); got != want {
			t.Errorf("WeaknessOf(%q) = %v, want %v", pw, got, want)
		}
	}
	for _, pw := range []string{"x7#Kq9!vLm2@Pz4w&Rt8", "Tr0ub4dor&3x", "correct horse battery staple", "lantern-orbit-meadow-42"} {
		if got := WeaknessOf(pw); got != NotWeak {
			t.Errorf("WeaknessOf(%q) = %v, want strong", pw, got)
		}
	}
}

func TestAnalyze(t *testing.T) {
	now := time.Date(2026, 5, 15, 12, 0, 0, 0, time.UTC)
	deleted := now.Add(-time.Hour)
	const shared = "Shared-Secret-Value-99"

	trashed := login("trashed", shared)
	trashed.DeletedDate = &deleted
	hidden := login("hidden", "password")
	hidden.HidePassword = true

	report := Analyze([]*state.Cipher{
		login("a", shared, "https://a.example.com"),
		login("b", shared, "http://b.example.com/login"),
		login("c", shared),
		login("d", "Unique-Strong-Pass-123!"),
		login("e", "qwerty"),
		login("local", "Local-Dev-Strong-1!", "http://localhost:8080", "http://127.0.0.1", "http://[::1]:3000", "http://printer.local"),
		trashed,
		hidden,
		card("expired", "04", "2026"),
		card("soon", "6", "26"),
		card("valid", "12", "2027"),
		card("nodate", "", ""),
	}, now)

	if len(report.Reused) != 1 || report.Reused[0].Count != 3 || len(report.Reused[0].Items) != 3 || report.Reused[0].Items[0].ReusedCount != 3 {
		t.Fatalf("Reused = %+v", report.Reused)
	}
	for _, it := range report.Reused[0].Items {
		if it.URI == shared || it.Subtitle == shared {
			t.Fatalf("report leaks the password: %+v", it)
		}
	}
	if got := ids(report.Weak); len(got) != 2 || got[0] != "e" || got[1] != "local" {
		t.Fatalf("Weak = %+v", report.Weak)
	}
	if report.Weak[1].Weakness != WeakPersonal {
		t.Fatalf("local password contains its username, Weakness = %v", report.Weak[1].Weakness)
	}
	// c, d and e have passwords but no website.
	var incomplete []string
	for _, it := range report.Incomplete {
		incomplete = append(incomplete, it.CipherID)
		if it.NoPassword || !it.NoWebsite {
			t.Fatalf("Incomplete = %+v", report.Incomplete)
		}
	}
	if len(incomplete) != 3 || incomplete[0] != "c" || incomplete[1] != "d" || incomplete[2] != "e" {
		t.Fatalf("Incomplete = %v", incomplete)
	}
	// No test login has an authenticator key or a passkey; the hidden and
	// trashed ones are left out.
	if got := ids(report.NoAuthenticator); len(got) != 6 {
		t.Fatalf("NoAuthenticator = %v", got)
	}
	if len(report.Stale) != 0 {
		t.Fatalf("Stale = %+v", report.Stale)
	}
	if got := ids(report.Unsecured); len(got) != 1 || got[0] != "b" || report.Unsecured[0].URI != "http://b.example.com/login" {
		t.Fatalf("Unsecured = %+v", report.Unsecured)
	}
	if len(report.Cards) != 2 || report.Cards[0].CipherID != "expired" || !report.Cards[0].Expired || report.Cards[0].ExpMonth != 4 || report.Cards[0].ExpYear != 2026 ||
		report.Cards[1].CipherID != "soon" || report.Cards[1].Expired || report.Cards[1].ExpMonth != 6 || report.Cards[1].ExpYear != 2026 {
		t.Fatalf("Cards = %+v", report.Cards)
	}
	if report.TotalIssues() != 3+2+1+2+3+6 {
		t.Fatalf("TotalIssues = %d", report.TotalIssues())
	}
	if (Report{}).TotalIssues() != 0 {
		t.Fatal("empty report has issues")
	}
}
