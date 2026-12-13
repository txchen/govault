package ui

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestMergedCipherAddsTheOthersToTheKeeper(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	t2 := t1.Add(24 * time.Hour)
	folder := "f-work"
	keeper := &state.Cipher{
		ID: "keep", Type: api.CipherTypeLogin, Name: "GitHub", Notes: "keeper notes",
		RevisionDate: &t2,
		Login: &state.Login{
			Username: "alex", Password: "keeper-password-1", PasswordRevisionDate: &t2,
			URIs: []state.LoginURI{{URI: "https://github.com"}},
		},
		Fields:          []state.CustomField{{Name: "Env", Value: "prod", Type: 0}},
		PasswordHistory: []state.PasswordHistoryEntry{{Password: "shared-old", LastUsedDate: t1}},
	}
	other := &state.Cipher{
		ID: "other", Type: api.CipherTypeLogin, Name: "GitHub (old)", Notes: "other notes",
		FolderID: &folder, Favorite: true, Reprompt: 1, RevisionDate: &t1,
		Login: &state.Login{
			Username: "Alex", Password: "other-password-9", TOTP: "JBSWY3DPEHPK3PXP",
			PasswordRevisionDate: &t1,
			URIs: []state.LoginURI{
				{URI: "https://github.com"},
				{URI: "https://gist.github.com"},
			},
		},
		Fields: []state.CustomField{
			{Name: "Env", Value: "prod", Type: 0},
			{Name: "Team", Value: "oss", Type: 1},
		},
		PasswordHistory: []state.PasswordHistoryEntry{
			{Password: "shared-old", LastUsedDate: t1},
			{Password: "older-password", LastUsedDate: t0},
		},
	}

	got := mergedCipher(keeper, []*state.Cipher{other}, "Merged authenticator key", true)

	if got.ID != "keep" || got.Name != "GitHub" || got.Login.Password != "keeper-password-1" ||
		got.Login.Username != "alex" || got.Login.TOTP != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("merged keeper = %+v login %+v", got, got.Login)
	}
	if !got.Favorite || got.Reprompt != 1 || got.FolderID == nil || *got.FolderID != "f-work" {
		t.Fatalf("merged flags favorite=%v reprompt=%d folder=%v", got.Favorite, got.Reprompt, got.FolderID)
	}
	if !strings.Contains(got.Notes, "keeper notes") || !strings.Contains(got.Notes, "other notes") {
		t.Fatalf("merged notes = %q", got.Notes)
	}
	var uris []string
	for _, u := range got.Login.URIs {
		uris = append(uris, u.URI)
	}
	if !slices.Equal(uris, []string{"https://github.com", "https://gist.github.com"}) {
		t.Fatalf("merged URIs = %v", uris)
	}
	if len(got.Fields) != 2 || got.Fields[1].Name != "Team" || got.Fields[1].Value != "oss" {
		t.Fatalf("merged fields = %+v", got.Fields)
	}
	if len(got.PasswordHistory) != 3 {
		t.Fatalf("merged history = %+v", got.PasswordHistory)
	}
	newest := map[string]bool{}
	for _, h := range got.PasswordHistory[:2] {
		newest[h.Password] = true
		if !h.LastUsedDate.Equal(t1) {
			t.Fatalf("merged history = %+v", got.PasswordHistory)
		}
	}
	if !newest["other-password-9"] || !newest["shared-old"] ||
		got.PasswordHistory[2].Password != "older-password" || !got.PasswordHistory[2].LastUsedDate.Equal(t0) {
		t.Fatalf("merged history = %+v", got.PasswordHistory)
	}
	// Neither input changed: the merge is built, not edited in place.
	if len(keeper.Login.URIs) != 1 || len(keeper.PasswordHistory) != 1 || keeper.Notes != "keeper notes" ||
		keeper.Login.TOTP != "" || keeper.Favorite || keeper.Reprompt != 0 {
		t.Fatalf("keeper changed: %+v", keeper)
	}
	if len(other.PasswordHistory) != 2 || other.Login.Password != "other-password-9" {
		t.Fatalf("other changed: %+v", other)
	}
}

func TestMergedCipherAdoptsAnEmptyPasswordAndKeepsAConflictingTOTP(t *testing.T) {
	keeper := &state.Cipher{
		ID: "keep", Type: api.CipherTypeLogin, Name: "Example",
		Login: &state.Login{Username: "lee", TOTP: "keeper-totp"},
	}
	other := &state.Cipher{
		ID: "other", Type: api.CipherTypeLogin, Name: "Example (copy)", Favorite: true,
		Login: &state.Login{Username: "lee", Password: "adopted-password", TOTP: "other-totp"},
	}

	got := mergedCipher(keeper, []*state.Cipher{other}, "Merged authenticator key", false)

	if got.Login.Password != "adopted-password" || got.Login.TOTP != "keeper-totp" {
		t.Fatalf("merged login = %+v", got.Login)
	}
	if got.Favorite {
		t.Fatal("favorite taken although the keeper's may not change")
	}
	if len(got.PasswordHistory) != 0 {
		t.Fatalf("adopted password also in history: %+v", got.PasswordHistory)
	}
	found := false
	for _, f := range got.Fields {
		if f.Name == "Merged authenticator key" && f.Value == "other-totp" && f.Type == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("conflicting authenticator key not kept as a field: %+v", got.Fields)
	}
}

func TestMergedCipherChoiceKeepsChosenPassword(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(24 * time.Hour)
	t2 := t1.Add(24 * time.Hour)
	keeper := &state.Cipher{
		ID: "keep", Type: api.CipherTypeLogin, Name: "GitHub", RevisionDate: &t2,
		Login: &state.Login{Username: "alex", Password: "keeper-password-1", PasswordRevisionDate: &t2},
	}
	other := &state.Cipher{
		ID: "other", Type: api.CipherTypeLogin, Name: "GitHub (old)", RevisionDate: &t1,
		Login: &state.Login{Username: "alex", Password: "other-password-9", PasswordRevisionDate: &t1},
	}

	got := mergedCipherChoice(keeper, []*state.Cipher{other}, "Merged authenticator key", true, "other")
	if got.Login.Password != "other-password-9" {
		t.Fatalf("active password = %q, want the chosen other's", got.Login.Password)
	}
	if got.Login.PasswordRevisionDate == nil || !got.Login.PasswordRevisionDate.Equal(t1) {
		t.Fatalf("password revision = %v, want the chosen one's", got.Login.PasswordRevisionDate)
	}
	foundKeeper, foundOther := false, false
	for _, h := range got.PasswordHistory {
		foundKeeper = foundKeeper || h.Password == "keeper-password-1"
		foundOther = foundOther || h.Password == "other-password-9"
	}
	if !foundKeeper || foundOther {
		t.Fatalf("history = %+v, want the keeper's demoted password only", got.PasswordHistory)
	}
	if keeper.Login.Password != "keeper-password-1" || other.Login.Password != "other-password-9" {
		t.Fatal("inputs changed")
	}

	// Choosing the keeper's own password is the plain merge.
	got = mergedCipherChoice(keeper, []*state.Cipher{other}, "Merged authenticator key", true, "keep")
	if got.Login.Password != "keeper-password-1" {
		t.Fatalf("active password = %q", got.Login.Password)
	}
}

func TestDefaultPasswordIDAndPickKeeperByID(t *testing.T) {
	withPw := &state.Cipher{ID: "a", Login: &state.Login{Password: "pw-a"}}
	empty := &state.Cipher{ID: "b", Login: &state.Login{}}
	ciphers := []*state.Cipher{empty, withPw}
	if got := defaultPasswordID(ciphers, empty); got != "a" {
		t.Fatalf("defaultPasswordID(empty keeper) = %q, want the only password", got)
	}
	if got := defaultPasswordID(ciphers, withPw); got != "a" {
		t.Fatalf("defaultPasswordID(keeper with password) = %q", got)
	}
	if _, ok := pickKeeperByID(ciphers, "missing"); ok {
		t.Fatal("pickKeeperByID found a missing id")
	}
}

func TestPickMergeKeeperIsTheNewest(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)
	a := &state.Cipher{ID: "a", RevisionDate: &t0}
	b := &state.Cipher{ID: "b", RevisionDate: &t1}
	c := &state.Cipher{ID: "c", RevisionDate: &t1}
	keeper, others := pickMergeKeeper([]*state.Cipher{a, b, c})
	if keeper != b || len(others) != 2 || others[0] != a || others[1] != c {
		t.Fatalf("keeper=%v others=%v", keeper.ID, others)
	}
}
