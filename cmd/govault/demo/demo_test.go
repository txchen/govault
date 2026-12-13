package demo

import (
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// The demo vault carries a duplicate group so Vault Health's Duplicates
// section and its Merge button can be tried with --demo.
func TestSeedHasAMergeableDuplicateGroup(t *testing.T) {
	svc := NewService(state.StatusUnlocked)
	r := health.Analyze(svc.AllCiphers(), time.Now())
	if len(r.Duplicates) != 1 {
		t.Fatalf("duplicate groups = %+v, want exactly the GitHub pair", r.Duplicates)
	}
	g := r.Duplicates[0]
	if g.Site != "github.com" || g.Username != "alex-morgan" || len(g.Items) != 2 {
		t.Fatalf("duplicate group = %+v", g)
	}
	ids := map[string]bool{g.Items[0].CipherID: true, g.Items[1].CipherID: true}
	if !ids["c-github"] || !ids["c-github-old"] {
		t.Fatalf("duplicate group items = %+v", g.Items)
	}
}

// The seed also shows the other Vault Health checks and their fixes.
func TestSeedShowsOtherHealthChecks(t *testing.T) {
	svc := NewService(state.StatusUnlocked)
	r := health.Analyze(svc.AllCiphers(), time.Now())
	has := func(ids []string, want string) bool {
		for _, id := range ids {
			if id == want {
				return true
			}
		}
		return false
	}
	var noAuth, incomplete, stale []string
	for _, it := range r.NoAuthenticator {
		noAuth = append(noAuth, it.CipherID)
	}
	for _, it := range r.Incomplete {
		incomplete = append(incomplete, it.CipherID)
	}
	for _, it := range r.Stale {
		stale = append(stale, it.CipherID)
	}
	if !has(noAuth, "c-google") || !has(incomplete, "c-stackoverflow") || !has(incomplete, "c-forum") ||
		!has(stale, "c-apple") {
		t.Fatalf("noauth=%v incomplete=%v stale=%v", noAuth, incomplete, stale)
	}
	expired := false
	for _, c := range r.Cards {
		expired = expired || c.CipherID == "c-debit" && c.Expired
	}
	if !expired {
		t.Fatalf("Cards = %+v", r.Cards)
	}
}

// The seed shows both sides of document expiry, so the list marker, the
// detail badge and the health category can all be tried with --demo.
func TestSeedHasExpiredAndValidDocuments(t *testing.T) {
	svc := NewService(state.StatusUnlocked)
	type count struct{ expired, valid int }
	counts := map[api.CipherType]count{}
	for _, c := range svc.AllCiphers() {
		switch c.Type {
		case api.CipherTypePassport, api.CipherTypeDriversLicense:
			n := counts[c.Type]
			if state.DocumentExpired(c) {
				n.expired++
			} else {
				n.valid++
			}
			counts[c.Type] = n
		}
	}
	for _, typ := range []api.CipherType{api.CipherTypePassport, api.CipherTypeDriversLicense} {
		if got := counts[typ]; got != (count{1, 1}) {
			t.Errorf("%v expired/valid = %+v, want {1 1}", typ, got)
		}
	}
	// The list marker reads the summary, so Search must carry the flag too.
	summaries := map[string]state.CipherSummary{}
	for _, s := range svc.Search("", state.SearchFilter{Category: state.FilterAll}) {
		summaries[s.ID] = s
	}
	for _, c := range svc.AllCiphers() {
		if c.Type != api.CipherTypePassport && c.Type != api.CipherTypeDriversLicense {
			continue
		}
		if got, want := summaries[c.ID].DocExpired, state.DocumentExpired(c); got != want {
			t.Errorf("%s summary DocExpired = %v, want %v", c.ID, got, want)
		}
	}
}
