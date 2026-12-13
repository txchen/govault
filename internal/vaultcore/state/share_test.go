package state_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/txchen/govault/internal/fakeserver"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/store"
)

func shareService(t *testing.T) (*state.Service, context.Context) {
	t.Helper()
	srv := fakeserver.New()
	t.Cleanup(srv.Close)
	svc, err := state.NewService(state.ServiceConfig{Store: store.NewFileStore(t.TempDir()), Secrets: memSecrets{}, DeviceID: "dev", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := svc.Login(ctx, state.LoginRequest{ServerURL: srv.URL(), Email: fakeserver.Email, MasterPassword: []byte(fakeserver.Password)}); err != nil {
		t.Fatal(err)
	}
	return svc, ctx
}

// A personal item joins a collection by being shared into its
// organization: afterwards it is an organization item in that collection,
// with its secrets intact.
func TestSharePersonalItemIntoCollection(t *testing.T) {
	svc, ctx := shareService(t)
	saved, err := svc.AddCipherToCollection(ctx, fakeserver.ItemGitHubEnt, fakeserver.CollectionEng)
	if err != nil {
		t.Fatal(err)
	}
	if saved.OrganizationID == nil || *saved.OrganizationID != fakeserver.OrgID {
		t.Fatalf("organization = %v, want %s", saved.OrganizationID, fakeserver.OrgID)
	}
	if !slices.Equal(saved.CollectionIDs, []string{fakeserver.CollectionEng}) {
		t.Fatalf("collections = %v", saved.CollectionIDs)
	}
	c, err := svc.GetCipher(fakeserver.ItemGitHubEnt)
	if err != nil || c.Login == nil || c.Login.Password != "ghe-secret" {
		t.Fatalf("after the share: %+v, %v", c, err)
	}
	found := svc.Search("", state.SearchFilter{CollectionID: fakeserver.CollectionEng})
	if !slices.ContainsFunc(found, func(s state.CipherSummary) bool { return s.ID == fakeserver.ItemGitHubEnt }) {
		t.Fatalf("collection filter misses the shared item: %+v", found)
	}
}

// An item with a per-item key keeps it through the share (rewrapped with
// the organization key), so its attachment — keyed by that cipher key —
// downloads exactly as before, under the same ID.
func TestShareKeepsPerItemKeyAttachments(t *testing.T) {
	svc, ctx := shareService(t)
	if _, err := svc.AddCipherToCollection(ctx, fakeserver.ItemGitHub, fakeserver.CollectionEng); err != nil {
		t.Fatal(err)
	}
	c, err := svc.GetCipher(fakeserver.ItemGitHub)
	if err != nil || c.Login == nil || c.Login.Password != "gh-secret" {
		t.Fatalf("after the share: %+v, %v", c, err)
	}
	if len(c.Attachments) != 1 || c.Attachments[0].ID != fakeserver.AttachmentID {
		t.Fatalf("attachments after the share: %+v", c.Attachments)
	}
	plain, name, err := svc.DownloadAttachment(ctx, fakeserver.ItemGitHub, fakeserver.AttachmentID)
	if err != nil {
		t.Fatal(err)
	}
	if name != fakeserver.AttachmentName || string(plain) != fakeserver.AttachmentBody {
		t.Fatalf("attachment = %q %q", name, plain)
	}
}

// An item without a per-item key gets one at the share, so its
// attachments are uploaded again under the new key; exactly one copy
// remains, with the original bytes.
func TestShareKeylessItemReuploadsAttachments(t *testing.T) {
	svc, ctx := shareService(t)
	body := []byte("keyless attachment bytes")
	up, err := svc.UploadAttachment(ctx, fakeserver.ItemGitHubEnt, "keys.txt", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(up.Attachments) != 1 {
		t.Fatalf("attachments after the upload: %+v", up.Attachments)
	}
	oldID := up.Attachments[0].ID
	if plain, _, err := svc.DownloadAttachment(ctx, fakeserver.ItemGitHubEnt, oldID); err != nil || string(plain) != string(body) {
		t.Fatalf("pre-share download: %q, %v", plain, err)
	}
	if _, err := svc.AddCipherToCollection(ctx, fakeserver.ItemGitHubEnt, fakeserver.CollectionEng); err != nil {
		t.Fatal(err)
	}
	c, err := svc.GetCipher(fakeserver.ItemGitHubEnt)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Attachments) != 1 {
		t.Fatalf("attachments after the share: %+v", c.Attachments)
	}
	if c.Attachments[0].ID == oldID {
		t.Fatal("the pre-share attachment survived under the new key")
	}
	plain, name, err := svc.DownloadAttachment(ctx, c.ID, c.Attachments[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if name != "keys.txt" || string(plain) != string(body) {
		t.Fatalf("attachment = %q %q", name, plain)
	}
}

// An organization item gains another of its organization's collections
// without a share, and joining twice changes nothing.
func TestAddToCollectionWithinOrganization(t *testing.T) {
	svc, ctx := shareService(t)
	saved, err := svc.AddCipherToCollection(ctx, fakeserver.ItemOrgShared, fakeserver.CollectionSec)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.CollectionIDs) != 2 || !slices.Contains(saved.CollectionIDs, fakeserver.CollectionEng) || !slices.Contains(saved.CollectionIDs, fakeserver.CollectionSec) {
		t.Fatalf("collections = %v", saved.CollectionIDs)
	}
	again, err := svc.AddCipherToCollection(ctx, fakeserver.ItemOrgShared, fakeserver.CollectionEng)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.CollectionIDs) != 2 {
		t.Fatalf("collections after a repeat add = %v", again.CollectionIDs)
	}
}

// The guards: trashed items do not move, unknown collections are
// reported, personal items are not collection members yet, and an
// organization item cannot be shared (again) into an organization.
func TestShareGuards(t *testing.T) {
	svc, ctx := shareService(t)
	if _, err := svc.AddCipherToCollection(ctx, fakeserver.ItemTrashed, fakeserver.CollectionEng); !errors.Is(err, state.ErrCipherInTrash) {
		t.Fatalf("trashed add error = %v, want ErrCipherInTrash", err)
	}
	if _, err := svc.AddCipherToCollection(ctx, fakeserver.ItemGitHubEnt, "no-such-collection"); !errors.Is(err, state.ErrCollectionNotFound) {
		t.Fatalf("unknown collection error = %v, want ErrCollectionNotFound", err)
	}
	if _, err := svc.SetCipherCollections(ctx, fakeserver.ItemNote, []string{fakeserver.CollectionEng}); !errors.Is(err, state.ErrNotOrganizationItem) {
		t.Fatalf("set collections on a personal item = %v, want ErrNotOrganizationItem", err)
	}
	c, err := svc.GetCipher(fakeserver.ItemOrgShared)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ShareCipher(ctx, c, fakeserver.OrgID, []string{fakeserver.CollectionSec}); !errors.Is(err, state.ErrOrganizationMismatch) {
		t.Fatalf("sharing an organization item = %v, want ErrOrganizationMismatch", err)
	}
}
