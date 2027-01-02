package state

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/txchen/govault/internal/fakeserver"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/store"
)

const (
	team   = fakeserver.OrgID
	eng    = fakeserver.CollectionEng
	sec    = fakeserver.CollectionSec
	shared = fakeserver.ItemOrgShared
)

func teamVault(t *testing.T, setup func(*fakeserver.Server)) (*Service, *fakeserver.Server) {
	t.Helper()
	srv := fakeserver.New()
	t.Cleanup(srv.Close)
	if setup != nil {
		setup(srv)
	}
	s, err := NewService(ServiceConfig{Store: store.NewFileStore(t.TempDir()), Secrets: newMemSecretStore(), DeviceID: "test", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Login(t.Context(), LoginRequest{ServerURL: srv.URL(), Email: fakeserver.Email, MasterPassword: []byte(fakeserver.Password)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Lock)
	return s, srv
}

func cipherWrites(srv *fakeserver.Server) int {
	return srv.Count(func(r fakeserver.Request) bool { return r.Method != "GET" && strings.HasPrefix(r.Path, "/api/ciphers") })
}

func reopenTeamVault(t *testing.T, s *Service) {
	t.Helper()
	s.Lock()
	if err := s.UnlockWithPassword(t.Context(), []byte(fakeserver.Password)); err != nil {
		t.Fatal(err)
	}
}

func TestKeyedV1LoginURIsWithoutChecksums(t *testing.T) {
	cases := map[string]string{fakeserver.ItemEmpty: "https://legacy-personal.test", shared: "https://legacy-team.test"}
	s, _ := teamVault(t, func(srv *fakeserver.Server) {
		for id, website := range cases {
			srv.SetLegacyLoginURI(id, website)
		}
	})
	for id, website := range cases {
		c, err := s.GetCipher(id)
		if err != nil || c.Key == nil || c.Login == nil || len(c.Login.URIs) != 1 || c.Login.URIs[0].URI != website || c.Login.URIs[0].Checksum != nil {
			t.Fatal("missing keyed V1 website", err)
		}
		hits := s.Search(website, SearchFilter{})
		if len(hits) != 1 || hits[0].ID != id || !slices.Equal(hits[0].URIs, []string{website}) {
			t.Fatal("website missing from search or icon summary")
		}
	}
}

func TestOrganizationCreateAndKeylessShare(t *testing.T) {
	s, srv := teamVault(t, nil)
	ctx := t.Context()
	org := team
	seen := map[string]bool{}
	for _, draft := range []*Cipher{
		{Type: 1, Login: &Login{Username: "member", Password: "secret", URIs: []LoginURI{{URI: "https://example.org"}}}},
		{Type: 2, SecureNote: &SecureNote{}},
		{Type: 3, Card: &Card{Number: "123"}},
		{Type: 4, Identity: &Identity{FirstName: "A"}},
		{Type: 5, SSHKey: &SSHKey{PrivateKey: "private"}},
		{Type: 6, BankAccount: &BankAccount{AccountNumber: "001"}},
		{Type: 7, DriversLicense: &DriversLicense{LicenseNumber: "002"}},
		{Type: 8, Passport: &Passport{PassportNumber: "003"}},
	} {
		t.Run(fmt.Sprint(draft.Type), func(t *testing.T) {
			draft.Name, draft.Notes = "test item", "notes"
			draft.Fields = []CustomField{{Name: "private", Value: "field", Type: 1}}
			draft.PasswordHistory = []PasswordHistoryEntry{{Password: "previous", LastUsedDate: time.Unix(123, 0).UTC()}}
			personal, err := s.SaveCipher(ctx, draft)
			if err != nil || personal.Key != nil {
				t.Fatalf("personal create: %v", err)
			}
			srv.Configure(func(c *fakeserver.Config) { c.OmitWriteCollections = draft.Type%2 == 0 })
			moved, err := s.ShareCipher(ctx, personal.ID, team, []string{eng})
			if err != nil || moved.ID != personal.ID {
				t.Fatalf("share: %v", err)
			}
			draft.OrganizationID, draft.CollectionIDs = &org, []string{eng}
			created, err := s.SaveCipher(ctx, draft)
			if err != nil || created.ID == personal.ID {
				t.Fatalf("org create: %v", err)
			}
			for _, got := range []*Cipher{created, moved} {
				if got.Key == nil || !sameOrg(got.OrganizationID, &org) || !slices.Equal(got.CollectionIDs, []string{eng}) {
					t.Fatal("wrong ownership, collections or missing key")
				}
				if got.Name != draft.Name || got.Notes != draft.Notes || got.Fields[0].Value != "field" || got.PasswordHistory[0].Password != "previous" || got.Type != draft.Type || !got.hasCipherBody() {
					t.Fatal("lost item data")
				}
				for i, field := range draft.RecordFields() {
					if *got.RecordFields()[i].Value != *field.Value {
						t.Fatalf("record field %s lost", field.Name)
					}
				}
				stored := srv.Item(got.ID)
				raw, err := decryptBytesFromString(stored["key"].(string), s.orgKeys[team])
				if err != nil || seen[string(raw)] {
					t.Fatalf("key not fresh or not org wrapped: %v", err)
				}
				seen[string(raw)] = true
				key, err := crypto.SymmetricKeyFromBytes(raw)
				if err != nil {
					t.Fatal(err)
				}
				if name, err := crypto.DecryptString(stored["name"].(string), key); err != nil || name != draft.Name {
					t.Fatal("fields not encrypted with per-item key")
				}
				if _, err := decryptBytesFromString(*got.Key, s.userKey); err == nil {
					t.Fatal("user key still unwraps the item key")
				}
			}
		})
	}
	if srv.Count(func(r fakeserver.Request) bool { return r.Method == "POST" && r.Path == "/api/ciphers/create" }) != 8 || srv.Count(func(r fakeserver.Request) bool { return r.Method == "PUT" && strings.HasSuffix(r.Path, "/share") }) != 8 {
		t.Fatal("wrong organization routes")
	}
}

func TestShareRewrapPreservesSealedData(t *testing.T) {
	const id = fakeserver.ItemGitHub
	s, srv := teamVault(t, func(srv *fakeserver.Server) {
		srv.Mutate(id, func(it map[string]any, _, _ func(string) any) {
			login := it["login"].(map[string]any)
			login["fido2Credentials"] = []map[string]any{{"keyValue": login["password"], "future": it["name"]}}
			login["future"] = map[string]any{"sealed": it["notes"]}
			it["future"] = it["name"]
		})
	})
	before, _ := s.GetCipher(id)
	old := srv.Item(id)
	srv.Configure(func(c *fakeserver.Config) { c.OmitWriteCollections = true })
	if _, err := s.ShareCipher(t.Context(), id, team, []string{eng}); err != nil {
		t.Fatal(err)
	}
	reopenTeamVault(t, s)
	after, err := s.GetCipher(id)
	if err != nil || after.Key == nil || *before.Key == *after.Key || before.SealedKeyID != after.SealedKeyID ||
		!after.Favorite || after.FolderID == nil || *after.FolderID != fakeserver.FolderWork || !slices.Equal(after.CollectionIDs, []string{eng}) {
		t.Fatalf("lost metadata or changed item key: %v", err)
	}
	if !reflect.DeepEqual(before.Login.Fido2Credentials, after.Login.Fido2Credentials) ||
		after.Login.Fido2Credentials[0].KeyValue != "gh-secret" ||
		!bytes.Equal(before.Login.Extra["future"], after.Login.Extra["future"]) ||
		!bytes.Equal(before.Extra["future"], after.Extra["future"]) ||
		!reflect.DeepEqual(old["attachments"], srv.Item(id)["attachments"]) {
		t.Fatal("changed sealed fields or attachments")
	}
	body, name, err := s.DownloadAttachment(t.Context(), id, fakeserver.AttachmentID)
	if err != nil || name != fakeserver.AttachmentName || string(body) != fakeserver.AttachmentBody {
		t.Fatalf("attachment after transfer: %v", err)
	}
	if cipherWrites(srv) != 1 {
		t.Fatal("unexpected attachment mutation")
	}
}

func TestCheckCollectionSourceBlocksUnknownBlobFields(t *testing.T) {
	s, srv := teamVault(t, nil)
	s.mu.Lock()
	s.ciphers[fakeserver.ItemGitHub].UnknownBlobFields = true
	s.mu.Unlock()
	if err := s.CheckCollectionSource(fakeserver.ItemGitHub); !errors.Is(err, ErrSealedField) {
		t.Fatalf("share allowed: %v", err)
	}
	if cipherWrites(srv) != 0 {
		t.Fatal("unexpected write")
	}
}

func TestShareRefusesLossBeforeNetwork(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"attachment", ErrShareRequiresItemKeyForAttachments},
		{"legacy attachment", ErrShareAttachmentKeyMissing},
		{"passkey", ErrSealedField},
		{"proven", ErrSealedField},
		{"unknown", ErrSealedField},
		{"broken", ErrInvalidCipherBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := fakeserver.ItemGitHubEnt
			if tc.name == "legacy attachment" {
				id = fakeserver.ItemGitHub
			}
			s, srv := teamVault(t, func(srv *fakeserver.Server) {
				srv.Mutate(id, func(it map[string]any, _, personal func(string) any) {
					l := it["login"].(map[string]any)
					switch tc.name {
					case "attachment":
						it["attachments"] = []map[string]any{{"fileName": personal("a"), "id": "att"}}
					case "legacy attachment":
						it["attachments"].([]map[string]any)[0]["key"] = nil
					case "passkey":
						l["fido2Credentials"] = []map[string]any{{"keyValue": personal("pk")}}
					case "proven":
						l["new"] = map[string]any{"ciphertext": personal("sealed")}
					case "unknown":
						it["future"] = "99.AAAA|BBBB|CCCC"
					case "broken":
						it["login"] = nil
					}
				})
			})
			count := len(srv.Requests())
			if err := s.CheckCollectionSource(id); !errors.Is(err, tc.want) {
				t.Fatalf("preflight: %v", err)
			}
			if _, err := s.ShareCipher(t.Context(), id, team, []string{eng}); !errors.Is(err, tc.want) {
				t.Fatalf("share: %v", err)
			}
			if len(srv.Requests()) != count || cipherWrites(srv) != 0 {
				t.Fatal("preflight contacted server")
			}
		})
	}
}

type organizationTransport func(*http.Request) (*http.Response, error)

func (f organizationTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestOrganizationPostCommitRace(t *testing.T) {
	for _, action := range []string{"create", "share", "assign"} {
		for _, outcome := range []string{"offline", "absent", "locked"} {
			t.Run(action+"/"+outcome, func(t *testing.T) {
				ctx := t.Context()
				committed := false
				s, srv := teamVault(t, func(srv *fakeserver.Server) {
					client := srv.Client()
					base := client.Transport
					client.Transport = organizationTransport(func(r *http.Request) (*http.Response, error) {
						if committed && r.URL.Path == "/api/sync" {
							switch outcome {
							case "offline":
								return nil, errors.New("disconnected")
							case "absent":
								srv.Clear()
							}
						}
						resp, err := base.RoundTrip(r)
						if err == nil && resp.StatusCode == http.StatusOK && r.Method != "GET" && strings.HasPrefix(r.URL.Path, "/api/ciphers/") {
							committed = true
						}
						return resp, err
					})
				})
				srv.Configure(func(c *fakeserver.Config) {
					c.OnWrite = func() {
						if err := s.forceSync(ctx); err != nil {
							t.Error(err)
						}
						if outcome == "locked" {
							srv.Configure(func(c *fakeserver.Config) { c.OnSync = s.Lock })
						}
					}
				})

				org := team
				var got *Cipher
				var err error
				switch action {
				case "create":
					got, err = s.SaveCipher(ctx, &Cipher{Type: api.CipherTypeSecureNote, Name: "New", SecureNote: &SecureNote{}, OrganizationID: &org, CollectionIDs: []string{eng}})
				case "share":
					got, err = s.ShareCipher(ctx, fakeserver.ItemNote, org, []string{eng})
				case "assign":
					got, err = s.SetCipherCollections(ctx, shared, []string{eng, sec})
				}
				if !committed || cipherWrites(srv) != 1 {
					t.Fatal("expected exactly one successful write")
				}
				if outcome == "locked" {
					if got != nil || err != ErrLocked {
						t.Fatalf("locked reconciliation: got %v, err %v", got != nil, err)
					}
					return
				}
				if got == nil || got.ID == "" || !sameOrg(got.OrganizationID, &org) || action == "assign" && !slices.Contains(got.CollectionIDs, sec) {
					t.Fatalf("missing committed response: %v", err)
				}
				if outcome == "offline" {
					var lc *LocalCopyError
					if !errors.As(err, &lc) || !errors.Is(err, api.ErrNetworkOffline) || !errors.Is(err, ErrSnapshotNotUpdated) {
						t.Fatalf("expected committed write with failed sync: %v", err)
					}
					if lc.Cipher == got || !reflect.DeepEqual(lc.Cipher, got) {
						t.Fatal("LocalCopyError lacks an independent copy of the committed cipher")
					}
				} else if err != nil || s.ciphers[got.ID] != nil {
					t.Fatalf("absent cipher was republished or reconciliation failed: %v", err)
				}
			})
		}
	}
}

func TestOrganizationWriteFailureAndConflict(t *testing.T) {
	s, srv := teamVault(t, nil)
	ctx := t.Context()
	before, seq := bytes.Clone(s.snapshot.RawSyncJSON), s.snapSeq
	srv.Configure(func(c *fakeserver.Config) { c.OrganizationWriteFails = true })
	if _, err := s.ShareCipher(ctx, fakeserver.ItemArchived, team, []string{eng}); err == nil {
		t.Fatal("share succeeded")
	}
	if _, err := s.SetCipherCollections(ctx, shared, []string{sec}); err == nil {
		t.Fatal("reassignment succeeded")
	}
	srv.Configure(func(c *fakeserver.Config) {
		c.OrganizationWriteFails = false
		c.OnWrite = func() { srv.Touch(fakeserver.ItemNote) }
	})
	if _, err := s.ShareCipher(ctx, fakeserver.ItemNote, team, []string{eng}); !errors.Is(err, api.ErrRevisionConflict) {
		t.Fatalf("share conflict: %v", err)
	}
	srv.Touch(shared)
	if _, err := s.SetCipherCollections(ctx, shared, []string{sec}); !errors.Is(err, ErrCipherChanged) {
		t.Fatalf("collection conflict: %v", err)
	}
	if !bytes.Equal(before, s.snapshot.RawSyncJSON) || seq != s.snapSeq || s.ciphers[fakeserver.ItemArchived].OrganizationID != nil || cipherWrites(srv) != 3 {
		t.Fatal("unexpected cache or network mutation")
	}
	srv.Configure(func(c *fakeserver.Config) { c.OnWrite = nil })
	got, err := s.ShareCipher(ctx, fakeserver.ItemArchived, team, []string{eng})
	if err != nil || got.ArchivedDate == nil {
		t.Fatalf("archive lost: %v", err)
	}
}
