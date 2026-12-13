package state

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

var (
	// ErrCipherChanged means the server's copy of an item is not the one
	// the change was confirmed for, so nothing was changed.
	ErrCipherChanged = errors.New("state: the item changed on the server; sync and try again")
	// ErrNotOrganizationItem means a collection change was asked of a
	// personal item.
	ErrNotOrganizationItem = errors.New("state: the item does not belong to an organization")
	// ErrCollectionNotFound means a collection ID is not among the
	// collections of the organization it was named for.
	ErrCollectionNotFound = errors.New("state: collection not found")
	// ErrOrganizationMismatch means an item was to be shared into an
	// organization it does not fit: no target organization, or an item
	// that already belongs to one (only personal items can be shared).
	ErrOrganizationMismatch = errors.New("state: the item already belongs to an organization")
)

// DeleteCipherPermanently deletes an item for good, in or out of Trash,
// after checking, as EmptyTrash does, that the server still has it at the
// revision this vault shows and lets the user change it.
func (s *Service) DeleteCipherPermanently(ctx context.Context, id string) error {
	o, err := s.beginOp(ctx)
	if err != nil {
		return err
	}
	defer o.end()
	local, err := o.editableCipher(id)
	if err != nil {
		return err
	}
	cur, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.GetCipher(ctx, tok, id)
	})
	if errors.Is(err, api.ErrNotFound) {
		return ErrCipherNotFound
	}
	if err != nil {
		return err
	}
	if !sameTime(cur.RevisionDate, local.RevisionDate) || (cur.Edit != nil && !*cur.Edit) {
		return ErrCipherChanged
	}
	// The server deletes unconditionally: a change between the check and
	// the delete is still lost, as with Empty Trash.
	if _, err := withAuth(o, func(ctx context.Context, tok string) (struct{}, error) {
		return struct{}{}, o.client.HardDeleteCipher(ctx, tok, id)
	}); err != nil {
		return err
	}
	err = o.removeCipher(id)
	s.notifyUpdated()
	return err
}

// SetCipherCollections sets the collections of an organization item. An
// item whose passwords are hidden from the user cannot be changed.
func (s *Service) SetCipherCollections(ctx context.Context, id string, collectionIDs []string) (*Cipher, error) {
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()
	s.mu.RLock()
	c, ok := s.ciphers[id]
	var org *string
	hidden := false
	if ok {
		org = cloneStringPtr(c.OrganizationID)
		hidden = s.effectiveHidePasswordLocked(c)
	}
	s.mu.RUnlock()
	switch {
	case !ok:
		return nil, ErrCipherNotFound
	case org == nil || *org == "":
		return nil, ErrNotOrganizationItem
	case hidden:
		return nil, ErrHiddenByOrganization
	}
	enc, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.UpdateCipherCollections(ctx, tok, id, collectionIDs)
	})
	if err != nil {
		return nil, err
	}
	if enc == nil {
		// The user can no longer see the item.
		err := o.removeCipher(id)
		s.notifyUpdated()
		return nil, err
	}
	key, err := o.itemKey(enc.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	decrypted, err := decryptCipher(enc, key)
	if err != nil {
		return nil, err
	}
	if enc.CollectionIDs == nil {
		decrypted.CollectionIDs = append([]string{}, collectionIDs...)
	}
	return o.commitCipher(decrypted, enc)
}

// ShareCipher moves the personal item c into the organization orgID, in
// collectionIDs, through the server's share endpoint: the only route that
// accepts an organization change. c carries the item's fields as they
// should be stored (an edited draft, or the item itself); its revision
// guards the write. The item stays the same server item.
//
// Sharing re-encrypts for the organization key. An item with a per-item
// key keeps that key — it is unwrapped with the current key and rewrapped
// with the organization key — so its attachments, whose keys wrap with it,
// stay usable untouched. An item without one gets a fresh per-item key;
// its attachments are downloaded first, the originals removed on the
// server after the share, and the files uploaded again under the new
// key. Unknown fields sealed with the old key are dropped, as an edit
// would drop them.
func (s *Service) ShareCipher(ctx context.Context, c *Cipher, orgID string, collectionIDs []string) (*Cipher, error) {
	if c == nil || c.ID == "" {
		return nil, ErrCipherNotFound
	}
	if orgID == "" {
		return nil, ErrOrganizationMismatch
	}
	var cols []string
	for _, id := range collectionIDs {
		if id != "" && !slices.Contains(cols, id) {
			cols = append(cols, id)
		}
	}
	if len(cols) == 0 {
		return nil, ErrCollectionNotFound
	}
	o, err := s.beginOp(ctx)
	if err != nil {
		return nil, err
	}
	defer o.end()

	s.mu.RLock()
	stored0, ok := s.ciphers[c.ID]
	hidden := ok && s.effectiveHidePasswordLocked(stored0)
	var storedOrg *string
	if ok {
		storedOrg = cloneStringPtr(stored0.OrganizationID)
	}
	for _, id := range cols {
		if col, exists := s.collections[id]; !exists || col.OrganizationID != orgID {
			s.mu.RUnlock()
			return nil, ErrCollectionNotFound
		}
	}
	s.mu.RUnlock()
	switch {
	case !ok:
		return nil, ErrCipherNotFound
	case hidden:
		return nil, ErrHiddenByOrganization
	case storedOrg != nil && *storedOrg != "":
		return nil, ErrOrganizationMismatch
	}
	stored, err := o.editableCipher(c.ID)
	if err != nil {
		return nil, err
	}
	if stored.DeletedDate != nil {
		return nil, ErrCipherInTrash
	}

	oldKey, err := o.itemKey(stored.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer oldKey.Zero()
	newKey, err := o.itemKey(&orgID)
	if err != nil {
		return nil, err
	}
	defer newKey.Zero()

	clone := cloneCipher(c)
	// The stored item's key and attachments govern the rewrap, whatever
	// the draft carried.
	clone.Key = cloneStringPtr(stored.Key)
	clone.Attachments = append([]Attachment(nil), stored.Attachments...)
	reupload := false
	if stored.Key != nil && *stored.Key != "" {
		raw, err := decryptBytesFromString(*stored.Key, oldKey)
		if err != nil {
			return nil, err
		}
		wrapped, err := crypto.EncryptBytes(raw, newKey)
		crypto.ZeroBytes(raw)
		if err != nil {
			return nil, err
		}
		wrappedStr := wrapped.String()
		clone.Key = &wrappedStr
	} else {
		fresh, err := crypto.GenerateSymmetricKey()
		if err != nil {
			return nil, err
		}
		rawFresh := fresh.Bytes()
		wrapped, err := crypto.EncryptBytes(rawFresh[:], newKey)
		crypto.ZeroBytes(rawFresh[:])
		fresh.Zero()
		if err != nil {
			return nil, err
		}
		wrappedStr := wrapped.String()
		clone.Key = &wrappedStr
		reupload = len(stored.Attachments) > 0
	}

	// Downloads happen before the share, while the old keys still open
	// the attachments.
	type heldFile struct {
		id, name string
		plain    []byte
	}
	var files []heldFile
	defer func() {
		for _, f := range files {
			crypto.ZeroBytes(f.plain)
		}
	}()
	if reupload {
		for _, a := range stored.Attachments {
			plain, name, err := o.downloadAttachment(c.ID, a.ID)
			if err != nil {
				return nil, fmt.Errorf("state: downloading attachment %s to share it: %w", a.ID, err)
			}
			files = append(files, heldFile{a.ID, name, plain})
		}
	}

	clone.OrganizationID = &orgID
	clone.CollectionIDs = append([]string(nil), cols...)
	clone.ArchivedDate = cloneTimePtr(stored.ArchivedDate)
	payload, err := encryptCipherPayload(clone, newKey)
	if err != nil {
		return nil, fmt.Errorf("state: encrypting the shared item: %w", err)
	}
	userID, err := o.serverUserID()
	if err != nil {
		return nil, err
	}
	payload.EncryptedFor = &userID
	encResp, err := withAuth(o, func(ctx context.Context, tok string) (*api.EncryptedCipher, error) {
		return o.client.ShareCipher(ctx, tok, c.ID, payload, cols)
	})
	if err != nil {
		return nil, fmt.Errorf("state: sharing the item: %w", err)
	}

	respKey := newKey
	if !sameOrg(encResp.OrganizationID, clone.OrganizationID) {
		respKey, err = o.itemKey(encResp.OrganizationID)
		if err != nil {
			return nil, err
		}
		defer respKey.Zero()
	}
	if len(files) > 0 {
		// The server still lists the pre-share attachments, whose file
		// names the new key cannot open; they are replaced below.
		encResp.Attachments = nil
	}
	decrypted, err := decryptCipher(encResp, respKey)
	if err != nil {
		return nil, fmt.Errorf("state: decrypting the shared item: %w", err)
	}
	if len(decrypted.CollectionIDs) == 0 {
		decrypted.CollectionIDs = append([]string(nil), cols...)
	}
	saved, commitErr := o.commitCipher(decrypted, encResp)

	// The moved item's attachments were encrypted for the old key: remove
	// the originals on the server (the local copy no longer lists them),
	// then upload them again under the new key. Removing first keeps the
	// uploads' refresh from meeting the undecryptable originals.
	joinErr := commitErr
	for _, f := range files {
		if err := o.removeAttachment(c.ID, f.id); err != nil {
			joinErr = errors.Join(joinErr, fmt.Errorf("state: removing the pre-share attachment %s: %w", f.id, err))
		}
	}
	for _, f := range files {
		up, err := o.uploadAttachment(c.ID, f.name, f.plain)
		if err != nil {
			return saved, errors.Join(joinErr, fmt.Errorf("state: uploading attachment %s again: %w", f.id, err))
		}
		saved = up
	}
	return saved, joinErr
}

// AddCipherToCollection puts the item in collectionID. An item of the
// collection's organization joins it through collections_v2; a personal
// item is shared into the organization in that collection. An item of
// another organization cannot be moved between organizations. Already
// being in the collection is a no-op success.
func (s *Service) AddCipherToCollection(ctx context.Context, id, collectionID string) (*Cipher, error) {
	s.mu.RLock()
	c, ok := s.ciphers[id]
	col, colOK := s.collections[collectionID]
	var orgID *string
	var cols []string
	trashed := false
	if ok {
		orgID = cloneStringPtr(c.OrganizationID)
		cols = append([]string(nil), c.CollectionIDs...)
		trashed = c.DeletedDate != nil
	}
	s.mu.RUnlock()
	switch {
	case !ok:
		return nil, ErrCipherNotFound
	case !colOK:
		return nil, ErrCollectionNotFound
	case trashed:
		return nil, ErrCipherInTrash
	}
	if orgID != nil && *orgID == col.OrganizationID {
		if slices.Contains(cols, collectionID) {
			return s.GetCipher(id)
		}
		return s.SetCipherCollections(ctx, id, append(cols, collectionID))
	}
	if orgID != nil && *orgID != "" {
		return nil, ErrOrganizationMismatch
	}
	cipher, err := s.GetCipher(id)
	if err != nil {
		return nil, err
	}
	return s.ShareCipher(ctx, cipher, col.OrganizationID, []string{collectionID})
}
