package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// EditURIDraft is one website in the editor. orig keeps the checksum and
// unknown fields of the URI it was opened with.
type EditURIDraft struct {
	URI   string
	Match uriMatch
	orig  *state.LoginURI
}

// uriMatch holds a Bitwarden match mode. The zero value means Default;
// an explicit mode of 0 means Base domain.
type uriMatch struct {
	mode     int
	explicit bool
}

func uriMatchFromWire(match *int) uriMatch {
	if match == nil {
		return uriMatch{}
	}
	return uriMatch{mode: *match, explicit: true}
}

// EditFieldDraft is one custom field in the editor. orig keeps the linked
// field and unknown fields of the field it was opened with.
type EditFieldDraft struct {
	Name  string
	Value string
	Type  int
	orig  *state.CustomField
	rowID int // Stable for this editor session only, never part of the cipher.
}

type EditDraft struct {
	ID             string
	IsNew          bool
	Type           api.CipherType
	Name           string
	FolderID       string
	OwnerID        string
	CollectionIDs  []string
	Favorite       bool
	Reprompt       bool
	Notes          string
	Username       string
	Password       string
	TOTP           string
	URIs           []EditURIDraft
	Cardholder     string
	Brand          string
	CardNumber     string
	ExpMonth       string
	ExpYear        string
	CardCode       string
	IdentTitle     string
	FirstName      string
	MiddleName     string
	LastName       string
	Company        string
	Email          string
	Phone          string
	Address1       string
	City           string
	State          string
	PostalCode     string
	Country        string
	IdentUser      string
	SSN            string
	Passport       string
	License        string
	SSHPrivate     string
	SSHPublic      string
	SSHFinger      string
	BankAccount    state.BankAccount
	DriversLicense state.DriversLicense
	PassportDoc    state.Passport
	Fields         []EditFieldDraft
	nextFieldID    int
	Source         *state.Cipher
	// session identifies one opening of the editor; edits keep it, so a
	// save that finishes late knows whether its draft is still open.
	session uint64
	// RemovedPasskeys are indexes into Source.Login.Fido2Credentials of the
	// passkeys the user removed. They go only when the draft is saved.
	RemovedPasskeys []int
}

// DraftPasskeys are the passkeys of the item being edited, removed or not.
func (d *EditDraft) DraftPasskeys() []state.Fido2Credential {
	if d == nil || d.Source == nil || d.Source.Login == nil || d.Type != api.CipherTypeLogin {
		return nil
	}
	return d.Source.Login.Fido2Credentials
}

func (d *EditDraft) PasskeyRemoved(i int) bool {
	return d != nil && slices.Contains(d.RemovedPasskeys, i)
}

func (m *AppModel) discardDraft() {
	m.EditMode.Set(false)
	m.EditDraft.Set(nil)
	m.EditDirty.Set(false)
}

func (m *AppModel) GuardDirty(cx *core.Scope, proceed func()) {
	if !m.EditMode.Get() {
		proceed()
		return
	}
	if m.EditBusy.Get() {
		return
	}
	m.confirmDirty(cx, func() {
		m.ReleaseSecureInput()
		m.discardDraft()
		m.EditError.Set("")
		proceed()
	})
}

func (m *AppModel) confirmDirty(cx *core.Scope, proceed func()) {
	if !m.EditMode.Get() || !m.EditDirty.Get() {
		proceed()
		return
	}
	if m.hasNativePrompt() {
		return
	}
	gen, session := m.LockGeneration(), m.draftSeq
	m.showAlert(cx, core.AlertConfig{
		Title:   locales.DiscardChangesTitle(m.Scope),
		Message: locales.DiscardChangesMessage(m.Scope),
		Actions: []core.AlertAction{
			{Label: locales.KeepEditing(m.Scope), Role: core.AlertCancel},
			{Label: locales.Discard(m.Scope), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		// A lock (even followed by an unlock) invalidates the decision.
		// Check before GuardDirty can discard a newer draft.
		if idx == 1 && m.StillUnlocked(gen) && m.draftSeq == session && !m.EditBusy.Get() {
			proceed()
		}
	})
}

func (m *AppModel) SelectCipher(cx *core.Scope, id string) {
	m.ResetIdleTimer()
	if id == m.SelectedID.Get() && !m.EditMode.Get() {
		return
	}
	m.GuardDirty(cx, func() {
		m.SelectedID.Set(id)
		m.RevealPW.Set(false)
		m.RevealCard.Set(false)
		m.TOTPRevealedID.Set("")
		if id == "" {
			m.ActiveCipher.Set(nil)
			return
		}
		c, err := m.Core.GetCipher(id)
		if err != nil {
			m.ActiveCipher.Set(nil)
			return
		}
		m.ActiveCipher.Set(c)
	})
}

func (m *AppModel) StartCreateCipher(cx *core.Scope) {
	if m.LockState.Get() != state.StatusUnlocked {
		return
	}
	m.ResetIdleTimer()
	m.GuardDirty(cx, func() {
		m.Route.Set(RouteVault)
		f := m.SidebarFilter.Get()
		ct := api.CipherTypeLogin
		if f.Type != nil {
			ct = *f.Type
		}
		draft := &EditDraft{
			IsNew:    true,
			Type:     ct,
			FolderID: f.FolderID,
			URIs:     []EditURIDraft{{URI: ""}},
		}
		m.openDraft(draft)
		m.EditDirty.Set(false)
		m.EditError.Set("")
		m.EditMode.Set(true)
	})
}

func (m *AppModel) canEditItem(c *state.Cipher) bool {
	if c == nil || c.DeletedDate != nil {
		return false
	}
	readOnly, hidden := m.effectiveAccess(c)
	return !readOnly && !hidden
}

func (m *AppModel) StartEditCipher(cx *core.Scope) {
	c := m.ActiveCipher.Get()
	if !m.canEditItem(c) || m.EditMode.Get() {
		return
	}
	m.ResetIdleTimer()
	m.GateReprompt(cx, c, RepromptEditItem, func() {
		m.openDraft(draftFromCipher(c))
		m.EditDirty.Set(false)
		m.EditError.Set("")
		m.EditMode.Set(true)
	})
}

func (m *AppModel) openDraft(d *EditDraft) {
	m.draftSeq++
	d.session = m.draftSeq
	m.EditDraft.Set(d)
}

func (m *AppModel) CancelEdit(cx *core.Scope) {
	m.GuardDirty(cx, func() {
		m.pruneSelection()
		m.listRef.Focus()
	})
}

func (m *AppModel) MutateDraft(fn func(d *EditDraft)) {
	cur := m.EditDraft.Get()
	// While the draft saves, edits would be lost when the save closes the
	// editor, so none are taken; the editor shows its fields disabled.
	if cur == nil || m.EditBusy.Get() {
		return
	}
	cp := cloneDraft(cur)
	fn(cp)
	m.EditDraft.Set(cp)
	m.EditDirty.Set(true)
	m.ResetIdleTimer()
}

func (m *AppModel) SaveDraft(cx *core.Scope) {
	draft := m.EditDraft.Get()
	if draft == nil || m.EditBusy.Get() {
		return
	}
	if strings.TrimSpace(draft.Name) == "" {
		m.EditError.Set(locales.NameRequired(m.Scope))
		return
	}
	if m.SyncState.Get() == SyncOffline {
		m.EditError.Set(locales.CannotSaveOffline(m.Scope))
		return
	}

	cipher := cipherFromDraft(draft)
	var update []string
	if org := ownerID(cipher); org != "" {
		orig := m.writableLinks(org, cipher.CollectionIDs)
		links := m.writableLinks(org, draft.CollectionIDs)
		if len(links) == 0 && (draft.IsNew || len(orig) > 0) {
			m.EditError.Set(locales.ErrorLastCollection(m.Scope))
			return
		}
		if draft.IsNew {
			cipher.CollectionIDs = links
		} else if !slices.Equal(links, orig) {
			update = links
		}
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		m.EditError.Set(m.errorText(err))
		return
	}
	m.ReleaseSecureInput()
	gen := m.LockGeneration()
	session := draft.session
	m.EditBusy.Set(true)
	m.EditError.Set("")

	go func() {
		defer cancel()
		saved, err := m.Core.SaveCipher(ctx, cipher)
		// The server has the item even when its local copy failed: finish
		// the edit with the server item, so Save cannot create it twice.
		var lc *state.LocalCopyError
		localCopyFailed := errors.As(err, &lc)
		if localCopyFailed && saved == nil {
			saved = lc.Cipher
		}
		var partial error
		if update != nil && (err == nil || localCopyFailed) {
			if saved == nil || !slices.Equal(saved.CollectionIDs, cipher.CollectionIDs) {
				partial = state.ErrCipherChanged
			} else {
				result, linkErr := m.Core.SetCipherCollections(ctx, saved.ID, update)
				switch {
				case errors.As(linkErr, &lc):
					localCopyFailed = true
					saved = lc.Cipher
				case linkErr != nil:
					partial = linkErr
				default:
					saved = result
				}
			}
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			m.EditBusy.Set(false)
			if partial != nil {
				if cur := m.EditDraft.Get(); cur != nil && cur.session == session {
					m.discardDraft()
				}
				m.RefreshVaultData()
				m.ShowToast(ui.ToastWarning, locales.CollectionPartial(m.Scope), m.errorText(partial))
				m.SyncNow(true)
				return
			}
			if cur := m.EditDraft.Get(); cur == nil || cur.session != session {
				// The user left this draft; another one may be open now.
				if err == nil || localCopyFailed {
					m.RefreshVaultData()
					m.ShowToast(ui.ToastSuccess, locales.ItemSaved(m.Scope), "")
				} else {
					m.ShowToast(ui.ToastError, locales.SaveFailed(m.Scope), m.errorText(err))
				}
				return
			}
			if err != nil && !localCopyFailed {
				if errors.Is(err, api.ErrRevisionConflict) {
					m.showAlert(cx, core.AlertConfig{
						Title:   locales.ItemChangedTitle(m.Scope),
						Message: locales.ItemChangedMessage(m.Scope),
						Actions: []core.AlertAction{
							{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
							{Label: locales.ReloadLatest(m.Scope), Role: core.AlertDefault},
						},
						Cancelable: true,
					}, func(idx int) {
						if idx == 1 {
							m.discardDraft()
							m.SyncNow(false)
						}
					})
					return
				}
				m.EditError.Set(m.errorText(err))
				return
			}
			m.discardDraft()
			m.EditError.Set("")
			m.RefreshVaultData()
			if saved != nil {
				m.SelectedID.Set(saved.ID)
				m.ActiveCipher.Set(saved)
			} else {
				m.ClearSelection()
			}
			m.ReleaseSecureInput()
			if localCopyFailed {
				m.ShowLocalCopyWarning(locales.ItemSaved(m.Scope))
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.ItemSaved(m.Scope), "")
		})
	}()
}

// ShowLocalCopyWarning reports a change the server accepted but GoVault
// could not write to its encrypted local copy. It offers a sync, which
// refreshes the copy, and never repeats the change.
func (m *AppModel) ShowLocalCopyWarning(title string) {
	m.Toaster.Show(ui.ToastContent{
		Type:        ui.ToastWarning,
		Title:       title,
		Description: locales.LocalCopyNotUpdated(m.Scope),
		Action:      locales.SyncNowAction(m.Scope),
		OnAction:    func() { m.SyncNow(false) },
		Duration:    10 * time.Second,
	})
}

func (m *AppModel) RegenerateSecret() {
	p := m.Prefs.Get()
	var out string
	var err error
	if p.GeneratorMode == "passphrase" {
		out, err = gen.GeneratePassphrase(p.PassphraseOpts)
	} else {
		out, err = gen.GeneratePassword(p.PasswordOpts)
	}
	if err != nil {
		m.GenResult.Set("")
		return
	}
	m.GenResult.Set(out)
}

// OpenPasswordGenerator opens the editor's password generator with a
// secret already made from the Generator's choices.
func (m *AppModel) OpenPasswordGenerator() {
	if m.EditDraft.Get() == nil || m.EditBusy.Get() {
		return
	}
	m.CloseUsernameGenerator()
	m.RegenerateSecret()
	m.PasswordGenOpen.Set(true)
}

func (m *AppModel) UseGeneratedPassword() {
	pw := m.GenResult.Get()
	if pw == "" {
		return
	}
	m.MutateDraft(func(d *EditDraft) { d.Password = pw })
	m.PasswordGenOpen.Set(false)
}

func draftFromCipher(c *state.Cipher) *EditDraft {
	d := &EditDraft{
		ID:            c.ID,
		IsNew:         false,
		Type:          c.Type,
		Name:          c.Name,
		Favorite:      c.Favorite,
		Reprompt:      c.Reprompt == 1,
		Notes:         c.Notes,
		Source:        c,
		OwnerID:       ownerID(c),
		CollectionIDs: slices.Clone(c.CollectionIDs),
	}
	if c.FolderID != nil {
		d.FolderID = *c.FolderID
	}
	if c.Login != nil {
		d.Username = c.Login.Username
		d.Password = c.Login.Password
		d.TOTP = c.Login.TOTP
		for _, u := range c.Login.URIs {
			orig := u
			d.URIs = append(d.URIs, EditURIDraft{URI: u.URI, Match: uriMatchFromWire(u.Match), orig: &orig})
		}
	}
	if c.Card != nil {
		d.Cardholder = c.Card.CardholderName
		d.Brand = c.Card.Brand
		d.CardNumber = c.Card.Number
		d.ExpMonth = c.Card.ExpMonth
		d.ExpYear = c.Card.ExpYear
		d.CardCode = c.Card.Code
	}
	if c.Identity != nil {
		d.IdentTitle = c.Identity.Title
		d.FirstName = c.Identity.FirstName
		d.MiddleName = c.Identity.MiddleName
		d.LastName = c.Identity.LastName
		d.Company = c.Identity.Company
		d.Email = c.Identity.Email
		d.Phone = c.Identity.Phone
		d.Address1 = c.Identity.Address1
		d.City = c.Identity.City
		d.State = c.Identity.State
		d.PostalCode = c.Identity.PostalCode
		d.Country = c.Identity.Country
		d.IdentUser = c.Identity.Username
		d.SSN = c.Identity.SSN
		d.Passport = c.Identity.PassportNumber
		d.License = c.Identity.LicenseNumber
	}
	if c.SSHKey != nil {
		d.SSHPrivate = c.SSHKey.PrivateKey
		d.SSHPublic = c.SSHKey.PublicKey
		d.SSHFinger = c.SSHKey.KeyFingerprint
	}
	if c.BankAccount != nil {
		d.BankAccount = *c.BankAccount
	}
	if c.DriversLicense != nil {
		d.DriversLicense = *c.DriversLicense
	}
	if c.Passport != nil {
		d.PassportDoc = *c.Passport
	}
	for _, f := range c.Fields {
		orig := f
		d.appendField(EditFieldDraft{Name: f.Name, Value: f.Value, Type: f.Type, orig: &orig})
	}
	return d
}

func (d *EditDraft) appendField(f EditFieldDraft) {
	f.rowID = d.nextFieldID
	d.nextFieldID++
	d.Fields = append(d.Fields, f)
}

func (d *EditDraft) fieldIndex(id int) int {
	if d == nil {
		return -1
	}
	return slices.IndexFunc(d.Fields, func(f EditFieldDraft) bool { return f.rowID == id })
}

// to is the final index, not a gap in the original list. Check before
// MutateDraft: even an empty mutation marks the editor dirty.
func (m *AppModel) moveDraftField(id, to int) bool {
	d := m.EditDraft.Get()
	from := d.fieldIndex(id)
	if from < 0 || from == to || to < 0 || to >= len(d.Fields) || m.EditBusy.Get() {
		return false
	}
	m.MutateDraft(func(d *EditDraft) {
		field := d.Fields[from]
		d.Fields = slices.Delete(d.Fields, from, from+1)
		d.Fields = slices.Insert(d.Fields, to, field)
	})
	return true
}

func cloneDraft(d *EditDraft) *EditDraft {
	cp := *d
	cp.URIs = append([]EditURIDraft(nil), d.URIs...)
	cp.Fields = append([]EditFieldDraft(nil), d.Fields...)
	cp.RemovedPasskeys = slices.Clone(d.RemovedPasskeys)
	cp.CollectionIDs = slices.Clone(d.CollectionIDs)
	return &cp
}

// cipherFromDraft turns the editor draft into the cipher to save. It starts
// from the item the editor opened and changes only what the editor shows,
// so everything else the item holds is saved unchanged: passkeys (unless
// the user removed them), URI checksums, linked fields,
// identity fields the editor does not show, and fields GoVault does not
// model at all.
func cipherFromDraft(d *EditDraft) *state.Cipher {
	var base state.Cipher
	var src *state.Cipher
	if d.Source != nil {
		base = *d.Source
		if d.Source.Type == d.Type {
			src = d.Source
		}
	}
	if d.IsNew && d.OwnerID != "" {
		base.OrganizationID = new(d.OwnerID)
		base.CollectionIDs = slices.Clone(d.CollectionIDs)
	}
	base.ID = d.ID
	base.Type = d.Type
	base.Name = strings.TrimSpace(d.Name)
	if src != nil && d.Name == src.Name {
		base.Name = src.Name
	}
	base.Favorite = d.Favorite
	base.Notes = d.Notes
	if d.Reprompt {
		base.Reprompt = 1
	} else {
		base.Reprompt = 0
	}
	if d.FolderID != "" {
		fid := d.FolderID
		base.FolderID = &fid
	} else {
		base.FolderID = nil
	}

	base.Login = nil
	base.SecureNote = nil
	base.Card = nil
	base.Identity = nil
	base.SSHKey = nil
	base.BankAccount, base.DriversLicense, base.Passport = nil, nil, nil

	switch d.Type {
	case api.CipherTypeLogin:
		login := &state.Login{}
		if src != nil && src.Login != nil {
			cp := *src.Login
			login = &cp
		}
		login.Username = d.Username
		login.Password = d.Password
		if src == nil || src.Login == nil || d.TOTP != src.Login.TOTP {
			login.TOTP = strings.TrimSpace(d.TOTP)
		}
		login.URIs = nil
		for _, u := range d.URIs {
			text := strings.TrimSpace(u.URI)
			// Keep existing blank URIs, which may carry other fields.
			unchangedURI := u.orig != nil && text == strings.TrimSpace(u.orig.URI)
			if text == "" && !unchangedURI {
				continue
			}
			var nu state.LoginURI
			if u.orig != nil {
				nu = *u.orig
			}
			if !unchangedURI {
				nu.URI = text
			}
			if u.Match != uriMatchFromWire(nu.Match) {
				nu.Match = nil
				if u.Match.explicit {
					nu.Match = new(u.Match.mode)
				}
				nu.Shape = nu.Shape.Without("match")
			}
			login.URIs = append(login.URIs, nu)
		}
		if len(d.RemovedPasskeys) > 0 {
			var kept []state.Fido2Credential
			for i, f := range login.Fido2Credentials {
				if !d.PasskeyRemoved(i) {
					kept = append(kept, f)
				}
			}
			login.Fido2Credentials = kept
		}
		base.Login = login
	case api.CipherTypeSecureNote:
		base.SecureNote = &state.SecureNote{}
		if src != nil && src.SecureNote != nil {
			cp := *src.SecureNote
			base.SecureNote = &cp
		}
	case api.CipherTypeCard:
		card := &state.Card{}
		if src != nil && src.Card != nil {
			cp := *src.Card
			card = &cp
		}
		card.CardholderName = d.Cardholder
		card.Brand = d.Brand
		card.Number = d.CardNumber
		card.ExpMonth = d.ExpMonth
		card.ExpYear = d.ExpYear
		card.Code = d.CardCode
		base.Card = card
	case api.CipherTypeIdentity:
		id := &state.Identity{}
		if src != nil && src.Identity != nil {
			cp := *src.Identity
			id = &cp
		}
		id.Title = d.IdentTitle
		id.FirstName = d.FirstName
		id.MiddleName = d.MiddleName
		id.LastName = d.LastName
		id.Company = d.Company
		id.Email = d.Email
		id.Phone = d.Phone
		id.Address1 = d.Address1
		id.City = d.City
		id.State = d.State
		id.PostalCode = d.PostalCode
		id.Country = d.Country
		id.Username = d.IdentUser
		id.SSN = d.SSN
		id.PassportNumber = d.Passport
		id.LicenseNumber = d.License
		base.Identity = id
	case api.CipherTypeSSHKey:
		priv := strings.TrimSpace(d.SSHPrivate)
		if priv != "" {
			priv += "\n"
		}
		key := &state.SSHKey{}
		if src != nil && src.SSHKey != nil {
			cp := *src.SSHKey
			key = &cp
		}
		if key.PrivateKey != d.SSHPrivate {
			key.PrivateKey = priv
		}
		if key.PublicKey != d.SSHPublic {
			key.PublicKey = strings.TrimSpace(d.SSHPublic)
		}
		if key.KeyFingerprint != d.SSHFinger {
			key.KeyFingerprint = strings.TrimSpace(d.SSHFinger)
		}
		base.SSHKey = key
	case api.CipherTypeBankAccount:
		b := d.BankAccount
		base.BankAccount = &b
	case api.CipherTypeDriversLicense:
		b := d.DriversLicense
		base.DriversLicense = &b
	case api.CipherTypePassport:
		b := d.PassportDoc
		base.Passport = &b
	}

	base.Fields = nil
	for _, f := range d.Fields {
		unchanged := f.orig != nil && f.Name == f.orig.Name && f.Value == f.orig.Value && f.Type == f.orig.Type
		if !unchanged && strings.TrimSpace(f.Name) == "" && strings.TrimSpace(f.Value) == "" {
			continue
		}
		nf := state.CustomField{}
		if f.orig != nil {
			nf = *f.orig
			if f.Type != f.orig.Type {
				nf.Shape = nf.Shape.Without("type")
			}
		}
		nf.Name, nf.Value, nf.Type = f.Name, f.Value, f.Type
		base.Fields = append(base.Fields, nf)
	}
	return &base
}
