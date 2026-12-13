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
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// Merging duplicate logins from Vault Health: the newest item of a group
// is kept and saved with everything the others hold that it lacks, then
// the others move to Trash, where they can be restored. Attachments and
// passkeys are not copied — they stay with the items in Trash, as the
// confirmation says. A differing password of a merged item lands in the
// kept item's password history, and a differing authenticator key in a
// hidden custom field, so merging loses no secret.

// canMergeDuplicates reports whether the logins with ids may merge now:
// writes are allowed, none is read-only or hides its password, and every
// one is still an active login.
func (m *AppModel) canMergeDuplicates(ids []string) bool {
	if len(ids) < 2 || m.MergeBusy.Get() || !m.writesAllowed() {
		return false
	}
	_, ok := m.mergeableCiphers(ids)
	return ok
}

// mergeableCiphers returns the items with ids in order, when every one
// may take part in a merge.
func (m *AppModel) mergeableCiphers(ids []string) ([]*state.Cipher, bool) {
	if len(ids) < 2 {
		return nil, false
	}
	ciphers := make([]*state.Cipher, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return nil, false
		}
		seen[id] = true
		c, err := m.Core.GetCipher(id)
		if err != nil || c.Type != api.CipherTypeLogin || c.Login == nil || c.DeletedDate != nil ||
			m.CipherReadOnly(c) || m.PasswordHidden(c) {
			return nil, false
		}
		ciphers = append(ciphers, c)
	}
	return ciphers, true
}

// MergeDuplicates asks, then merges one Vault Health duplicate group
// into its newest item. A protected item asks for the master password
// first, as editing it does.
func (m *AppModel) MergeDuplicates(cx *core.Scope, g health.DuplicateGroup) {
	ids := make([]string, 0, len(g.Items))
	for _, it := range g.Items {
		ids = append(ids, it.CipherID)
	}
	ciphers, ok := m.mergeableCiphers(ids)
	if !ok || m.MergeBusy.Get() || !m.writesAllowed() {
		return
	}
	m.ResetIdleTimer()
	m.GuardDirty(cx, func() {
		keeper, others := pickMergeKeeper(ciphers)
		var gate *state.Cipher
		for _, c := range ciphers {
			if c.Reprompt == 1 {
				gate = c
				break
			}
		}
		m.GateReprompt(cx, gate, RepromptEditItem, func() {
			cx.ShowAlert(core.AlertConfig{
				Title:   locales.MergeDuplicatesTitle(m.Scope),
				Message: locales.MergeDuplicatesMessage(m.Scope, keeper.Name, len(others)),
				Actions: []core.AlertAction{
					{Label: locales.Cancel(m.Scope), Role: core.AlertCancel},
					{Label: locales.MergeDuplicatesConfirm(m.Scope), Role: core.AlertDestructive},
				},
				Cancelable: true,
			}, func(idx int) {
				if idx == 1 {
					m.runMergeDuplicates(ids)
				}
			})
		})
	})
}

// runMergeDuplicates saves the merged keeper first and moves the others
// to Trash only once it is saved, so a failed save changes nothing.
func (m *AppModel) runMergeDuplicates(ids []string) {
	// The items were checked before the confirmations; check them again,
	// so a sync meanwhile cannot merge what changed or vanished.
	ciphers, ok := m.mergeableCiphers(ids)
	if !ok || m.MergeBusy.Get() {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	keeper, others := pickMergeKeeper(ciphers)
	merged := mergedCipher(keeper, others, locales.MergedAuthenticatorKey(m.Scope), m.CanFavorite(keeper))
	gen := m.LockGeneration()
	m.MergeBusy.Set(true)
	go func() {
		defer cancel()
		_, saveErr := m.Core.SaveCipher(ctx, merged)
		var lc *state.LocalCopyError
		local := errors.As(saveErr, &lc)
		if saveErr != nil && !local {
			m.Scope.Post(func() {
				m.MergeBusy.Set(false)
				if !m.StillUnlocked(gen) {
					return
				}
				m.ShowToast(ui.ToastError, locales.MergeDuplicatesFailed(m.Scope), m.errorText(saveErr))
			})
			return
		}
		var trashed []string
		failed := 0
		var firstErr error
		for _, o := range others {
			err := m.Core.SoftDeleteCipher(ctx, o.ID)
			if err != nil && errors.As(err, &lc) {
				local = true
			}
			if err != nil && !errors.As(err, &lc) {
				failed++
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			trashed = append(trashed, o.ID)
		}
		m.Scope.Post(func() {
			m.MergeBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			m.RefreshVaultData()
			if id := m.SelectedID.Get(); slices.Contains(trashed, id) {
				m.SelectedID.Set("")
				m.ActiveCipher.Set(nil)
			}
			switch {
			case failed > 0:
				m.ShowToast(ui.ToastWarning, locales.MergeDuplicatesPartial(m.Scope, failed), m.errorText(firstErr))
			case local:
				m.ShowLocalCopyWarning(locales.MergeDuplicatesDone(m.Scope, len(ciphers)))
			default:
				m.ShowToast(ui.ToastSuccess, locales.MergeDuplicatesDone(m.Scope, len(ciphers)), "")
			}
		})
	}()
}

// pickMergeKeeper returns the most recently changed item, ties keeping
// the group's order, and the rest in their order.
func pickMergeKeeper(ciphers []*state.Cipher) (*state.Cipher, []*state.Cipher) {
	var keeper *state.Cipher
	for _, c := range ciphers {
		if keeper == nil || cipherRevisionTime(c).After(cipherRevisionTime(keeper)) {
			keeper = c
		}
	}
	var others []*state.Cipher
	for _, c := range ciphers {
		if c != keeper {
			others = append(others, c)
		}
	}
	return keeper, others
}

func cipherRevisionTime(c *state.Cipher) time.Time {
	if c != nil && c.RevisionDate != nil {
		return *c.RevisionDate
	}
	return time.Time{}
}

// mergedCipher builds the item to save for a merge: keeper with the
// others' websites, notes, custom fields and password history added,
// their differing passwords in its history and a differing
// authenticator key in a hidden custom field named fieldName. The
// keeper's name, username, password, passkeys and attachments stay.
// Neither keeper nor others is changed. mayFavorite is false for an
// archived keeper whose account can no longer archive, whose favorite
// a save may not change.
func mergedCipher(keeper *state.Cipher, others []*state.Cipher, fieldName string, mayFavorite bool) *state.Cipher {
	out := *keeper
	if keeper.FolderID != nil {
		fid := *keeper.FolderID
		out.FolderID = &fid
	}
	if keeper.Login != nil {
		login := *keeper.Login
		login.URIs = append([]state.LoginURI(nil), keeper.Login.URIs...)
		login.Fido2Credentials = append([]state.Fido2Credential(nil), keeper.Login.Fido2Credentials...)
		out.Login = &login
	}
	out.Fields = append([]state.CustomField(nil), keeper.Fields...)
	out.PasswordHistory = append([]state.PasswordHistoryEntry(nil), keeper.PasswordHistory...)

	uris := map[string]bool{}
	if out.Login != nil {
		for _, u := range out.Login.URIs {
			uris[u.URI] = true
		}
	}
	type fieldKey struct {
		name, value string
		typ         int
	}
	fields := map[fieldKey]bool{}
	for _, f := range out.Fields {
		fields[fieldKey{f.Name, f.Value, f.Type}] = true
	}
	addField := func(f state.CustomField) {
		k := fieldKey{f.Name, f.Value, f.Type}
		if fields[k] {
			return
		}
		fields[k] = true
		out.Fields = append(out.Fields, f)
	}

	for _, o := range others {
		if o == nil || o.ID == keeper.ID {
			continue
		}
		if mayFavorite && o.Favorite {
			out.Favorite = true
		}
		if o.Reprompt == 1 {
			out.Reprompt = 1
		}
		if (out.FolderID == nil || *out.FolderID == "") && o.FolderID != nil && *o.FolderID != "" {
			fid := *o.FolderID
			out.FolderID = &fid
		}
		if strings.TrimSpace(o.Notes) != "" && !strings.Contains(out.Notes, o.Notes) {
			if strings.TrimSpace(out.Notes) == "" {
				out.Notes = o.Notes
			} else {
				out.Notes = strings.TrimRight(out.Notes, " \t\r\n") + "\n\n" + o.Notes
			}
		}
		out.PasswordHistory = append(out.PasswordHistory, o.PasswordHistory...)
		for _, f := range o.Fields {
			if strings.TrimSpace(f.Name) == "" && strings.TrimSpace(f.Value) == "" {
				continue
			}
			addField(f)
		}
		if o.Login == nil || out.Login == nil {
			continue
		}
		for _, u := range o.Login.URIs {
			if !uris[u.URI] {
				uris[u.URI] = true
				out.Login.URIs = append(out.Login.URIs, u)
			}
		}
		switch totp := strings.TrimSpace(o.Login.TOTP); {
		case totp == "":
		case strings.TrimSpace(out.Login.TOTP) == "":
			out.Login.TOTP = totp
		case totp != strings.TrimSpace(out.Login.TOTP):
			addField(state.CustomField{Name: fieldName, Value: totp, Type: 1})
		}
		switch {
		case out.Login.Password == "" && o.Login.Password != "":
			out.Login.Password = o.Login.Password
			out.Login.PasswordRevisionDate = cloneTimePtr(o.Login.PasswordRevisionDate)
		case o.Login.Password != "" && o.Login.Password != out.Login.Password:
			out.PasswordHistory = append(out.PasswordHistory, state.PasswordHistoryEntry{
				Password:     o.Login.Password,
				LastUsedDate: passwordHistoryDate(o, keeper),
			})
		}
	}

	// One entry per password and date, newest first.
	type historyKey struct {
		password string
		used     time.Time
	}
	seen := map[historyKey]bool{}
	history := out.PasswordHistory[:0]
	for _, h := range out.PasswordHistory {
		k := historyKey{h.Password, h.LastUsedDate}
		if !seen[k] {
			seen[k] = true
			history = append(history, h)
		}
	}
	slices.SortStableFunc(history, func(a, b state.PasswordHistoryEntry) int {
		return b.LastUsedDate.Compare(a.LastUsedDate)
	})
	out.PasswordHistory = history
	return &out
}

func passwordHistoryDate(o, fallback *state.Cipher) time.Time {
	if o.Login != nil && o.Login.PasswordRevisionDate != nil {
		return *o.Login.PasswordRevisionDate
	}
	if t := cipherRevisionTime(o); !t.IsZero() {
		return t
	}
	return cipherRevisionTime(fallback)
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := *t
	return &cp
}
