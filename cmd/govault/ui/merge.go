package ui

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/totp"
)

// Merging duplicate logins from Vault Health: one item of a group is
// kept — the newest by default, or the one picked in the merge dialog —
// and saved with everything the others hold that it lacks, then the
// others move to Trash, where they can be restored. Attachments and
// passkeys are not copied — they stay with the items in Trash, as the
// dialog says. A differing password of a merged item lands in the kept
// item's password history, and a differing authenticator key in a hidden
// custom field, so merging loses no secret. The dialog shows that
// outcome per item before committing, and asks for the master password
// only on confirm, when an item is protected.

// MergeDialogState is the merge preview open for one duplicate group:
// its logins in group order, the chosen keeper and the login whose
// password stays active, which secrets the user revealed in the dialog
// ("password:<id>", "totp:<id>"), and a tick the live authenticator
// codes follow while it is open.
type MergeDialogState struct {
	Ciphers    []*state.Cipher
	KeeperID   string
	PasswordID string
	Revealed   map[string]bool
	Tick       *core.Signal[int]
}

// canMergeDuplicates reports whether the logins with ids may merge now.
func (m *AppModel) canMergeDuplicates(ids []string) bool {
	return len(ids) >= 2 && m.mergeBlockReason(ids) == ""
}

// mergeBlockReason says why the logins with ids cannot merge now, or ""
// when they may: a running merge, writes unavailable, or an item that
// is read-only, hides its password, or is no longer an active login.
func (m *AppModel) mergeBlockReason(ids []string) string {
	cx := m.Scope
	if len(ids) < 2 {
		return locales.MergeDuplicatesReasonUnavailable(cx)
	}
	if m.MergeBusy.Get() {
		return locales.MergeDuplicatesReasonBusy(cx)
	}
	if !m.writesAllowed() {
		if m.SyncState.Get() == SyncOffline {
			return locales.CannotSaveOffline(cx)
		}
		return locales.MergeDuplicatesReasonUnavailable(cx)
	}
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			return locales.MergeDuplicatesReasonUnavailable(cx)
		}
		seen[id] = true
		c, err := m.Core.GetCipher(id)
		if err != nil || c.Type != api.CipherTypeLogin || c.Login == nil || c.DeletedDate != nil {
			return locales.MergeDuplicatesReasonUnavailable(cx)
		}
		if m.CipherReadOnly(c) {
			return locales.ErrorReadOnly(cx)
		}
		if m.PasswordHidden(c) {
			return locales.MergeDuplicatesReasonHidden(cx)
		}
	}
	return ""
}

// duplicateCiphers returns the still-active logins with ids, in order,
// whatever else keeps them from merging.
func (m *AppModel) duplicateCiphers(ids []string) []*state.Cipher {
	var out []*state.Cipher
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		c, err := m.Core.GetCipher(id)
		if err == nil && c != nil && c.Type == api.CipherTypeLogin && c.Login != nil && c.DeletedDate == nil {
			out = append(out, c)
		}
	}
	return out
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

// MergeDuplicates opens the merge preview for one Vault Health
// duplicate group, defaulting to keeping the newest item with its
// password. No master password is asked yet: a protected item
// reprompts on confirm, after the preview had its say.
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
		keeper, _ := pickMergeKeeper(ciphers)
		tick := core.NewSignal(m.Scope, 0)
		m.MergeDialog.Set(&MergeDialogState{
			Ciphers:    ciphers,
			KeeperID:   keeper.ID,
			PasswordID: defaultPasswordID(ciphers, keeper),
			Revealed:   map[string]bool{},
			Tick:       tick,
		})
		m.startMergeTicker(tick, m.LockGeneration())
	})
}

// startMergeTicker advances tick once a second so the dialog's live
// authenticator codes stay current. It ends itself when the dialog
// closes or the vault locks.
func (m *AppModel) startMergeTicker(tick *core.Signal[int], gen uint64) {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				m.Scope.Post(func() {
					cur := m.MergeDialog.Get()
					if !m.StillUnlocked(gen) || cur == nil || cur.Tick != tick {
						select {
						case <-done:
						default:
							close(done)
						}
						return
					}
					tick.Set(tick.Get() + 1)
				})
			}
		}
	}()
}

// mergeRevealed reports whether the dialog shows the secret kind of id.
func (m *AppModel) mergeRevealed(kind, id string) bool {
	d := m.MergeDialog.Get()
	return d != nil && d.Revealed[kind+":"+id]
}

func (m *AppModel) setMergeRevealed(kind, id string, on bool) {
	m.updateMergeDialog(func(d *MergeDialogState) {
		next := make(map[string]bool, len(d.Revealed)+1)
		for k, v := range d.Revealed {
			next[k] = v
		}
		next[kind+":"+id] = on
		d.Revealed = next
	})
}

// mergeRevealButton is the eye toggle beside a secret in the dialog,
// as on the detail pane.
func mergeRevealButton(cx *core.Scope, testID, label string, revealed bool, onPress func()) ui.Button {
	return ui.Button{
		TestID:   testID,
		Icon:     func() *core.SVG { return eyeIcon(revealed) },
		Label:    label,
		Variant:  ui.ButtonGhost,
		Side:     28,
		IconSize: 14,
		Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
		OnPress:  onPress,
	}
}

// mergeTOTPCodeNode shows c's live authenticator code beside its
// keeper radio, so which item holds the enrolled key can be checked
// against the authenticator app. A protected item's code stays masked
// until revealed through the reprompt, as in the detail pane.
func mergeTOTPCodeNode(cx *core.Scope, m *AppModel, c *state.Cipher) []core.Node {
	if c.Login == nil || strings.TrimSpace(c.Login.TOTP) == "" {
		return nil
	}
	nodes := []core.Node{core.Text{
		TestID: "merge-totp-" + c.ID,
		Class:  "text-[13px] font-mono font-semibold tracking-[1px] text-gv-accent tabular-nums",
		ContentFunc: func() string {
			if d := m.MergeDialog.Get(); d != nil && d.Tick != nil {
				d.Tick.Get()
			}
			if c.Reprompt == 1 && !m.mergeRevealed("totp", c.ID) {
				return "••••••"
			}
			if code := mergeTOTPCode(c); code != "" {
				return code
			}
			return "––– –––"
		},
	}}
	if c.Reprompt == 1 {
		nodes = append(nodes, mergeRevealButton(cx, "merge-reveal-totp-"+c.ID, locales.RevealVerificationCode(cx), m.mergeRevealed("totp", c.ID), func() {
			if m.mergeRevealed("totp", c.ID) {
				m.setMergeRevealed("totp", c.ID, false)
				return
			}
			id := c.ID
			m.GateReprompt(cx, c, RepromptRevealTOTP, func() {
				m.setMergeRevealed("totp", id, true)
			})
		}))
	}
	return nodes
}

// mergeTOTPCode is c's current authenticator code, formatted as the
// detail pane shows it, or "" when it has none that parses.
func mergeTOTPCode(c *state.Cipher) string {
	if c == nil || c.Login == nil {
		return ""
	}
	cfg, err := totp.ParseTOTP(strings.TrimSpace(c.Login.TOTP))
	if err != nil {
		return ""
	}
	code, _, _, err := totp.Generate(cfg, time.Now())
	if err != nil {
		return ""
	}
	return FormatTOTPCode(code)
}

// pickKeeperByID returns the cipher with id, when it is in ciphers.
func pickKeeperByID(ciphers []*state.Cipher, id string) (*state.Cipher, bool) {
	for _, c := range ciphers {
		if c != nil && c.ID == id {
			return c, true
		}
	}
	return nil, false
}

// defaultPasswordID is the login whose password a merge keeps active
// by default: the keeper's own, or the first other's it lacks.
func defaultPasswordID(ciphers []*state.Cipher, keeper *state.Cipher) string {
	if keeper == nil || keeper.Login == nil {
		return ""
	}
	if keeper.Login.Password != "" {
		return keeper.ID
	}
	for _, c := range ciphers {
		if c != nil && c.ID != keeper.ID && c.Login != nil && c.Login.Password != "" {
			return c.ID
		}
	}
	return keeper.ID
}

// distinctPasswords counts the different non-empty passwords in ciphers.
func distinctPasswords(ciphers []*state.Cipher) int {
	seen := map[string]bool{}
	for _, c := range ciphers {
		if c != nil && c.Login != nil && c.Login.Password != "" {
			seen[c.Login.Password] = true
		}
	}
	return len(seen)
}

func (m *AppModel) updateMergeDialog(f func(*MergeDialogState)) {
	d := m.MergeDialog.Get()
	if d == nil {
		return
	}
	next := *d
	f(&next)
	m.MergeDialog.Set(&next)
}

// setMergeKeeper chooses the item to keep; the password choice resets
// to that item's default, as keeping an item keeps its password.
func (m *AppModel) setMergeKeeper(id string) {
	m.updateMergeDialog(func(d *MergeDialogState) {
		d.KeeperID = id
		if k, ok := pickKeeperByID(d.Ciphers, id); ok {
			d.PasswordID = defaultPasswordID(d.Ciphers, k)
		}
	})
}

func (m *AppModel) setMergePassword(id string) {
	m.updateMergeDialog(func(d *MergeDialogState) { d.PasswordID = id })
}

// mergeDialogKeeper resolves the dialog's keeper, falling back to the
// newest item when the choice is no longer in the group.
func mergeDialogKeeper(d *MergeDialogState) *state.Cipher {
	if d == nil || len(d.Ciphers) == 0 {
		return nil
	}
	if k, ok := pickKeeperByID(d.Ciphers, d.KeeperID); ok {
		return k
	}
	k, _ := pickMergeKeeper(d.Ciphers)
	return k
}

// confirmMergeDialog closes the preview and merges with the chosen
// keeper and password. A protected item asks for the master password
// now, as editing it does.
func (m *AppModel) confirmMergeDialog(cx *core.Scope) {
	d := m.MergeDialog.Get()
	if d == nil {
		return
	}
	m.MergeDialog.Set(nil)
	ids := make([]string, 0, len(d.Ciphers))
	for _, c := range d.Ciphers {
		if c != nil && c.ID != "" {
			ids = append(ids, c.ID)
		}
	}
	ciphers, ok := m.mergeableCiphers(ids)
	if !ok || m.MergeBusy.Get() || !m.writesAllowed() {
		return
	}
	keeper, found := pickKeeperByID(ciphers, d.KeeperID)
	if !found {
		keeper, _ = pickMergeKeeper(ciphers)
	}
	passwordID := d.PasswordID
	if src, ok := pickKeeperByID(ciphers, passwordID); !ok || src.Login == nil || src.Login.Password == "" {
		passwordID = defaultPasswordID(ciphers, keeper)
	}
	var gate *state.Cipher
	for _, c := range ciphers {
		if c.Reprompt == 1 {
			gate = c
			break
		}
	}
	m.GateReprompt(cx, gate, RepromptEditItem, func() {
		m.runMergeDuplicates(cx, ids, keeper.ID, passwordID)
	})
}

// mergeDialog previews merging one duplicate group into its chosen
// keeper: what each other item adds, and what is not copied. Like the
// other dialogs it is always mounted and opens while MergeDialog is set.
func mergeDialog(cx *core.Scope, m *AppModel) core.Node {
	return ui.Dialog{
		TestID: "merge-dialog",
		Open:   func() bool { return m.MergeDialog.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.MergeDialog.Set(nil)
			}
		},
		OnConfirm: func() { m.confirmMergeDialog(cx) },
		TitleFunc: func() string { return locales.MergeDuplicatesTitle(cx) },
		DescriptionFunc: func() string {
			d := m.MergeDialog.Get()
			if d == nil {
				return ""
			}
			keeper := mergeDialogKeeper(d)
			if keeper == nil {
				return ""
			}
			return locales.MergeDuplicatesMessage(cx, keeper.Name, len(d.Ciphers)-1)
		},
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			d := m.MergeDialog.Get()
			if d == nil {
				return nil
			}
			return mergeDialogBody(cx, m, d)
		})},
		Footer: []core.Node{
			ui.Button{
				TestID:  "merge-cancel",
				Text:    locales.Cancel(cx),
				Variant: ui.ButtonSecondary,
				OnPress: func() { m.MergeDialog.Set(nil) },
			},
			ui.Button{
				TestID:  "merge-confirm",
				Text:    locales.MergeDuplicatesConfirm(cx),
				Variant: ui.ButtonDanger,
				Busy:    m.MergeBusy.Get,
				OnPress: func() { m.confirmMergeDialog(cx) },
			},
		},
	}
}

func mergeDialogBody(cx *core.Scope, m *AppModel, d *MergeDialogState) core.Node {
	keeper := mergeDialogKeeper(d)
	if keeper == nil {
		return nil
	}
	var others []*state.Cipher
	for _, c := range d.Ciphers {
		if c.ID != keeper.ID {
			others = append(others, c)
		}
	}
	body := []core.Node{
		core.Text{TestID: "merge-keep-heading", Class: "text-[13px] font-semibold text-gv-fg", Content: locales.MergeDuplicatesKeepHeading(cx)},
	}
	keepers := make([]core.Node, 0, len(d.Ciphers))
	for _, c := range d.Ciphers {
		c := c
		hint := ""
		if rev := cipherRevisionTime(c); !rev.IsZero() {
			hint = formatRelativeTime(cx, rev)
		}
		row := []core.Node{ui.Radio{
			TestID:  "merge-keeper-" + c.ID,
			Text:    c.Name,
			Hint:    hint,
			Style:   core.Style{FlexGrow: 1},
			Checked: func() bool { cur := m.MergeDialog.Get(); return cur != nil && cur.KeeperID == c.ID },
			OnChange: func(checked bool) {
				if checked {
					m.setMergeKeeper(c.ID)
				}
			},
		}}
		row = append(row, mergeTOTPCodeNode(cx, m, c)...)
		keepers = append(keepers, core.View{Class: "flex-row items-center gap-2", Children: row})
	}
	body = append(body, ui.RadioGroup{
		TestID:   "merge-keeper-group",
		Label:    locales.MergeDuplicatesKeepHeading(cx),
		Children: keepers,
	}, core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.MergeDuplicatesKeeperKeeps(cx)})

	if distinctPasswords(d.Ciphers) >= 2 {
		body = append(body, core.Text{TestID: "merge-password-heading", Class: "text-[13px] font-semibold text-gv-fg", Content: locales.MergeDuplicatesPasswordHeading(cx)})
		passwords := make([]core.Node, 0, len(d.Ciphers))
		for _, c := range d.Ciphers {
			c := c
			if c.Login == nil || c.Login.Password == "" {
				continue
			}
			hint := ""
			when := time.Time{}
			if c.Login.PasswordRevisionDate != nil {
				when = *c.Login.PasswordRevisionDate
			} else {
				when = cipherRevisionTime(c)
			}
			if !when.IsZero() {
				hint = formatRelativeTime(cx, when)
			}
			row := []core.Node{
				ui.Radio{
					TestID:  "merge-password-" + c.ID,
					Text:    c.Name,
					Hint:    hint,
					Style:   core.Style{FlexGrow: 1},
					Checked: func() bool { cur := m.MergeDialog.Get(); return cur != nil && cur.PasswordID == c.ID },
					OnChange: func(checked bool) {
						if checked {
							m.setMergePassword(c.ID)
						}
					},
				},
				core.Text{
					TestID:   "merge-password-value-" + c.ID,
					MaxLines: 1,
					Class:    "flex-1 text-right text-[12px] font-mono text-gv-fg2",
					ContentFunc: func() string {
						if m.mergeRevealed("password", c.ID) {
							return c.Login.Password
						}
						return maskedDots(len(c.Login.Password))
					},
				},
				mergeRevealButton(cx, "merge-reveal-password-"+c.ID, locales.RevealPassword(cx), m.mergeRevealed("password", c.ID), func() {
					if m.mergeRevealed("password", c.ID) {
						m.setMergeRevealed("password", c.ID, false)
						return
					}
					id := c.ID
					m.GateReprompt(cx, c, RepromptRevealPassword, func() {
						m.setMergeRevealed("password", id, true)
					})
				}),
			}
			passwords = append(passwords, core.View{Class: "flex-row items-center gap-2", Children: row})
		}
		body = append(body, ui.RadioGroup{
			TestID:   "merge-password-group",
			Label:    locales.MergeDuplicatesPasswordHeading(cx),
			Children: passwords,
		})
	}

	var warnings []core.Node
	for _, oc := range mergeOutcomes(cx, keeper, others, d.PasswordID) {
		body = append(body, core.View{
			Class: "gap-[2px]",
			Children: []core.Node{
				core.Text{MaxLines: 1, Class: "text-[13px] text-gv-fg", Content: oc.other.Name},
				core.Text{Class: "text-[12px] text-gv-fg2", Content: oc.adds},
			},
		})
		if oc.notCopied != "" {
			warnings = append(warnings, core.Text{
				TestID:  "merge-not-copied-" + oc.other.ID,
				Class:   "text-[12px] text-gv-warn",
				Content: oc.other.Name + ": " + oc.notCopied,
			})
		}
	}
	if len(warnings) > 0 {
		body = append(body, core.Text{TestID: "merge-not-copied-heading", Class: "text-[13px] font-semibold text-gv-warn", Content: locales.MergeDuplicatesNotCopiedHeading(cx)})
		body = append(body, warnings...)
	}
	body = append(body, core.Text{TestID: "merge-restorable", Class: "text-[12px] text-gv-fg2", Content: locales.TrashCanRestore(cx)})
	// A large group overflows the dialog surface otherwise.
	return core.Scroll{
		Style:    core.Style{MaxHeight: core.Pt(380)},
		Children: []core.Node{core.View{Class: "gap-3", Children: body}},
	}
}

// mergeOutcome is what merging one other item does: what it adds to the
// keeper, and what is not copied.
type mergeOutcome struct {
	other     *state.Cipher
	adds      string
	notCopied string
}

// mergeOutcomes computes each other's contribution the way
// mergedCipher applies it, in order, so additions an earlier item
// already made are not counted again.
func mergeOutcomes(cx *core.Scope, keeper *state.Cipher, others []*state.Cipher, passwordID string) []mergeOutcome {
	uris := map[string]bool{}
	var keeperPw, keeperTOTP, notes string
	if keeper != nil {
		notes = keeper.Notes
		if keeper.Login != nil {
			keeperPw = keeper.Login.Password
			keeperTOTP = strings.TrimSpace(keeper.Login.TOTP)
			for _, u := range keeper.Login.URIs {
				uris[u.URI] = true
			}
		}
	}
	type fieldKey struct {
		name, value string
		typ         int
	}
	fields := map[fieldKey]bool{}
	if keeper != nil {
		for _, f := range keeper.Fields {
			fields[fieldKey{f.Name, f.Value, f.Type}] = true
		}
	}
	var pwSource *state.Cipher
	if keeper != nil {
		for _, c := range append([]*state.Cipher{keeper}, others...) {
			if c != nil && c.ID == passwordID && c.Login != nil && c.Login.Password != "" {
				pwSource = c
				break
			}
		}
	}
	activePw := keeperPw
	if pwSource != nil {
		activePw = pwSource.Login.Password
	}
	totp := keeperTOTP

	out := make([]mergeOutcome, 0, len(others))
	for _, o := range others {
		var adds []string
		if o != nil && o.Login != nil {
			newURIs := 0
			for _, u := range o.Login.URIs {
				if !uris[u.URI] {
					uris[u.URI] = true
					newURIs++
				}
			}
			if newURIs > 0 {
				adds = append(adds, locales.MergeDuplicatesAddsWebsites(cx, newURIs))
			}
			if strings.TrimSpace(o.Notes) != "" && !strings.Contains(notes, o.Notes) {
				adds = append(adds, locales.MergeDuplicatesAddsNotes(cx))
				if strings.TrimSpace(notes) == "" {
					notes = o.Notes
				} else {
					notes = strings.TrimRight(notes, " \t\r\n") + "\n\n" + o.Notes
				}
			}
			newFields := 0
			for _, f := range o.Fields {
				if strings.TrimSpace(f.Name) == "" && strings.TrimSpace(f.Value) == "" {
					continue
				}
				k := fieldKey{f.Name, f.Value, f.Type}
				if !fields[k] {
					fields[k] = true
					newFields++
				}
			}
			if newFields > 0 {
				adds = append(adds, locales.MergeDuplicatesAddsFields(cx, newFields))
			}
			switch {
			case o.Login.Password == "":
			case pwSource != nil && o.ID == pwSource.ID:
				adds = append(adds, locales.MergeDuplicatesPasswordStaysActive(cx))
			case pwSource != nil && o.Login.Password != activePw:
				adds = append(adds, locales.MergeDuplicatesPasswordToHistory(cx))
			case pwSource == nil && keeperPw == "":
				adds = append(adds, locales.MergeDuplicatesAddsPassword(cx))
			case pwSource == nil && o.Login.Password != keeperPw:
				adds = append(adds, locales.MergeDuplicatesPasswordToHistory(cx))
			}
			switch ot := strings.TrimSpace(o.Login.TOTP); {
			case ot == "":
			case totp == "":
				adds = append(adds, locales.MergeDuplicatesAddsAuthenticator(cx))
				totp = ot
			case ot != totp:
				adds = append(adds, locales.MergeDuplicatesAuthenticatorToField(cx))
			}
		}
		if len(adds) == 0 {
			adds = append(adds, locales.MergeDuplicatesNothingAdded(cx))
		}
		out = append(out, mergeOutcome{
			other:     o,
			adds:      strings.Join(adds, " · "),
			notCopied: strings.Join(mergeNotCopiedHints(cx, o), " · "),
		})
	}
	return out
}

// mergeNotCopiedHints says what merging leaves behind with c: its
// passkeys and attachments stay in Trash with it.
func mergeNotCopiedHints(cx *core.Scope, c *state.Cipher) []string {
	if c == nil {
		return nil
	}
	var hints []string
	if c.Login != nil && len(c.Login.Fido2Credentials) > 0 {
		hints = append(hints, locales.MergeDuplicatesPasskeyNotCopied(cx))
	}
	if len(c.Attachments) > 0 {
		hints = append(hints, locales.MergeDuplicatesAttachmentsNotCopied(cx, len(c.Attachments)))
	}
	return hints
}

// mergeRowHint is the Vault Health row hint for a duplicate merging
// into keeper: what is not copied, and its password's fate.
func mergeRowHint(cx *core.Scope, keeper, c *state.Cipher) string {
	if c == nil {
		return ""
	}
	hints := mergeNotCopiedHints(cx, c)
	if keeper != nil && keeper.Login != nil && c.Login != nil && c.Login.Password != "" {
		switch {
		case keeper.Login.Password == "":
			hints = append(hints, locales.MergeDuplicatesAddsPassword(cx))
		case c.Login.Password != keeper.Login.Password:
			hints = append(hints, locales.MergeDuplicatesDifferentPassword(cx))
		}
	}
	return strings.Join(hints, " · ")
}

// mergeTrashFailure is one other item that could not move to Trash.
type mergeTrashFailure struct {
	id   string
	name string
	err  error
}

// runMergeDuplicates saves the merged keeper first and moves the others
// to Trash only once it is saved, so a failed save changes nothing.
// keeperID and passwordID are the dialog's choices.
func (m *AppModel) runMergeDuplicates(cx *core.Scope, ids []string, keeperID, passwordID string) {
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
	keeper, found := pickKeeperByID(ciphers, keeperID)
	if !found {
		keeper, _ = pickMergeKeeper(ciphers)
	}
	var others []*state.Cipher
	for _, c := range ciphers {
		if c.ID != keeper.ID {
			others = append(others, c)
		}
	}
	merged := mergedCipherChoice(keeper, others, locales.MergedAuthenticatorKey(m.Scope), m.CanFavorite(keeper), passwordID)
	// mergedCipher does not mutate the keeper, so it stays as the
	// snapshot an Undo restores.
	snapshot := keeper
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
		var failed []mergeTrashFailure
		for _, o := range others {
			err := m.Core.SoftDeleteCipher(ctx, o.ID)
			if err != nil && errors.As(err, &lc) {
				local = true
			}
			if err != nil && !errors.As(err, &lc) {
				failed = append(failed, mergeTrashFailure{id: o.ID, name: o.Name, err: err})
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
			done := locales.MergeDuplicatesDone(m.Scope, len(ciphers))
			switch {
			case len(failed) > 0:
				m.showMergePartialToast(failed, len(ciphers))
			case local:
				m.ShowLocalCopyWarning(done)
			default:
				m.ShowToastAction(ui.ToastSuccess, done, "", locales.Undo(m.Scope), func() {
					m.undoMerge(snapshot, trashed)
				}, func() {
					m.OpenHealthItem(cx, keeper.ID)
				}, 10*time.Second)
			}
		})
	}()
}

// showMergePartialToast reports the items that stayed active, by name,
// and offers to retry moving them to Trash.
func (m *AppModel) showMergePartialToast(failed []mergeTrashFailure, total int) {
	cx := m.Scope
	parts := make([]string, 0, len(failed))
	ids := make([]string, 0, len(failed))
	for _, f := range failed {
		parts = append(parts, locales.BulkItemFailed(cx, f.name, m.errorText(f.err)))
		ids = append(ids, f.id)
	}
	m.ShowToastAction(ui.ToastWarning, locales.MergeDuplicatesPartial(cx, len(failed)),
		strings.Join(parts, "; "), locales.Retry(cx), func() {
			m.retryMergeTrash(ids, total)
		}, nil, 10*time.Second)
}

// retryMergeTrash moves already-merged items to Trash again, without
// saving the keeper a second time.
func (m *AppModel) retryMergeTrash(ids []string, total int) {
	if len(ids) == 0 || m.MergeBusy.Get() || !m.writesAllowed() {
		return
	}
	names := make(map[string]string, len(ids))
	for _, id := range ids {
		if c, err := m.Core.GetCipher(id); err == nil && c != nil {
			names[id] = c.Name
		}
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	m.MergeBusy.Set(true)
	go func() {
		defer cancel()
		var trashed []string
		var failed []mergeTrashFailure
		for _, id := range ids {
			err := m.Core.SoftDeleteCipher(ctx, id)
			if err != nil {
				var lc *state.LocalCopyError
				if errors.As(err, &lc) {
					trashed = append(trashed, id)
					continue
				}
				failed = append(failed, mergeTrashFailure{id: id, name: names[id], err: err})
				continue
			}
			trashed = append(trashed, id)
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
			if len(failed) > 0 {
				m.showMergePartialToast(failed, total)
				return
			}
			m.ShowToast(ui.ToastSuccess, locales.MergeDuplicatesDone(m.Scope, total), "")
		})
	}()
}

// undoMerge takes a merge back: the others return from Trash and the
// keeper is saved as it was before the merge.
func (m *AppModel) undoMerge(snapshot *state.Cipher, trashedIDs []string) {
	if snapshot == nil || m.MergeBusy.Get() || !m.writesAllowed() {
		return
	}
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	m.MergeBusy.Set(true)
	go func() {
		defer cancel()
		var lc *state.LocalCopyError
		local := false
		var firstErr error
		for _, id := range trashedIDs {
			err := m.Core.RestoreCipher(ctx, id)
			switch {
			case err == nil:
			case errors.As(err, &lc):
				local = true
			default:
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		if _, err := m.Core.SaveCipher(ctx, snapshot); err != nil {
			switch {
			case errors.As(err, &lc):
				local = true
			default:
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		m.Scope.Post(func() {
			m.MergeBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			m.RefreshVaultData()
			switch {
			case firstErr != nil:
				m.ShowToast(ui.ToastError, locales.RestoreFailed(m.Scope), m.errorText(firstErr))
			case local:
				m.ShowLocalCopyWarning(locales.ItemRestored(m.Scope))
			default:
				m.ShowToast(ui.ToastSuccess, locales.ItemRestored(m.Scope), "")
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

// mergedCipher builds the item to save for a merge into keeper with
// its password kept active, or an empty password adopted from an other.
func mergedCipher(keeper *state.Cipher, others []*state.Cipher, fieldName string, mayFavorite bool) *state.Cipher {
	return mergedCipherChoice(keeper, others, fieldName, mayFavorite, "")
}

// mergedCipherChoice builds the item to save for a merge: keeper with
// the others' websites, notes, custom fields and password history
// added, their differing passwords in its history and a differing
// authenticator key in a hidden custom field named fieldName. The
// keeper's name, username, passkeys and attachments stay. The active
// password is the one of the item with passwordFromID — the keeper
// itself when it is the keeper, "" keeping the keeper's or adopting
// the first other's — and every other differing password lands in the
// history. Neither keeper nor others is changed. mayFavorite is false
// for an archived keeper whose account can no longer archive, whose
// favorite a save may not change.
func mergedCipherChoice(keeper *state.Cipher, others []*state.Cipher, fieldName string, mayFavorite bool, passwordFromID string) *state.Cipher {
	var pwSource *state.Cipher
	if passwordFromID != "" {
		for _, c := range append([]*state.Cipher{keeper}, others...) {
			if c != nil && c.ID == passwordFromID && c.Login != nil && c.Login.Password != "" {
				pwSource = c
				break
			}
		}
	}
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
		case pwSource != nil:
			if o.Login.Password != "" && o.Login.Password != pwSource.Login.Password {
				out.PasswordHistory = append(out.PasswordHistory, state.PasswordHistoryEntry{
					Password:     o.Login.Password,
					LastUsedDate: passwordHistoryDate(o, keeper),
				})
			}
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

	if pwSource != nil && pwSource.ID != keeper.ID && out.Login != nil {
		if keeper.Login != nil && keeper.Login.Password != "" && keeper.Login.Password != pwSource.Login.Password {
			out.PasswordHistory = append(out.PasswordHistory, state.PasswordHistoryEntry{
				Password:     keeper.Login.Password,
				LastUsedDate: passwordHistoryDate(keeper, keeper),
			})
		}
		out.Login.Password = pwSource.Login.Password
		out.Login.PasswordRevisionDate = cloneTimePtr(pwSource.Login.PasswordRevisionDate)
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
