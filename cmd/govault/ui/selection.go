package ui

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/base/dragdrop"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// The list's selection is one list-owned base.Selection keyed by cipher
// ID. One selected item is SelectedID and opens in the detail pane; two or
// more show the bulk actions there instead.

// SelectedIDs are the items chosen in the list, in the order chosen.
func (m *AppModel) SelectedIDs() []string {
	var ids []string
	for _, k := range m.ListSelection.Keys() {
		if id, ok := k.(string); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// MultiSelected reports a selection of two or more items.
func (m *AppModel) MultiSelected() bool { return m.ListSelection.Len() > 1 }

func anyKeys(ids []string) []any {
	keys := make([]any, len(ids))
	for i, id := range ids {
		keys[i] = id
	}
	return keys
}

// listSelectionChanged follows a press or key in the list. A change while
// a draft has unsaved edits waits for the user to discard it, and goes back
// if they keep editing.
func (m *AppModel) listSelectionChanged(cx *core.Scope, s *base.Selection) {
	ids := m.SelectedIDs()
	if m.EditMode.Get() && m.EditDirty.Get() {
		s.Set(anyKeys(m.shownIDs)...)
		m.GuardDirty(cx, func() {
			s.Set(anyKeys(ids)...)
			m.showSelection(cx, ids)
		})
		return
	}
	m.showSelection(cx, ids)
}

// showSelection opens one selected item, or clears the detail for none or
// several, and tells assistive technology how many are selected.
func (m *AppModel) showSelection(cx *core.Scope, ids []string) {
	m.ResetIdleTimer()
	before := len(m.shownIDs)
	m.shownIDs = ids
	if len(ids) == 1 {
		m.SelectCipher(cx, ids[0])
		return
	}
	m.EditMode.Set(false)
	m.SelectedID.Set("")
	m.ActiveCipher.Set(nil)
	m.RevealPW.Set(false)
	m.RevealCard.Set(false)
	m.TOTPRevealedID.Set("")
	if len(ids) > 1 && len(ids) != before {
		cx.Announce(locales.ItemsSelected(cx, len(ids)))
	}
}

// ClearSelection leaves the list with nothing selected.
func (m *AppModel) ClearSelection() {
	m.shownIDs = nil
	m.ListSelection.Clear()
	if m.SelectedID.Get() != "" {
		m.SelectedID.Set("")
		m.ActiveCipher.Set(nil)
	}
}

// clearMultiSelection drops a selection of several items, as a new view,
// search or section does; one opened item stays open.
func (m *AppModel) clearMultiSelection() {
	if m.MultiSelected() {
		m.ClearSelection()
	}
}

// pruneSelection keeps the selected items the list still shows, as after a
// sync, a new order or another view, opening the item that remains alone.
// An item being edited stays.
func (m *AppModel) pruneSelection() {
	if m.ListSelection.Len() == 0 || m.EditMode.Get() {
		return
	}
	shown := map[string]bool{}
	for _, it := range m.FilteredItems.Items() {
		shown[it.ID] = true
	}
	ids := m.SelectedIDs()
	var keep []string
	for _, id := range ids {
		if shown[id] {
			keep = append(keep, id)
		}
	}
	if len(keep) == len(ids) {
		return
	}
	if len(keep) == 0 {
		m.ClearSelection()
		return
	}
	m.ListSelection.Set(anyKeys(keep)...)
	m.showSelection(m.Scope, keep)
}

// bulkSet is what each action may change among the selected items, as
// the user may: items they cannot edit are skipped where writing needs
// edit rights.
type bulkSet struct {
	all                                       []*state.Cipher
	movable, trashable, restorable, deletable []*state.Cipher
	archivable, unarchivable                  []*state.Cipher
	inTrash                                   bool
}

func (m *AppModel) bulkSelection() bulkSet {
	var b bulkSet
	canArchive := m.Core.CanArchive()
	for _, id := range m.SelectedIDs() {
		c, err := m.Core.GetCipher(id)
		if err != nil {
			continue
		}
		b.all = append(b.all, c)
		ro := m.CipherReadOnly(c)
		switch {
		case c.DeletedDate != nil:
			b.inTrash = true
			if !ro {
				b.restorable = append(b.restorable, c)
				b.deletable = append(b.deletable, c)
			}
		default:
			b.movable = append(b.movable, c)
			if !ro {
				b.trashable = append(b.trashable, c)
			}
			if c.ArchivedDate == nil && canArchive {
				b.archivable = append(b.archivable, c)
			} else if c.ArchivedDate != nil {
				b.unarchivable = append(b.unarchivable, c)
			}
		}
	}
	return b
}

// writesAllowed: offline, signed out of the server or with only the local
// copy, the selection can be looked at, not changed.
func (m *AppModel) writesAllowed() bool {
	st := m.SyncState.Get()
	return st != SyncOffline && st != SyncAuthExpired && !m.LocalOnly.Get() && !m.BulkBusy.Get()
}

// BulkKind is an action a bulk dialog confirms.
type BulkKind int

const (
	BulkTrash BulkKind = iota + 1
	BulkDelete
	BulkMove
)

// BulkDialog is the confirmation or folder choice open for the selection.
type BulkDialog struct {
	Kind    BulkKind
	Items   []*state.Cipher
	Skipped int
	// Trash is what a permanent deletion covers, with the revisions the
	// user saw when the confirmation opened.
	Trash state.TrashSelection
}

// ConfirmTrashSelection asks before moving the selection to Trash; in
// Trash it does nothing.
func (m *AppModel) ConfirmTrashSelection() {
	b := m.bulkSelection()
	if b.inTrash || len(b.trashable) == 0 || !m.writesAllowed() {
		return
	}
	m.BulkDialog.Set(&BulkDialog{Kind: BulkTrash, Items: b.trashable, Skipped: len(b.all) - len(b.trashable)})
}

// ConfirmDeleteSelection asks before deleting the selected items in Trash
// for good.
func (m *AppModel) ConfirmDeleteSelection() {
	b := m.bulkSelection()
	if len(b.deletable) == 0 || !m.writesAllowed() {
		return
	}
	want := map[string]bool{}
	for _, c := range b.deletable {
		want[c.ID] = true
	}
	sel := m.Core.TrashSelection()
	sel.ReadOnly = 0
	var confirmed []state.TrashItem
	for _, it := range sel.Items {
		if want[it.ID] {
			confirmed = append(confirmed, it)
		}
	}
	sel.Items = confirmed
	m.BulkDialog.Set(&BulkDialog{Kind: BulkDelete, Items: b.deletable, Skipped: len(b.all) - len(b.deletable), Trash: sel})
}

// ChooseFolderForSelection opens the folder picker for the selection.
func (m *AppModel) ChooseFolderForSelection() {
	b := m.bulkSelection()
	if len(b.movable) == 0 || !m.writesAllowed() {
		return
	}
	m.BulkFolder.Set("")
	m.BulkDialog.Set(&BulkDialog{Kind: BulkMove, Items: b.movable, Skipped: len(b.all) - len(b.movable)})
}

// ConfirmBulkDialog runs the action the open dialog confirms.
func (m *AppModel) ConfirmBulkDialog() {
	d := m.BulkDialog.Get()
	m.BulkDialog.Set(nil)
	if d == nil {
		return
	}
	switch d.Kind {
	case BulkTrash:
		m.runBulk(d.Items, bulkTrashed, func(ctx context.Context, c *state.Cipher) error { return m.Core.SoftDeleteCipher(ctx, c.ID) })
	case BulkDelete:
		m.deleteSelection(d.Trash)
	case BulkMove:
		m.moveSelection(d.Items, m.BulkFolder.Get())
	}
}

// RestoreSelection brings the selected items back from Trash.
func (m *AppModel) RestoreSelection() {
	if b := m.bulkSelection(); len(b.restorable) > 0 && m.writesAllowed() {
		m.runBulk(b.restorable, bulkRestored, func(ctx context.Context, c *state.Cipher) error { return m.Core.RestoreCipher(ctx, c.ID) })
	}
}

// ArchiveSelection moves the selected items to the Archive, or back with
// archive false. When any of them is protected by a master password
// reprompt, the password is asked once, for the whole action.
func (m *AppModel) ArchiveSelection(cx *core.Scope, archive bool) {
	b := m.bulkSelection()
	items, action, kind := b.archivable, RepromptArchiveItem, bulkArchived
	if !archive {
		items, action, kind = b.unarchivable, RepromptUnarchiveItem, bulkUnarchived
	}
	if len(items) == 0 || !m.writesAllowed() {
		return
	}
	run := func() {
		m.runBulk(items, kind, func(ctx context.Context, c *state.Cipher) error {
			if archive {
				return m.Core.ArchiveCipher(ctx, c.ID)
			}
			return m.Core.UnarchiveCipher(ctx, c.ID)
		})
	}
	for _, c := range items {
		if c.Reprompt == 1 {
			m.GateReprompt(cx, c, action, run)
			return
		}
	}
	run()
}

// bulkOutcome is what an action did, for its one result message, which
// the UI thread words.
type bulkOutcome struct {
	done   int
	failed []bulkFailure
	// kept counts items Empty Trash kept as they changed meanwhile.
	kept int
	// err stopped the action, a move perhaps partway.
	err   error
	local bool
}

type bulkFailure struct {
	name string
	err  error
}

// stopsBulk reports a failure that every further item would meet too.
func stopsBulk(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, state.ErrLocked) || errors.Is(err, api.ErrNetworkOffline) ||
		errors.Is(err, state.ErrSignInRequired) || errors.Is(err, api.ErrUnauthorized) || errors.Is(err, state.ErrArchiveUnsupported)
}

// runBulk applies do to each item in turn, in the session, and reports
// once. A lost session or connection stops it. The selection clears.
func (m *AppModel) runBulk(items []*state.Cipher, kind bulkResult, do func(context.Context, *state.Cipher) error) {
	m.dispatch(func(ctx context.Context) bulkOutcome {
		var out bulkOutcome
		for _, c := range items {
			err := do(ctx, c)
			var lc *state.LocalCopyError
			switch {
			case err == nil:
				out.done++
			case errors.As(err, &lc):
				out.done++
				out.local = true
			default:
				out.failed = append(out.failed, bulkFailure{c.Name, err})
				if stopsBulk(ctx, err) {
					return out
				}
			}
		}
		return out
	}, kind)
}

// deleteSelection deletes the confirmed items in Trash for good through
// Empty Trash, which keeps each that is no longer in Trash at the revision
// the user saw.
func (m *AppModel) deleteSelection(sel state.TrashSelection) {
	m.dispatch(func(ctx context.Context) bulkOutcome {
		res, err := m.Core.EmptyTrash(ctx, sel)
		return bulkOutcome{done: res.Deleted, kept: res.Skipped, err: err}
	}, bulkDeleted)
}

// moveSelection puts the items in folderID, "" for No Folder, leaving out
// those already there.
func (m *AppModel) moveSelection(items []*state.Cipher, folderID string) {
	var dest *string
	if folderID != "" {
		dest = &folderID
	}
	var ids []string
	for _, c := range items {
		if !inFolder(c, folderID) {
			ids = append(ids, c.ID)
		}
	}
	m.dispatch(func(ctx context.Context) bulkOutcome {
		if len(ids) == 0 {
			return bulkOutcome{}
		}
		if err := m.Core.MoveCiphers(ctx, ids, dest); err != nil {
			return bulkOutcome{err: err}
		}
		return bulkOutcome{done: len(ids)}
	}, bulkMoved)
}

func inFolder(c *state.Cipher, folderID string) bool {
	if c.FolderID == nil || *c.FolderID == "" {
		return folderID == ""
	}
	return *c.FolderID == folderID
}

// A drag from the list carries a folderDrag: the movable items it moves,
// which are the selection when the dragged row is in it and that row alone
// otherwise, and the dragged row's summary for the preview. Dropping it on
// a sidebar folder runs the same move as the folder picker, without the
// picker; the picker stays the route for those who cannot drag.
type folderDrag struct {
	ids   []string
	first state.CipherSummary
}

// folderDropState is the sidebar folder a drag is over, "" for No Folder
// while active.
type folderDropState struct {
	active   bool
	folderID string
}

// itemDragData samples what dragging the row id carries, or nil when the
// drag moves nothing: while editing, offline or otherwise unwritable, and
// for items in Trash, which folder placement does not apply to.
func (m *AppModel) itemDragData(id string, first state.CipherSummary) any {
	if m.EditMode.Get() || !m.writesAllowed() {
		return nil
	}
	ids := []string{id}
	if m.ListSelection.Has(id) {
		ids = m.SelectedIDs()
	}
	d := folderDrag{first: first}
	for _, cid := range ids {
		c, err := m.Core.GetCipher(cid)
		if err == nil && c.DeletedDate == nil {
			d.ids = append(d.ids, cid)
		}
	}
	if len(d.ids) == 0 {
		return nil
	}
	return d
}

// acceptsFolderDrop reports whether dropping data on folderID, "" for No
// Folder, would move at least one carried item: writes are allowed, the
// folder still exists, and not everything carried is already there.
func (m *AppModel) acceptsFolderDrop(data any, folderID string) bool {
	d, ok := data.(folderDrag)
	if !ok || len(d.ids) == 0 || !m.writesAllowed() {
		return false
	}
	if folderID != "" && !m.hasFolder(folderID) {
		return false
	}
	for _, id := range d.ids {
		if c, err := m.Core.GetCipher(id); err == nil && !inFolder(c, folderID) {
			return true
		}
	}
	return false
}

func (m *AppModel) hasFolder(id string) bool {
	for _, f := range m.Folders.Get() {
		if f.ID == id {
			return true
		}
	}
	return false
}

// dropOnFolder moves the carried items to folderID, rechecked at the drop.
func (m *AppModel) dropOnFolder(data any, folderID string) {
	d, ok := data.(folderDrag)
	if !ok || !m.acceptsFolderDrop(d, folderID) {
		return
	}
	var items []*state.Cipher
	for _, id := range d.ids {
		if c, err := m.Core.GetCipher(id); err == nil && c.DeletedDate == nil {
			items = append(items, c)
		}
	}
	m.moveSelection(items, folderID)
}

// CancelItemDragNow cancels a drag of list items in flight, for Escape:
// the listbox holds focus, so Escape does not reach the drag's own cancel,
// and unmounting the sources ends the drag without dropping. The sources
// restore themselves when the drag ends.
func (m *AppModel) CancelItemDragNow() {
	if m.DraggingItems.Get() {
		m.CancelItemDrag.Set(true)
	}
}

// folderDropTarget makes view a drop target for list-item drags on
// folderID, "" for No Folder, lighting the row while a drag is over it.
func folderDropTarget(m *AppModel, folderID string, view core.View) core.Node {
	return dragdrop.Target{
		View:   view,
		Accept: func(data any) bool { return m.acceptsFolderDrop(data, folderID) },
		OnEnter: func(dragdrop.Event) {
			m.FolderDrop.Set(folderDropState{active: true, folderID: folderID})
		},
		OnLeave: func(dragdrop.Event) {
			if m.FolderDrop.Get() == (folderDropState{active: true, folderID: folderID}) {
				m.FolderDrop.Set(folderDropState{})
			}
		},
		OnDrop: func(e dragdrop.Event) { m.dropOnFolder(e.Data, folderID) },
	}
}

// folderDropHighlighted reports whether a drag is over folderID.
func (m *AppModel) folderDropHighlighted(folderID string) bool {
	d := m.FolderDrop.Get()
	return d.active && d.folderID == folderID
}

// folderDropStyle rings a folder row a drag is over.
func (m *AppModel) folderDropStyle(folderID string) core.Style {
	if m.folderDropHighlighted(folderID) {
		return core.Style{Shadows: []core.BoxShadow{core.Ring(2, m.Scope.Palette().Selection)}}
	}
	return core.Style{}
}

// dragPreview is the pill that follows the pointer: the dragged item's
// emblem and name, or the count when the selection travels together.
func (m *AppModel) dragPreview(data any) core.Node {
	d, ok := data.(folderDrag)
	if !ok || len(d.ids) == 0 {
		return core.View{}
	}
	label := d.first.Name
	if len(d.ids) > 1 {
		label = locales.ItemsSelected(m.Scope, len(d.ids))
	}
	return core.View{
		TestID: "vault-drag-preview",
		Class:  "flex-row items-center gap-2 pl-1.5 pr-3 py-1.5 rounded-[10px] bg-gv-card border border-gv-line",
		Style: core.Style{Shadows: []core.BoxShadow{
			ui.Shadow(0, 8, 20, 0, core.RGBA(0x000000, 0.20)),
			core.Ring(0.5, core.RGBA(0x000000, 0.10)),
		}},
		Children: []core.Node{
			siteEmblem(m, d.first.URIs, d.first.Name, d.first.Type, d.first.Subtitle, 22),
			core.Text{MaxLines: 1, Class: "text-[12.5px] font-medium text-gv-fg", Content: label},
		},
	}
}

// A drop on a sidebar collection puts the carried items in it: an item
// of the collection's organization joins it, a personal item is shared
// into the organization there, and an item of another organization
// cannot move. collectionDropState is the collection a drag is over.
type collectionDropState struct {
	active       bool
	collectionID string
}

func (m *AppModel) collectionByID(id string) (state.Collection, bool) {
	for _, col := range m.Collections.Get() {
		if col.ID == id {
			return col, true
		}
	}
	return state.Collection{}, false
}

// acceptsCollectionItem reports whether dropping c on the collection
// would change it: it is personal, or of the collection's organization
// without already being in the collection.
func (m *AppModel) acceptsCollectionItem(c *state.Cipher, col state.Collection) bool {
	if c.DeletedDate != nil {
		return false
	}
	if c.OrganizationID == nil || *c.OrganizationID == "" {
		return true
	}
	return *c.OrganizationID == col.OrganizationID && !slices.Contains(c.CollectionIDs, col.ID)
}

// collectionDropTarget makes view a drop target for list-item drags on a
// collection, lighting the row while a drag is over it.
func collectionDropTarget(m *AppModel, collectionID string, view core.View) core.Node {
	return dragdrop.Target{
		View: view,
		Accept: func(data any) bool {
			d, ok := data.(folderDrag)
			if !ok || len(d.ids) == 0 || !m.writesAllowed() {
				return false
			}
			col, found := m.collectionByID(collectionID)
			if !found {
				return false
			}
			for _, id := range d.ids {
				if c, err := m.Core.GetCipher(id); err == nil && m.acceptsCollectionItem(c, col) {
					return true
				}
			}
			return false
		},
		OnEnter: func(dragdrop.Event) {
			m.CollectionDrop.Set(collectionDropState{active: true, collectionID: collectionID})
		},
		OnLeave: func(dragdrop.Event) {
			if m.CollectionDrop.Get() == (collectionDropState{active: true, collectionID: collectionID}) {
				m.CollectionDrop.Set(collectionDropState{})
			}
		},
		OnDrop: func(e dragdrop.Event) { m.dropOnCollection(e.Data, collectionID) },
	}
}

// dropOnCollection puts the carried items that belong in the collection
// into it, each through the same per-item call the editor's collections
// use; the rest stay as they are.
func (m *AppModel) dropOnCollection(data any, collectionID string) {
	d, ok := data.(folderDrag)
	if !ok || !m.writesAllowed() {
		return
	}
	col, found := m.collectionByID(collectionID)
	if !found {
		return
	}
	var items []*state.Cipher
	for _, id := range d.ids {
		if c, err := m.Core.GetCipher(id); err == nil && m.acceptsCollectionItem(c, col) {
			items = append(items, c)
		}
	}
	if len(items) == 0 {
		return
	}
	m.addItemsToCollection(items, collectionID)
}

// addItemsToCollection puts each item in the collection through the
// per-item call the editor's collections use, with one result message.
func (m *AppModel) addItemsToCollection(items []*state.Cipher, collectionID string) {
	if len(items) == 0 || !m.writesAllowed() {
		return
	}
	m.runBulk(items, bulkCollectionMoved, func(ctx context.Context, c *state.Cipher) error {
		_, err := m.Core.AddCipherToCollection(ctx, c.ID, collectionID)
		return err
	})
}

// assignToCollectionMenu is the "Assign to Collection" submenu of the item
// and selection context menus: one checked entry per collection the
// account has. With one item, choosing a collection adds the item to it —
// sharing a personal item into its organization — or removes it from a
// collection it is in, except its last one, which stays. With several
// items, choosing a collection adds every selected item that belongs
// there and skips the rest. An account without collections gets no
// submenu.
func (m *AppModel) assignToCollectionMenu(cx *core.Scope, items []*state.Cipher) (desktop.MenuItem, bool) {
	cols := m.Collections.Get()
	if len(cols) == 0 || len(items) == 0 {
		return desktop.MenuItem{}, false
	}
	off := !m.writesAllowed()
	orgs := map[string]bool{}
	for _, col := range cols {
		orgs[col.OrganizationID] = true
	}
	label := func(col state.Collection) string {
		if len(orgs) > 1 {
			if name := m.OrganizationName(&col.OrganizationID); name != "" {
				return name + " · " + col.Name
			}
		}
		return col.Name
	}
	var sub []desktop.MenuItem
	if len(items) == 1 {
		c := items[0]
		for _, col := range cols {
			colID := col.ID
			member := slices.Contains(c.CollectionIDs, colID)
			entry := desktop.MenuItem{Label: label(col), Checkable: true, Checked: member}
			switch {
			case off || m.CipherReadOnly(c):
				entry.Disabled = true
			case member && len(c.CollectionIDs) <= 1:
				entry.Disabled = true // an item keeps at least one collection
			case !member && c.OrganizationID != nil && *c.OrganizationID != "" && *c.OrganizationID != col.OrganizationID:
				entry.Disabled = true // another organization's collection
			}
			if !entry.Disabled {
				entry.OnSelect = func() { m.changeCipherCollection(c, colID, !member) }
			}
			sub = append(sub, entry)
		}
	} else {
		for _, col := range cols {
			colID := col.ID
			var targets []*state.Cipher
			applicable, members := 0, 0
			for _, c := range items {
				if c.DeletedDate != nil || m.CipherReadOnly(c) {
					continue
				}
				if c.OrganizationID == nil || *c.OrganizationID == "" || *c.OrganizationID == col.OrganizationID {
					applicable++
					if slices.Contains(c.CollectionIDs, colID) {
						members++
					} else {
						targets = append(targets, c)
					}
				}
			}
			toAdd := targets
			sub = append(sub, desktop.MenuItem{
				Label: label(col), Checkable: true,
				Checked:  applicable > 0 && members == applicable,
				Disabled: off || len(toAdd) == 0,
				OnSelect: func() { m.addItemsToCollection(toAdd, colID) },
			})
		}
	}
	return desktop.MenuItem{Label: locales.AssignToCollectionMenu(cx), Items: sub}, true
}

// changeCipherCollection adds c to a collection, or removes it from one,
// keeping the item open and its detail in step, as ToggleFavorite does.
func (m *AppModel) changeCipherCollection(c *state.Cipher, collectionID string, add bool) {
	if c == nil || !m.writesAllowed() || m.CipherReadOnly(c) || c.DeletedDate != nil {
		return
	}
	id := c.ID
	var remaining []string
	if !add {
		for _, colID := range c.CollectionIDs {
			if colID != collectionID {
				remaining = append(remaining, colID)
			}
		}
		if len(remaining) == 0 {
			return
		}
	}
	gen := m.LockGeneration()
	go func() {
		var saved *state.Cipher
		var err error
		if add {
			saved, err = m.Core.AddCipherToCollection(context.Background(), id, collectionID)
		} else {
			saved, err = m.Core.SetCipherCollections(context.Background(), id, remaining)
		}
		m.Scope.Post(func() {
			if !m.StillUnlocked(gen) {
				return
			}
			var lc *state.LocalCopyError
			switch {
			case errors.As(err, &lc):
				m.applyCipherUpdate(saved)
				m.ShowLocalCopyWarning(locales.BulkMovedCount(m.Scope, 1))
			case err != nil:
				m.ShowToast(ui.ToastError, locales.UpdateFailed(m.Scope), m.errorText(err))
			default:
				m.applyCipherUpdate(saved)
				m.ShowToast(ui.ToastSuccess, locales.BulkMovedCount(m.Scope, 1), "")
			}
		})
	}()
}

// collectionDropHighlighted reports whether a drag is over collectionID.
func (m *AppModel) collectionDropHighlighted(collectionID string) bool {
	d := m.CollectionDrop.Get()
	return d.active && d.collectionID == collectionID
}

// collectionDropStyle rings a collection row a drag is over.
func (m *AppModel) collectionDropStyle(collectionID string) core.Style {
	if m.collectionDropHighlighted(collectionID) {
		return core.Style{Shadows: []core.BoxShadow{core.Ring(2, m.Scope.Palette().Selection)}}
	}
	return core.Style{}
}

// bulkResult names what an action did, for its result message.
type bulkResult int

const (
	bulkTrashed bulkResult = iota
	bulkRestored
	bulkArchived
	bulkUnarchived
	bulkDeleted
	bulkMoved
	bulkCollectionMoved
)

// dispatch runs work in the session, then clears the selection, refreshes
// the vault and shows one result.
func (m *AppModel) dispatch(work func(context.Context) bulkOutcome, kind bulkResult) {
	ctx, cancel, err := m.Core.SessionContext(context.Background())
	if err != nil {
		return
	}
	gen := m.LockGeneration()
	m.BulkBusy.Set(true)
	go func() {
		defer cancel()
		out := work(ctx)
		m.Scope.Post(func() {
			m.BulkBusy.Set(false)
			if !m.StillUnlocked(gen) {
				return
			}
			m.ClearSelection()
			m.RefreshVaultData()
			m.showBulkResult(kind, out)
		})
	}()
}

func (m *AppModel) showBulkResult(kind bulkResult, out bulkOutcome) {
	cx := m.Scope
	done := ""
	switch kind {
	case bulkTrashed:
		done = locales.BulkTrashedCount(cx, out.done)
	case bulkRestored:
		done = locales.BulkRestoredCount(cx, out.done)
	case bulkArchived:
		done = locales.BulkArchivedCount(cx, out.done)
	case bulkUnarchived:
		done = locales.BulkUnarchivedCount(cx, out.done)
	case bulkDeleted:
		done = locales.BulkDeletedCount(cx, out.done)
	case bulkMoved, bulkCollectionMoved:
		done = locales.BulkMovedCount(cx, out.done)
	}
	var notDone []string
	for _, f := range out.failed {
		notDone = append(notDone, locales.BulkItemFailed(cx, f.name, m.errorText(f.err)))
	}
	if out.kept > 0 {
		notDone = append(notDone, locales.BulkDeleteKept(cx, out.kept))
	}
	switch {
	case out.err != nil && kind == bulkMoved:
		m.ShowToast(ui.ToastError, locales.BulkMoveStopped(cx), locales.BulkMoveMaybePartial(cx, m.errorText(out.err)))
	case out.err != nil:
		m.ShowToast(ui.ToastError, done, m.errorText(out.err))
	case len(notDone) > 0:
		m.ShowToast(ui.ToastError, done, locales.BulkNotDone(cx, len(notDone), strings.Join(notDone, "; ")))
	case out.local:
		m.ShowLocalCopyWarning(done)
	default:
		m.ShowToast(ui.ToastSuccess, done, "")
	}
}

// selectionMenu is the context menu of a selection of several items.
func selectionMenu(cx *core.Scope, m *AppModel, at core.Point) {
	b := m.bulkSelection()
	off := !m.writesAllowed()
	var items []desktop.MenuItem
	if b.inTrash {
		items = append(items,
			desktop.MenuItem{Label: locales.Restore(cx), Disabled: off || len(b.restorable) == 0, OnSelect: m.RestoreSelection},
			desktop.MenuItem{Label: locales.DeletePermanentlyMenu(cx), Disabled: off || len(b.deletable) == 0, OnSelect: m.ConfirmDeleteSelection},
		)
	} else {
		items = append(items,
			desktop.MenuItem{Label: locales.MoveToFolderMenu(cx), Disabled: off || len(b.movable) == 0, OnSelect: m.ChooseFolderForSelection},
			desktop.MenuItem{Label: locales.ArchiveAction(cx), Disabled: off || len(b.archivable) == 0, OnSelect: func() { m.ArchiveSelection(cx, true) }},
			desktop.MenuItem{Label: locales.UnarchiveAction(cx), Disabled: off || len(b.unarchivable) == 0, OnSelect: func() { m.ArchiveSelection(cx, false) }},
		)
		if sub, ok := m.assignToCollectionMenu(cx, b.all); ok {
			items = append(items, sub)
		}
		items = append(items,
			desktop.MenuItem{Separator: true},
			desktop.MenuItem{Label: locales.MoveToTrashMenu(cx), Disabled: off || len(b.trashable) == 0, OnSelect: m.ConfirmTrashSelection},
		)
	}
	desktop.PopupMenu(cx, items, at, nil)
}

// SelectionPaneView replaces the detail with the count of selected items
// and what can be done to them: one column of equal buttons, the
// destructive action last.
func SelectionPaneView(cx *core.Scope, m *AppModel) core.Node {
	return core.Dynamic(func(cx *core.Scope) core.Node {
		b := m.bulkSelection()
		off := func() bool { return !m.writesAllowed() }
		button := func(testID, text string, icon func() *core.SVG, variant ui.ButtonVariant, n int, press func()) core.Node {
			return ui.Button{
				TestID: testID, Text: text, Icon: icon, Variant: variant,
				Style:    core.Style{Width: core.Pt(220)},
				Disabled: func() bool { return off() || n == 0 },
				OnPress:  press,
			}
		}
		var actions []core.Node
		if b.inTrash {
			actions = []core.Node{
				button("selection-restore", locales.Restore(cx), lucide.Undo2, ui.ButtonSecondary, len(b.restorable), m.RestoreSelection),
				button("selection-delete", locales.DeletePermanentlyMenu(cx), lucide.Trash, ui.ButtonDanger, len(b.deletable), m.ConfirmDeleteSelection),
			}
		} else {
			actions = []core.Node{
				button("selection-move", locales.MoveToFolderMenu(cx), lucide.FolderInput, ui.ButtonSecondary, len(b.movable), m.ChooseFolderForSelection),
			}
			if len(b.unarchivable) > 0 {
				actions = append(actions, button("selection-unarchive", locales.UnarchiveAction(cx), lucide.ArchiveRestore, ui.ButtonSecondary, len(b.unarchivable), func() { m.ArchiveSelection(cx, false) }))
			}
			if len(b.unarchivable) < len(b.all) {
				actions = append(actions, button("selection-archive", locales.ArchiveAction(cx), lucide.Archive, ui.ButtonSecondary, len(b.archivable), func() { m.ArchiveSelection(cx, true) }))
			}
			actions = append(actions, button("selection-trash", locales.MoveToTrashMenu(cx), lucide.Trash, ui.ButtonSecondary, len(b.trashable), m.ConfirmTrashSelection))
		}
		return core.View{
			TestID: "selection-pane",
			Class:  "flex-1 items-center justify-center p-8 gap-4",
			Children: []core.Node{
				core.View{
					Class:    "w-[56px] h-[56px] rounded-[14px] items-center justify-center bg-gv-accent-soft",
					Children: []core.Node{icon(lucide.ListChecks(), 26, "text-gv-accent")},
				},
				core.Text{TestID: "selection-count", Class: "text-[17px] font-semibold text-gv-fg", Content: locales.ItemsSelected(cx, len(b.all))},
				core.View{Class: "items-center gap-2 pt-1", Children: actions},
				core.Show{
					When: func() bool { return m.SyncState.Get() == SyncOffline },
					Then: func(cx *core.Scope) core.Node {
						return core.Text{Class: "text-[12px] text-gv-fg3", Content: locales.SelectionOffline(cx)}
					},
				},
			},
		}
	})
}

// bulkDialog confirms moving the selection to Trash or deleting it for
// good, or chooses the folder to move it to. Like the other dialogs it is
// always mounted and opens while BulkDialog is set.
func bulkDialog(cx *core.Scope, m *AppModel) core.Node {
	text := func(kind BulkKind, pick func(n int) string) string {
		if d := m.BulkDialog.Get(); d != nil && d.Kind == kind {
			return pick(len(d.Items))
		}
		return ""
	}
	return ui.Dialog{
		TestID: "bulk-dialog",
		Open:   func() bool { return m.BulkDialog.Get() != nil },
		OnOpenChange: func(open bool, _ base.Reason) {
			if !open {
				m.BulkDialog.Set(nil)
			}
		},
		// Return confirms, except a permanent deletion, which only its
		// named button does.
		OnConfirm: func() {
			if d := m.BulkDialog.Get(); d != nil && d.Kind == BulkDelete {
				m.BulkDialog.Set(nil)
				return
			}
			m.ConfirmBulkDialog()
		},
		TitleFunc: func() string {
			return text(BulkTrash, func(n int) string { return locales.BulkTrashTitle(cx, n) }) +
				text(BulkDelete, func(n int) string { return locales.BulkDeleteTitle(cx, n) }) +
				text(BulkMove, func(n int) string { return locales.BulkMoveTitle(cx, n) })
		},
		DescriptionFunc: func() string {
			return text(BulkTrash, func(int) string { return locales.BulkTrashMessage(cx) }) +
				text(BulkDelete, func(int) string { return locales.BulkDeleteMessage(cx) })
		},
		Children: []core.Node{core.Dynamic(func(cx *core.Scope) core.Node {
			d := m.BulkDialog.Get()
			if d == nil {
				return nil
			}
			var body []core.Node
			if d.Kind == BulkMove {
				opts := []ui.Option[string]{{Value: "", Label: locales.NoFolder(cx)}}
				for _, f := range m.Folders.Get() {
					opts = append(opts, ui.Option[string]{Value: f.ID, Label: f.Name})
				}
				body = append(body, ui.Select[string]{
					TestID:   "bulk-folder",
					Label:    locales.Folder(cx),
					Style:    core.Style{Width: core.Pct(100)},
					Options:  opts,
					Value:    m.BulkFolder.Get,
					OnChange: m.BulkFolder.Set,
				}, core.Dynamic(func(cx *core.Scope) core.Node {
					already := 0
					for _, c := range d.Items {
						if inFolder(c, m.BulkFolder.Get()) {
							already++
						}
					}
					if already == 0 {
						return nil
					}
					return core.Text{TestID: "bulk-unchanged", Class: "text-[12px] text-gv-fg2", Content: locales.BulkAlreadyInFolder(cx, already)}
				}))
			}
			if d.Skipped > 0 {
				body = append(body, core.Text{TestID: "bulk-skipped", Class: "text-[12px] text-gv-fg2", Content: locales.BulkSkipped(cx, d.Skipped)})
			}
			return core.View{Class: "gap-2", Children: body}
		})},
		Footer: []core.Node{
			ui.Button{TestID: "bulk-cancel", Text: locales.Cancel(cx), Variant: ui.ButtonSecondary, OnPress: func() { m.BulkDialog.Set(nil) }},
			core.Dynamic(func(cx *core.Scope) core.Node {
				d := m.BulkDialog.Get()
				confirm, variant := locales.Move(cx), ui.ButtonPrimary
				switch {
				case d == nil:
				case d.Kind == BulkTrash:
					confirm = locales.MoveToTrash(cx)
				case d.Kind == BulkDelete:
					confirm, variant = locales.DeletePermanently(cx), ui.ButtonDanger
				}
				return ui.Button{TestID: "bulk-confirm", Text: confirm, Variant: variant, OnPress: m.ConfirmBulkDialog}
			}),
		},
	}
}
