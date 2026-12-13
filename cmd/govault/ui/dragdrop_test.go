package ui

import (
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// dragSetup adds a Personal folder beside the mock's Work and places the
// given items: placements maps a cipher ID to its folder ID.
func dragSetup(t *testing.T, app *nsgotest.App, m *AppModel, svc *mockVaultService, placements map[string]string) {
	t.Helper()
	svc.mu.Lock()
	svc.folders = append(svc.folders, state.Folder{ID: "f-personal", Name: "Personal"})
	for id, folderID := range placements {
		f := folderID
		svc.ciphers[id].FolderID = &f
	}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.WaitFor("id:sidebar-folder >> text:Personal", 2*time.Second)
}

func cipherFolder(svc *mockVaultService, id string) string {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	c := svc.ciphers[id]
	if c == nil || c.FolderID == nil {
		return ""
	}
	return *c.FolderID
}

func folderRowSel(name string) string { return "id:sidebar-folder >> text:" + name }

// Dragging a selected row to a folder moves the whole selection, here
// leaving the item already there in place.
func TestDragSelectionToFolder(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, map[string]string{"c-charlie": "f-work"})

	app.Press(row("Alpha"))
	app.PressWith(row("Charlie"), core.Modifiers{Platform: true})
	app.DragTo(row("Charlie"), folderRowSel("Work"))

	app.WaitUntil(2*time.Second, func() bool { return cipherFolder(svc, "c-alpha") == "f-work" })
	if got := cipherFolder(svc, "c-charlie"); got != "f-work" {
		t.Fatalf("Charlie folder = %q, want f-work", got)
	}
	app.WaitUntil(2*time.Second, func() bool { return m.ListSelection.Len() == 0 })
	app.WaitFor("text:1 item moved", 2*time.Second)
}

// Dragging a row outside the selection moves that row alone, and No Folder
// is a drop target like any folder.
func TestDragUnselectedItemToNoFolder(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, map[string]string{"c-alpha": "f-personal", "c-charlie": "f-work"})

	app.Press(row("Alpha"))
	app.DragTo(row("Charlie"), "id:sidebar-no-folder")

	app.WaitUntil(2*time.Second, func() bool { return cipherFolder(svc, "c-charlie") == "" && svc.ciphers["c-charlie"].FolderID == nil })
	if got := cipherFolder(svc, "c-alpha"); got != "f-personal" {
		t.Fatalf("Alpha folder = %q, want f-personal untouched", got)
	}
	app.WaitUntil(2*time.Second, func() bool { return m.ListSelection.Len() == 0 })
}

// Over an accepting folder the row lights and the preview follows; Escape
// cancels the drag without moving anything or clearing the highlight.
func TestDragHighlightPreviewAndEscape(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, map[string]string{"c-charlie": "f-work"})
	app.Press(row("Bravo")) // a selection the cancelled drag must not disturb via Esc
	app.PressWith(row("Alpha"), core.Modifiers{Platform: true})

	// Page-space centers, walking the frame origins up the tree.
	pageOrigin := func(v *nsgotest.View) (core.Points, core.Points) {
		x, y := v.Frame.Origin.X, v.Frame.Origin.Y
		for p := v.Parent; p != nil; p = p.Parent {
			x += p.Frame.Origin.X - p.Offset.X
			y += p.Frame.Origin.Y - p.Offset.Y
		}
		return x, y
	}
	src := app.Find(row("Alpha"))
	dst := app.Find(folderRowSel("Work"))
	sx, sy := pageOrigin(src)
	dx, dy := pageOrigin(dst)
	finger := app.Touch(row("Alpha"), core.Point{X: src.Frame.Size.Width / 2, Y: src.Frame.Size.Height / 2})
	finger.Move(core.Point{
		X: dx + dst.Frame.Size.Width/2 - sx,
		Y: dy + dst.Frame.Size.Height/2 - sy,
	})
	if !app.Exists("id:vault-drag-preview") {
		t.Fatal("drag shows no preview")
	}
	if got := m.FolderDrop.Get(); got != (folderDropState{active: true, folderID: "f-work"}) {
		t.Fatalf("drop highlight = %+v, want Work active", got)
	}
	if !m.DraggingItems.Get() {
		t.Fatal("drag in flight not marked")
	}

	app.Key("escape")
	finger.Lift()
	if got := cipherFolder(svc, "c-alpha"); got != "" {
		t.Fatalf("Alpha folder = %q after Escape, want untouched", got)
	}
	if m.FolderDrop.Get().active {
		t.Fatal("drop highlight survived the cancelled drag")
	}
	if m.DraggingItems.Get() {
		t.Fatal("dragging flag survived the cancelled drag")
	}
	if got := selected(m); len(got) != 2 {
		t.Fatalf("selection after Escape = %v, want both items kept", got)
	}
}

// A movement below the drag threshold is an ordinary press, and dropping
// on the folder the items are already in moves nothing.
func TestDragShortPressAndAlreadyInFolder(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, map[string]string{"c-alpha": "f-work"})

	app.Drag(row("Alpha"), core.Point{X: 2})
	app.WaitUntil(2*time.Second, func() bool { return m.SelectedID.Get() == "c-alpha" })

	app.DragTo(row("Alpha"), folderRowSel("Work"))
	if got := selected(m); len(got) != 1 || got[0] != "c-alpha" {
		t.Fatalf("selection after a no-op drop = %v, want Alpha kept", got)
	}
	if got := cipherFolder(svc, "c-alpha"); got != "f-work" {
		t.Fatalf("Alpha folder = %q", got)
	}
}

// In Trash a drag moves nothing, as folder placement does not apply there.
func TestDragFromTrashDoesNotMove(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, nil)

	now := time.Now()
	svc.mu.Lock()
	svc.ciphers["c-alpha"].DeletedDate = &now
	svc.mu.Unlock()
	app.Post(func() {
		m.RefreshVaultData()
		m.SetSidebarFilter(state.SearchFilter{Category: state.FilterTrash})
	})
	app.WaitFor(row("Alpha"), 2*time.Second)

	app.DragTo(row("Alpha"), folderRowSel("Work"))
	if got := cipherFolder(svc, "c-alpha"); got != "" {
		t.Fatalf("trashed Alpha folder = %q, want untouched", got)
	}
}

// Offline the selection can be inspected, not dragged onto a folder.
func TestDragOfflineDoesNotMove(t *testing.T) {
	app, m, svc := selectionApp(t)
	dragSetup(t, app, m, svc, nil)
	app.Post(func() { m.SyncState.Set(SyncOffline) })

	app.DragTo(row("Alpha"), folderRowSel("Work"))
	if got := cipherFolder(svc, "c-alpha"); got != "" {
		t.Fatalf("offline Alpha folder = %q, want untouched", got)
	}
}
