package ui

import (
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// collectionSetup gives the mock vault one organization with two
// collections, as a synced account would.
func collectionSetup(t *testing.T, app *nsgotest.App, m *AppModel, svc *mockVaultService) {
	t.Helper()
	svc.mu.Lock()
	svc.organizations = []state.Organization{{ID: "org-1", Name: "Acme", Type: 2, Enabled: true}}
	svc.collections = []state.Collection{
		{ID: "col-eng", OrganizationID: "org-1", Name: "Engineering"},
		{ID: "col-sec", OrganizationID: "org-1", Name: "Secrets"},
	}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.WaitFor("id:sidebar-collection >> text:Engineering", 2*time.Second)
}

func cipherOrgCollections(svc *mockVaultService, id string) (string, []string) {
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	c := svc.ciphers[id]
	if c == nil {
		return "", nil
	}
	org := ""
	if c.OrganizationID != nil {
		org = *c.OrganizationID
	}
	return org, append([]string(nil), c.CollectionIDs...)
}

func collectionRowSel(name string) string { return "id:sidebar-collection >> text:" + name }

// Dragging a personal item onto a collection shares it into the
// organization there.
func TestDragPersonalItemToCollection(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press(row("Alpha"))
	app.DragTo(row("Alpha"), collectionRowSel("Engineering"))

	app.WaitUntil(2*time.Second, func() bool {
		org, cols := cipherOrgCollections(svc, "c-alpha")
		return org == "org-1" && slices.Equal(cols, []string{"col-eng"})
	})
	app.WaitUntil(2*time.Second, func() bool { return m.ListSelection.Len() == 0 })
	app.WaitFor("text:1 item moved", 2*time.Second)
}

// An organization item gains collections by dragging, joining twice is a
// no-op, and an item of another organization does not move.
func TestDragOrgItemBetweenCollections(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	app.DragTo(row("Charlie"), collectionRowSel("Secrets"))
	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return len(cols) == 2
	})

	// Already there: nothing changes and the selection stays.
	app.Press(row("Charlie"))
	app.DragTo(row("Charlie"), collectionRowSel("Secrets"))
	if _, cols := cipherOrgCollections(svc, "c-charlie"); len(cols) != 2 {
		t.Fatalf("collections after a repeat drag = %v", cols)
	}
	if got := selected(m); !slices.Equal(got, []string{"c-charlie"}) {
		t.Fatalf("selection after a no-op collection drag = %v", got)
	}

	// Another organization's item: the collection does not take it.
	other := "org-other"
	svc.mu.Lock()
	svc.ciphers["c-delta"].OrganizationID = &other
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.Press(row("Delta"))
	app.DragTo(row("Delta"), collectionRowSel("Engineering"))
	org, cols := cipherOrgCollections(svc, "c-delta")
	if org != "org-other" || len(cols) != 0 {
		t.Fatalf("other-org item after the drag: org %q cols %v", org, cols)
	}
	if got := selected(m); !slices.Equal(got, []string{"c-delta"}) {
		t.Fatalf("selection after a rejected collection drag = %v", got)
	}
}

// Handing a personal item to an organization in the editor shares it
// there with the edited fields.
func TestEditorMovesPersonalItemToOrganization(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press(row("Alpha"))
	app.Post(func() { m.StartEditCipher(m.Scope) })
	app.WaitFor("id:editor-owner", 2*time.Second)
	app.Press("id:editor-owner")
	app.Press("role:option Acme")
	app.WaitFor("id:editor-collection >> text:Engineering", 2*time.Second)
	app.Press("id:editor-collection >> text:Engineering")
	app.Post(func() {
		m.MutateDraft(func(d *EditDraft) { d.Name = "Alpha Shared" })
	})
	app.Press("id:editor-save")

	app.WaitUntil(2*time.Second, func() bool {
		org, cols := cipherOrgCollections(svc, "c-alpha")
		return org == "org-1" && slices.Equal(cols, []string{"col-eng"})
	})
	svc.mu.RLock()
	name := svc.ciphers["c-alpha"].Name
	svc.mu.RUnlock()
	if name != "Alpha Shared" {
		t.Fatalf("name after the move = %q, want the editor's edit kept", name)
	}
}

// A new item can be created straight in an organization collection, and
// saving an organization item with no collection checked is refused.
func TestEditorCreatesOrganizationItem(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)

	app.Press("id:toolbar-new-item")
	app.WaitFor("id:editor-owner", 2*time.Second)
	app.Press("id:editor-owner")
	app.Press("role:option Acme")
	app.WaitFor("id:editor-collection >> text:Secrets", 2*time.Second)
	app.Type("id:editor-name", "New Shared")

	app.Press("id:editor-save")
	app.WaitFor("text:Select at least one collection.", 2*time.Second)

	app.Press("id:editor-collection >> text:Secrets")
	app.Press("id:editor-save")
	app.WaitUntil(2*time.Second, func() bool {
		svc.mu.RLock()
		defer svc.mu.RUnlock()
		for _, c := range svc.ciphers {
			if c.Name == "New Shared" && c.OrganizationID != nil && *c.OrganizationID == "org-1" && slices.Equal(c.CollectionIDs, []string{"col-sec"}) {
				return true
			}
		}
		return false
	})
}

// assignSubmenu returns the "Assign to Collection" submenu of the popup
// menu the test app last showed.
func assignSubmenu(t *testing.T, app *nsgotest.App) []nsgotest.MenuItem {
	t.Helper()
	for _, item := range app.PopupMenu {
		if item.Label == "Assign to Collection" {
			return item.Items
		}
	}
	t.Fatalf("no Assign to Collection submenu in %v", app.PopupMenu)
	return nil
}

func submenuEntry(t *testing.T, items []nsgotest.MenuItem, label string) nsgotest.MenuItem {
	t.Helper()
	for _, item := range items {
		if item.Label == label {
			return item
		}
	}
	t.Fatalf("no %q in %v", label, items)
	return nsgotest.MenuItem{}
}

// The item context menu shares a personal item into a collection without
// closing it; without collections the submenu is absent.
func TestRowMenuAssignsPersonalItemToCollection(t *testing.T) {
	app, m, svc := selectionApp(t)

	app.RightClick(row("Alpha"))
	app.Settle()
	for _, item := range app.PopupMenu {
		if item.Label == "Assign to Collection" {
			t.Fatal("Assign to Collection offered without any collection")
		}
	}
	app.ClosePopup()

	collectionSetup(t, app, m, svc)
	app.RightClick(row("Alpha"))
	app.Settle()
	sub := assignSubmenu(t, app)
	if len(sub) != 2 || sub[0].Label != "Engineering" || sub[1].Label != "Secrets" {
		t.Fatalf("collection submenu = %v", sub)
	}
	for _, entry := range sub {
		if entry.Checked || entry.Disabled || !entry.Checkable {
			t.Fatalf("collection entry = %+v, want checkable, unchecked and enabled", entry)
		}
	}

	app.ChoosePopup("Assign to Collection", "Engineering")
	app.WaitUntil(2*time.Second, func() bool {
		org, cols := cipherOrgCollections(svc, "c-alpha")
		return org == "org-1" && slices.Equal(cols, []string{"col-eng"})
	})
	app.WaitFor("text:1 item moved", 2*time.Second)
	if got := m.SelectedID.Get(); got != "c-alpha" {
		t.Fatalf("selected item after assigning = %q, want the item kept open", got)
	}
}

// The item context menu adds an organization item to collections and
// removes it from them again, never its last one; another
// organization's item cannot enter.
func TestRowMenuTogglesOrganizationItemCollections(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	other := "org-other"
	svc.ciphers["c-delta"].OrganizationID = &other
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	// The only collection is checked and cannot be left.
	app.RightClick(row("Charlie"))
	app.Settle()
	sub := assignSubmenu(t, app)
	if e := submenuEntry(t, sub, "Engineering"); !e.Checked || !e.Disabled {
		t.Fatalf("only collection = %+v, want checked and disabled", e)
	}
	if e := submenuEntry(t, sub, "Secrets"); e.Checked || e.Disabled {
		t.Fatalf("other collection = %+v, want unchecked and enabled", e)
	}
	app.ChoosePopup("Assign to Collection", "Secrets")
	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return len(cols) == 2
	})

	// With two collections, membership can be left again.
	app.RightClick(row("Charlie"))
	app.Settle()
	sub = assignSubmenu(t, app)
	if e := submenuEntry(t, sub, "Engineering"); !e.Checked || e.Disabled {
		t.Fatalf("collection with a second present = %+v, want checked and enabled", e)
	}
	app.ChoosePopup("Assign to Collection", "Engineering")
	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return slices.Equal(cols, []string{"col-sec"})
	})

	// Another organization's collections are all disabled.
	app.RightClick(row("Delta"))
	app.Settle()
	for _, e := range assignSubmenu(t, app) {
		if e.Checked || !e.Disabled {
			t.Fatalf("other-org collection %q = %+v, want unchecked and disabled", e.Label, e)
		}
	}
	app.ClosePopup()
}

// The selection context menu puts every selected item that belongs in
// the collection into it, sharing personal items on the way.
func TestSelectionMenuAssignsItemsToCollection(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	app.Press(row("Alpha"))
	app.PressWith(row("Charlie"), core.Modifiers{Platform: true})
	app.RightClick(row("Charlie"))
	app.Settle()
	if sub := assignSubmenu(t, app); len(sub) != 2 {
		t.Fatalf("selection collection submenu = %v", sub)
	}
	app.ChoosePopup("Assign to Collection", "Secrets")

	app.WaitUntil(2*time.Second, func() bool {
		orgA, colsA := cipherOrgCollections(svc, "c-alpha")
		_, colsC := cipherOrgCollections(svc, "c-charlie")
		return orgA == "org-1" && slices.Equal(colsA, []string{"col-sec"}) &&
			slices.Equal(colsC, []string{"col-eng", "col-sec"})
	})
	app.WaitUntil(2*time.Second, func() bool { return m.ListSelection.Len() == 0 })
	app.WaitFor("text:2 items moved", 2*time.Second)
}

// An organization item's collections change in the editor while its
// owner stays put.
func TestEditorChangesOrganizationItemCollections(t *testing.T) {
	app, m, svc := selectionApp(t)
	collectionSetup(t, app, m, svc)
	org := "org-1"
	svc.mu.Lock()
	svc.ciphers["c-charlie"].OrganizationID = &org
	svc.ciphers["c-charlie"].CollectionIDs = []string{"col-eng"}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)

	app.Press(row("Charlie"))
	app.Post(func() { m.StartEditCipher(m.Scope) })
	app.WaitFor("id:editor-owner-name", 2*time.Second)
	app.Find("text:Acme")
	app.Press("id:editor-collection >> text:Secrets")
	app.Press("id:editor-save")

	app.WaitUntil(2*time.Second, func() bool {
		_, cols := cipherOrgCollections(svc, "c-charlie")
		return len(cols) == 2 && slices.Contains(cols, "col-sec")
	})
}
