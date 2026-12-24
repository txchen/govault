package ui

import (
	"slices"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func fieldEditor(t *testing.T) (*nsgotest.App, *AppModel, *mockVaultService) {
	t.Helper()
	app, m, svc := selectionApp(t)
	linked := 100
	svc.mu.Lock()
	svc.ciphers["c-alpha"].Fields = []state.CustomField{
		{Name: "A", Value: "1"},
		{Name: "B", Value: "2", Type: 1},
		{Name: "C", Type: 3, LinkedID: &linked},
	}
	svc.mu.Unlock()
	app.Post(m.RefreshVaultData)
	app.Settle()
	app.Press(row("Alpha"))
	app.Key("mod+e")
	return app, m, svc
}

func fieldNames(m *AppModel) string {
	var names string
	for _, f := range m.EditDraft.Get().Fields {
		names += f.Name
	}
	return names
}

func TestDragReordersCustomFields(t *testing.T) {
	for _, tc := range []struct{ from, to, want string }{
		{"0", "2", "BCA"},
		{"2", "0", "CAB"},
		{"0", "1", "BAC"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			app, m, _ := fieldEditor(t)
			app.DragTo("id:editor-field-"+tc.from+"-move", "id:editor-field-"+tc.to+"-move")
			if got := fieldNames(m); got != tc.want || !m.EditDirty.Get() {
				t.Fatalf("fields = %s, dirty = %v, want %s", got, m.EditDirty.Get(), tc.want)
			}
		})
	}
}

func TestDragCustomFieldBackKeepsDraftClean(t *testing.T) {
	app, m, _ := fieldEditor(t)
	app.Drag("id:editor-field-0-move", core.Point{Y: 60}, core.Point{})
	if got := fieldNames(m); got != "ABC" || m.EditDirty.Get() {
		t.Fatalf("fields = %s, dirty = %v", got, m.EditDirty.Get())
	}
}

func TestReorderedCustomFieldsSaveWhole(t *testing.T) {
	app, m, svc := fieldEditor(t)
	value := app.Find("id:editor-field-2-move").Props.Value
	if value.Min != 1 || value.Max != 3 || value.Now != 3 {
		t.Fatalf("move handle accessibility value = %+v, want position 3 in range 1 to 3", value)
	}
	app.Focus("id:editor-field-2-move")
	app.Key("up")
	if !app.Find("id:editor-field-1-move").Focused {
		t.Fatal("focus did not follow the field")
	}
	app.Key("up")
	app.Key("up")
	if got := fieldNames(m); got != "CAB" {
		t.Fatalf("fields = %s, want CAB", got)
	}
	app.Key("mod+s")
	app.WaitUntil(2*time.Second, func() bool { return !m.EditMode.Get() })
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	got := svc.ciphers["c-alpha"].Fields
	if !slices.EqualFunc(got, []string{"C", "A", "B"}, func(f state.CustomField, name string) bool { return f.Name == name }) ||
		got[0].LinkedID == nil || *got[0].LinkedID != 100 || got[2].Type != 1 {
		t.Fatalf("saved fields = %+v", got)
	}
}

func TestSingleCustomFieldHasNoMoveHandle(t *testing.T) {
	app, _, _ := selectionApp(t)
	app.Press(row("Alpha"))
	app.Key("mod+e")
	app.Press("id:editor-add-field")
	if app.Exists("id:editor-field-0-move") {
		t.Fatal("a lone field shows a move handle")
	}
	app.Press("id:editor-add-field")
	if !app.Exists("id:editor-field-1-move") {
		t.Fatal("two fields show no move handle")
	}
}
