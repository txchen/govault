package ui

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func fieldApp(t *testing.T, fields []state.CustomField) (*nsgotest.App, *AppModel, *mockVaultService) {
	t.Helper()
	app, m, svc := selectionApp(t)
	svc.mu.Lock()
	svc.ciphers["c-alpha"] = &state.Cipher{ID: "c-alpha", Name: "Alpha", Type: api.CipherTypeSecureNote, SecureNote: &state.SecureNote{}, Fields: fields}
	svc.mu.Unlock()
	app.Press(row("Alpha"))
	app.Key("mod+e")
	app.Find("id:editor-add-field")
	return app, m, svc
}

func checkFieldOrder(t *testing.T, m *AppModel, dirty bool, ids ...int) {
	t.Helper()
	var got []int
	for _, f := range m.EditDraft.Get().Fields {
		got = append(got, f.rowID)
	}
	if !slices.Equal(got, ids) || m.EditDirty.Get() != dirty {
		t.Fatalf("order %v dirty %t, want %v dirty %t", got, m.EditDirty.Get(), ids, dirty)
	}
}

func TestFieldReorderGripsFollowCount(t *testing.T) {
	app, m, _ := fieldApp(t, nil)
	const first = "id:editor-field-0-grip"
	app.Press("id:editor-add-field")
	if app.Exists(first) {
		t.Fatal("single field has a grip")
	}
	app.Press("id:editor-add-field")
	if x := app.Find(first).Frame.Origin.X; x != 8 {
		t.Fatalf("grip inset = %v, want 8", x)
	}
	app.DragTo("id:editor-field-1-grip", first)
	checkFieldOrder(t, m, true, 1, 0)
	app.Press("id:editor-field-0-row >> label:Remove field")
	checkFieldOrder(t, m, true, 1)
	if app.Exists("id:editor-field-1-grip") {
		t.Fatal("single remaining field has a grip")
	}
	row, selector := app.Find("id:editor-field-1-row"), app.Find("id:editor-field-1-type")
	if x := dragPoint(row, selector).X - selector.Frame.Size.Width/2; x != 16 {
		t.Fatalf("single field inset = %v, want 16", x)
	}
	app.Press("id:editor-add-field")
	checkFieldOrder(t, m, true, 1, 2)
	if !app.Find("id:editor-field-2-name").Focused {
		t.Fatal("new field reused a row or did not take focus")
	}
}

func TestFieldReorderDragAndSave(t *testing.T) {
	fields := []state.CustomField{
		{Name: "duplicate", Type: 1, Value: "hidden-value", Extra: map[string]json.RawMessage{"future": json.RawMessage(`42`)}},
		{Name: "duplicate", Value: "example"}, {}, {Type: 2, Value: "true"}, {Type: 3, LinkedID: new(101)},
	}
	app, m, svc := fieldApp(t, fields)
	const grip = "id:editor-field-0-grip"
	const value = "id:editor-field-0-value"
	if !app.Find(value).Input.Masked {
		t.Fatal("hidden field not masked")
	}
	checkGrip := func(position string, action core.AccessibilityAction) {
		t.Helper()
		p := app.Find(grip).Props
		if p.Label != "Reorder field" || p.Value.Text != position || p.Actions == nil || !slices.Equal(*p.Actions, []core.AccessibilityAction{action}) {
			t.Fatal("grip must expose only the reorder label, position and available boundary action")
		}
	}
	checkGrip("Field 1 of 5", core.AccessibilityAction{Name: "down", Label: "Move down"})
	app.Press("id:editor-field-0-reveal")
	inputID := app.Find(value).ID
	app.DragTo(grip, "id:editor-field-4-grip")
	checkFieldOrder(t, m, true, 1, 2, 3, 4, 0)
	checkGrip("Field 5 of 5", core.AccessibilityAction{Name: "up", Label: "Move up"})
	if v := app.Find(value); v.ID != inputID || v.Input.Masked || v.Text != fields[0].Value {
		t.Fatal("move replaced input or lost its reveal state")
	}
	if strings.Contains(strings.Join(app.Announced, " "), fields[0].Value) || !slices.Contains(app.Announced, "Field 5 of 5") {
		t.Fatal("move did not announce just the new position")
	}
	app.DragTo(grip, "id:editor-field-1-grip")
	checkFieldOrder(t, m, true, 0, 1, 2, 3, 4)
	app.DragTo("id:editor-field-4-grip", "id:editor-field-0-grip")
	checkFieldOrder(t, m, true, 4, 0, 1, 2, 3)
	app.Press("id:editor-save")
	app.WaitUntil(2*time.Second, func() bool { return !m.EditMode.Get() })
	got, err := svc.GetCipher("c-alpha")
	want := []state.CustomField{fields[4], fields[0], fields[1], fields[2], fields[3]}
	if err != nil || !reflect.DeepEqual(got.Fields, want) {
		t.Fatal("save lost reordered field data", err)
	}
}

func TestFieldReorderCancelledAndNoOp(t *testing.T) {
	app, m, _ := fieldApp(t, make([]state.CustomField, 3))
	const grip = "id:editor-field-0-grip"
	draft := m.EditDraft.Get()
	app.Drag(grip, core.Point{Y: 10})
	app.Drag(grip, core.Point{Y: 30}) // Before the following row is the same gap.
	checkFieldOrder(t, m, false, 0, 1, 2)
	src := app.Find(grip)
	finger := app.Touch(grip, dragPoint(src, src))
	finger.Move(dragPoint(src, app.Find("id:editor-field-2-grip")))
	app.Find("id:editor-field-insertion")
	checkFieldOrder(t, m, false, 0, 1, 2)
	app.Key("escape")
	finger.Lift()
	if app.Exists("id:editor-field-insertion") || !m.EditMode.Get() || m.EditDraft.Get() != draft {
		t.Fatal("Escape did not cancel just the drag")
	}
	checkFieldOrder(t, m, false, 0, 1, 2)
	app.DragTo(grip, "id:editor-field-1-grip")
	checkFieldOrder(t, m, true, 1, 0, 2)
}

func TestFieldReorderInterrupted(t *testing.T) {
	for _, reason := range []string{"save", "cancel", "lock", "remove source", "remove target", "two to one"} {
		t.Run(reason, func(t *testing.T) {
			n := 3
			if reason == "two to one" {
				n = 2
			}
			app, m, svc := fieldApp(t, make([]state.CustomField, n))
			const grip = "id:editor-field-0-grip"
			const indicator = "id:editor-field-insertion"
			src := app.Find(grip)
			finger := app.Touch(grip, dragPoint(src, src))
			finger.Move(dragPoint(src, app.Find("id:editor-field-1-grip")))
			app.Find(indicator)
			if m.EditDirty.Get() {
				t.Fatal("drag mutated the draft before release")
			}
			switch reason {
			case "save":
				gate := make(chan struct{})
				defer func() {
					close(gate)
					app.WaitUntil(2*time.Second, func() bool { return !m.EditBusy.Get() })
				}()
				svc.saveGate = gate
				app.Key("mod+s")
				if !m.EditBusy.Get() {
					t.Fatal("save did not start")
				}
				checkFieldOrder(t, m, false, 0, 1, 2)
			case "cancel":
				app.Press("id:editor-cancel")
			case "lock":
				app.Key("mod+l")
				if m.LockState.Get() != state.StatusLocked {
					t.Fatal("vault did not lock")
				}
			case "remove source":
				app.AccessibilityAction("id:editor-field-0-row >> label:Remove field", core.ActionActivate)
				checkFieldOrder(t, m, true, 1, 2)
			case "remove target", "two to one":
				app.AccessibilityAction("id:editor-field-1-row >> label:Remove field", core.ActionActivate)
				if n == 2 {
					checkFieldOrder(t, m, true, 0)
				} else {
					checkFieldOrder(t, m, true, 0, 2)
				}
			}
			if app.Exists(indicator) {
				t.Fatal("interruption left an insertion indicator")
			}
			draft, dirty := m.EditDraft.Get(), m.EditDirty.Get()
			if (reason == "cancel" || reason == "lock") && (draft != nil || dirty || m.EditMode.Get()) {
				t.Fatal("editor survived interruption")
			}
			finger.Lift()
			if app.Exists(indicator) || m.EditDraft.Get() != draft || m.EditDirty.Get() != dirty {
				t.Fatal("release after interruption applied a drop")
			}
		})
	}
}

func TestFieldReorderKeyboardAndBusy(t *testing.T) {
	app, m, _ := fieldApp(t, make([]state.CustomField, 3))
	const first, last = "id:editor-field-0-grip", "id:editor-field-2-grip"
	app.Focus(last)
	app.Key("down")
	app.Focus(first)
	app.Key("up")
	checkFieldOrder(t, m, false, 0, 1, 2)
	app.Post(func() { m.EditBusy.Set(true) })
	app.Settle()
	app.Key("down")
	app.DragTo(first, last)
	checkFieldOrder(t, m, false, 0, 1, 2)
	app.Post(func() { m.EditBusy.Set(false) })
	app.Settle()
	app.Press(first)
	id := app.Find(first).ID
	for _, key := range []string{"down", "down", "up"} {
		app.Key(key)
		if grip := app.Find(first); !grip.Focused || grip.ID != id {
			t.Fatal("grip lost focus or identity")
		}
	}
	checkFieldOrder(t, m, true, 1, 0, 2)
	app.AccessibilityAction(first, "up")
	checkFieldOrder(t, m, true, 0, 1, 2)
}

func TestFieldReorderOnlyFromGrip(t *testing.T) {
	app, m, _ := fieldApp(t, []state.CustomField{{Name: "field", Value: "example"}, {Type: 2, Value: "true"}})
	const value = "id:editor-field-0-value"
	for _, source := range []string{"id:editor-field-0-type", "id:editor-field-0-name", value, "id:editor-field-0-row >> label:Remove field"} {
		app.Drag(source, core.Point{Y: 50})
		checkFieldOrder(t, m, false, 0, 1)
	}
	app.Drag("id:editor-field-1-value", core.Point{Y: -50})
	checkFieldOrder(t, m, false, 0, 1)
	app.Focus(value)
	app.Select(value, 1, 4)
	app.Key("down")
	checkFieldOrder(t, m, false, 0, 1)
	app.Select(value, 1, 4)
	id := app.Find(value).ID
	app.DragTo("id:editor-field-0-grip", "id:editor-field-1-grip")
	checkFieldOrder(t, m, true, 1, 0)
	if v := app.Find(value); v.ID != id || v.Selection.Start != 1 || v.Selection.End != 4 {
		t.Fatal("drag disturbed the input selection")
	}
	app.Type(value, "X")
	if m.EditDraft.Get().Fields[1].Value != "eXple" {
		t.Fatal("edit targeted old index")
	}
}

func TestFieldReorderRevealsMovedRow(t *testing.T) {
	app, m, _ := fieldApp(t, make([]state.CustomField, 24))
	const grip = "id:editor-field-18-grip"
	app.ScrollIntoView(grip)
	app.Focus(grip)
	app.Key("down")
	v := app.Find("id:editor-field-18-row")
	scroll := v.Parent
	for scroll.Kind != nsgotest.KindScroll {
		scroll = scroll.Parent
	}
	y := dragPoint(scroll, v).Y
	if y+v.Frame.Size.Height/2 > scroll.Frame.Size.Height || m.EditDraft.Get().Fields[19].rowID != 18 {
		t.Fatal("moved row not fully visible")
	}
}

func TestFieldReorderHiddenRevealDuringComposition(t *testing.T) {
	app, m, _ := fieldApp(t, []state.CustomField{{Type: 1, Value: "abc"}, {}})
	const value = "id:editor-field-0-value"
	app.Focus(value)
	app.Select(value, 1, 2)
	app.Compose(value, "あ")
	id := app.Find(value).ID
	for _, masked := range []bool{false, true} {
		app.Press("id:editor-field-0-reveal")
		v := app.Find(value)
		if v.ID != id || !v.Focused || v.Input.Masked != masked || v.Selection.Start != 1 || v.Selection.End != 2 || v.Composing != "あ" {
			t.Fatal("visibility toggle replaced the input or disturbed focus, selection or preedit")
		}
		checkFieldOrder(t, m, false, 0, 1)
	}
	app.DragTo("id:editor-field-0-grip", "id:editor-field-1-grip")
	checkFieldOrder(t, m, true, 1, 0)
	if d := m.EditDraft.Get(); d.Fields[1].Value != "aあc" || d.Fields[0].Value != "" {
		t.Fatal("move lost the composed edit or committed it to another field")
	}
	app.Focus("id:editor-field-1-grip")
	app.Key("down")
	checkFieldOrder(t, m, true, 0, 1)
}

func TestFieldReorderComposition(t *testing.T) {
	app, m, _ := fieldApp(t, []state.CustomField{{}, {}})
	app.Focus("id:editor-field-0-name")
	app.Compose("id:editor-field-0-name", "あ")
	app.DragTo("id:editor-field-0-grip", "id:editor-field-1-grip")
	checkFieldOrder(t, m, true, 1, 0)
	if d := m.EditDraft.Get(); d.Fields[1].Name != "あ" || d.Fields[0].Name != "" {
		t.Fatal("composition did not commit to original field")
	}
}
