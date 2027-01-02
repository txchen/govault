package ui

import (
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/txchen/govault/cmd/govault/locales"
)

// One per mounted editor. Neither drag state nor input refs belong to the draft.
type fieldEditor struct {
	cx        *core.Scope
	m         *AppModel
	count     *core.Memo[int]
	adding    bool
	composing *core.Ref
	pending   func()
}

type editorFieldRow struct {
	id    int
	index func() int
	ref   core.Ref
}

func (ed *fieldEditor) trackComposition(cx *core.Scope, in *core.Input) {
	ref := new(core.Ref)
	in.Ref = ref
	finish := func() {
		if ed.composing != ref {
			return
		}
		move := ed.pending
		ed.composing, ed.pending = nil, nil
		if move != nil {
			move()
		}
	}
	in.OnCompositionChange = func(c core.Composition) {
		if c.Composing {
			ed.composing = ref
		} else {
			// NSGo sends the final OnChange before reporting composition end.
			finish()
		}
	}
	onBlur := in.OnBlur
	in.OnBlur = func() {
		// Some input methods blur without reporting a composition end.
		finish()
		if onBlur != nil {
			onBlur()
		}
	}
	cx.Cleanup(func() {
		if ed.composing == ref {
			ed.composing, ed.pending = nil, nil
		}
	})
}

func (ed *fieldEditor) move(row *editorFieldRow, to int) {
	if ed.m.EditBusy.Get() || to < 0 || to >= ed.count.Get() || to == row.index() {
		return
	}
	commit := func() {
		if ed.m.moveDraftField(row.id, to) {
			row.ref.Reveal(core.RevealOptions{Vertical: core.ScrollAlignNearest})
			ed.cx.Announce(locales.FieldPosition(ed.cx, to+1, ed.count.Get()))
		}
	}
	if ed.composing != nil {
		ed.pending = commit
		ed.composing.CommitComposition()
		return
	}
	commit()
}

func (ed *fieldEditor) grip(cx *core.Scope, row *editorFieldRow, testID string) core.Node {
	var grip core.Ref
	move := func(action string) bool {
		switch action {
		case "up":
			ed.move(row, row.index()-1)
		case "down":
			ed.move(row, row.index()+1)
		default:
			return false
		}
		return true
	}
	return core.View{
		TestID: testID, Ref: &grip, Disabled: ed.m.EditBusy.Get,
		Class: "w-6 h-7 rounded-md items-center justify-center hover:bg-gv-fill focus:bg-gv-accent-soft data-dragging:bg-gv-accent-soft",
		Style: core.Style{Cursor: core.CursorGrab},
		Role:  core.RoleButton, Label: locales.ReorderField(cx),
		AccessibilityValue: func() core.AccessibilityValue {
			return core.AccessibilityValue{Text: locales.FieldPosition(cx, row.index()+1, ed.count.Get())}
		},
		AccessibilityActionsFunc: func() []core.AccessibilityAction {
			var actions []core.AccessibilityAction
			if row.index() > 0 {
				actions = append(actions, core.AccessibilityAction{Name: "up", Label: locales.MoveFieldUp(cx)})
			}
			if row.index()+1 < ed.count.Get() {
				actions = append(actions, core.AccessibilityAction{Name: "down", Label: locales.MoveFieldDown(cx)})
			}
			return actions
		},
		OnAccessibilityAction: func(name string) { move(name) },
		OnPress:               func(core.PressEvent) { grip.Focus() },
		OnKeyDown:             func(e core.KeyEvent) bool { return !e.IsComposing && move(e.Shortcut()) },
		// Only the grip is a source. NSGo owns capture, edge scrolling and
		// Escape cancellation; the preview never contains the field's data.
		DragValue:   row,
		DragPreview: icon(lucide.GripVertical(), 18, "text-gv-accent"),
		Children:    []core.Node{icon(lucide.GripVertical(), 16, "text-gv-fg3")},
	}
}

func (ed *fieldEditor) dropTarget(cx *core.Scope, row *editorFieldRow, view core.View) core.Node {
	edge := core.NewSignal(cx, "")
	view.CanDrop = func(value any) bool {
		_, ok := value.(*editorFieldRow)
		return ok && !ed.m.EditBusy.Get()
	}
	// Insert before or after the hovered row. At its center, take its
	// place in either direction. Account for removing the source first.
	destination := func(e core.DragEvent) (int, string) {
		from, target := e.Value.(*editorFieldRow).index(), row.index()
		to, side := target, "top-0"
		if y := e.Position.Y - e.Size.Height/2; y > 0 || y == 0 && from < target {
			to, side = target+1, "bottom-0"
		}
		if from < to {
			to--
		}
		if to == from {
			side = ""
		}
		return to, side
	}
	view.OnDragOver = func(e core.DragEvent) {
		_, side := destination(e)
		edge.Set(side)
	}
	view.OnDragLeave = func(core.DragEvent) { edge.Set("") }
	view.OnDrop = func(e core.DragEvent) {
		edge.Set("")
		to, _ := destination(e)
		ed.move(e.Value.(*editorFieldRow), to)
	}
	view.Children = append(view.Children, core.Dynamic(func(cx *core.Scope) core.Node {
		if side := edge.Get(); side != "" && !ed.m.EditBusy.Get() {
			return core.View{TestID: "editor-field-insertion", PointerEvents: core.PointerEventsNone,
				Class: "absolute left-2 right-2 h-[2px] rounded-full bg-gv-accent " + side}
		}
		return nil
	}))
	return view
}
