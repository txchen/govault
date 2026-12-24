package ui

import (
	"fmt"
	"math"
	"slices"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
)

// fieldDrag is a custom field being dragged from one row to another.
type fieldDrag struct {
	from, to  int
	offset    core.Points
	rowHeight core.Points
}

// fieldReorder moves custom fields between the editor's rows, by dragging
// a row's handle or with the arrow keys while the handle has focus.
type fieldReorder struct {
	cx      *core.Scope
	m       *AppModel
	rows    []*core.Ref
	handles []*core.Ref
	drag    *core.Signal[fieldDrag]
}

func newFieldReorder(cx *core.Scope, m *AppModel, n int) *fieldReorder {
	r := &fieldReorder{cx: cx, m: m, drag: core.NewSignal(cx, fieldDrag{})}
	for range n {
		r.rows = append(r.rows, new(core.Ref))
		r.handles = append(r.handles, new(core.Ref))
	}
	return r
}

// moveField moves the draft's custom field at from to index to.
func (m *AppModel) moveField(from, to int) {
	d := m.EditDraft.GetUntracked()
	if d == nil || from == to || min(from, to) < 0 || max(from, to) >= len(d.Fields) {
		return
	}
	m.MutateDraft(func(d *EditDraft) {
		f := d.Fields[from]
		d.Fields = slices.Insert(slices.Delete(d.Fields, from, from+1), to, f)
	})
}

// step moves a field by one row and keeps the focus on its handle.
func (r *fieldReorder) step(idx, by int) {
	to := idx + by
	if to < 0 || to >= len(r.rows) || r.m.EditBusy.GetUntracked() || r.drag.GetUntracked().rowHeight != 0 {
		return
	}
	r.m.moveField(idx, to)
	r.handles[to].Focus()
}

func (r *fieldReorder) pan(idx int, e core.PanEvent) {
	d := r.drag.GetUntracked()
	switch e.Phase {
	case core.GestureBegan:
		first, ok := r.rows[0].Frame()
		second, ok2 := r.rows[1].Frame()
		if !ok || !ok2 || second.Origin.Y <= first.Origin.Y || r.m.EditBusy.GetUntracked() {
			return
		}
		d = fieldDrag{from: idx, to: idx, rowHeight: second.Origin.Y - first.Origin.Y}
	case core.GestureCancelled:
		r.drag.Set(fieldDrag{})
		return
	}
	if d.rowHeight == 0 {
		return
	}
	top, bottom := -core.Points(d.from)*d.rowHeight, core.Points(len(r.rows)-1-d.from)*d.rowHeight
	d.offset = min(max(e.Translation.Y, top), bottom)
	d.to = d.from + int(math.Round(float64(d.offset/d.rowHeight)))
	if e.Phase == core.GestureEnded {
		r.drag.Set(fieldDrag{})
		r.m.moveField(d.from, d.to)
		return
	}
	r.drag.Set(d)
}

// rowStyle lifts the dragged row and shifts the rows it passes.
func (r *fieldReorder) rowStyle(idx int) core.Style {
	d := r.drag.Get()
	switch {
	case d.rowHeight == 0:
		return core.Style{}
	case idx == d.from:
		return core.Style{
			ZIndex:     1,
			Background: themeColor(r.cx, "gv-card"),
			Transform:  core.Transform{TranslateY: d.offset},
			Shadows:    []core.BoxShadow{ui.Shadow(0, 2, 8, 0, core.RGBA(0x000000, 0.20))},
		}
	case d.from < idx && idx <= d.to:
		return core.Style{Transform: core.Transform{TranslateY: -d.rowHeight}}
	case d.to <= idx && idx < d.from:
		return core.Style{Transform: core.Transform{TranslateY: d.rowHeight}}
	}
	return core.Style{}
}

// handle is the grip at the end of a row, nil while there is one field.
func (r *fieldReorder) handle(idx int) core.Node {
	if len(r.rows) < 2 {
		return nil
	}
	return core.View{
		Ref:           r.handles[idx],
		TestID:        fmt.Sprintf("editor-field-%d-move", idx),
		Role:          core.RoleAdjustable,
		Label:         locales.MoveField(r.cx),
		Disabled:      r.m.EditBusy.Get,
		Focusable:     func() bool { return true },
		Class:         "w-[24px] h-[24px] rounded-[6px] items-center justify-center",
		Style:         core.Style{Cursor: core.CursorGrab},
		StyleFunc:     func() core.Style { return core.Style{FocusVisible: ui.FocusRing(r.cx, -2)} },
		OnPan:         func(e core.PanEvent) { r.pan(idx, e) },
		PanActivation: core.PanActivation{ActiveOffsetY: 2},
		OnKeyDown: func(e core.KeyEvent) bool {
			if e.Modifiers != (core.Modifiers{}) {
				return false
			}
			switch e.Key {
			case "up":
				r.step(idx, -1)
			case "down":
				r.step(idx, 1)
			default:
				return false
			}
			return true
		},
		AccessibilityValue: func() core.AccessibilityValue {
			return core.AccessibilityValue{Min: 1, Max: float32(len(r.rows)), Now: float32(idx + 1)}
		},
		AccessibilityActions: []core.AccessibilityAction{{Name: core.ActionIncrement}, {Name: core.ActionDecrement}},
		OnAccessibilityAction: func(name string) {
			switch name {
			case core.ActionIncrement:
				r.step(idx, 1)
			case core.ActionDecrement:
				r.step(idx, -1)
			}
		},
		Children: []core.Node{icon(lucide.GripVertical(), 14, "text-gv-fg2")},
	}
}
