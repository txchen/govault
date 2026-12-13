package ui

import (
	"fmt"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/health"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func HealthView(cx *core.Scope, m *AppModel) core.Node {
	return core.Scroll{
		TestID: "health-view",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.Dynamic(func(cx *core.Scope) core.Node {
				r := m.Health.Get()
				filter := m.HealthFilter.Get()
				show := func(c HealthCategory) bool { return filter == HealthAll || filter == c }
				tile := func(c HealthCategory, glyph func() *core.SVG, tint uint32, count int, label string) core.Node {
					return healthTile(m, c, glyph, tint, count, label, filter == c)
				}
				blocks := []core.Node{
					core.View{
						Class: "flex-row gap-3",
						Children: []core.Node{
							tile(HealthReused, lucide.Repeat, 0xf08a0a, r.ReusedItems(), locales.HealthReused(cx)),
							tile(HealthWeak, lucide.ShieldAlert, 0xe5484d, len(r.Weak), locales.HealthWeak(cx)),
							tile(HealthCards, lucide.CalendarClock, 0xa25ddc, len(r.Cards), locales.HealthExpiringCards(cx)),
						},
					},
					core.View{
						Class: "flex-row gap-3",
						Children: []core.Node{
							tile(HealthUnsecured, lucide.LockOpen, 0x0a84ff, len(r.Unsecured), locales.HealthUnsecured(cx)),
							tile(HealthDuplicates, lucide.Files, 0x12a594, len(r.Duplicates), locales.HealthDuplicates(cx)),
							tile(HealthNoAuthenticator, lucide.ShieldOff, 0x6366f1, len(r.NoAuthenticator), locales.HealthNoAuthenticator(cx)),
						},
					},
					core.View{
						Class: "flex-row gap-3",
						Children: []core.Node{
							tile(HealthIncomplete, lucide.FileX, 0x8e8e93, len(r.Incomplete), locales.HealthIncomplete(cx)),
							tile(HealthStale, lucide.Hourglass, 0xc4871b, len(r.Stale), locales.HealthStale(cx)),
							tile(HealthDocuments, lucide.IdCard, 0x64748b, len(r.Documents), locales.HealthExpiringDocuments(cx)),
						},
					},
				}
				if filter != HealthAll && healthCount(r, filter) == 0 && r.TotalIssues() > 0 {
					blocks = append(blocks, core.Text{
						TestID:  "health-filter-empty",
						Class:   "px-1 text-[12.5px] text-gv-fg2",
						Content: locales.HealthFilterEmpty(cx),
					})
				}
				if r.TotalIssues() == 0 {
					blocks = append(blocks, card(core.View{
						TestID: "health-all-clear",
						Class:  "flex-row items-center gap-3 px-4 py-4",
						Children: []core.Node{
							icon(lucide.CircleCheck(), 22, "text-gv-success"),
							core.View{
								Class: "flex-1 gap-[2px]",
								Children: []core.Node{
									core.Text{Class: "text-[14px] font-semibold text-gv-fg", Content: locales.HealthAllClear(cx)},
									core.Text{Class: "text-[12px] text-gv-fg2", Content: locales.HealthAllClearDetail(cx)},
								},
							},
						},
					}))
				}
				newPassword := func(_ int, it health.Issue) *healthRowAction {
					return newPasswordRowAction(cx, m, it)
				}
				for i, g := range r.Reused {
					if !show(HealthReused) {
						break
					}
					title := ""
					if i == 0 {
						title = locales.ReusedPasswords(cx)
					}
					blocks = append(blocks, section(title, healthList(cx, m, g.Items, func(_ int, it health.Issue) string { return locales.UsedInItems(cx, it.ReusedCount) }, newPassword)))
				}
				if len(r.Weak) > 0 && show(HealthWeak) {
					blocks = append(blocks, section(locales.WeakPasswords(cx), healthList(cx, m, r.Weak, weaknessText(cx), newPassword)))
				}
				if len(r.NoAuthenticator) > 0 && show(HealthNoAuthenticator) {
					blocks = append(blocks, section(locales.HealthNoAuthenticator(cx), healthList(cx, m, r.NoAuthenticator, func(int, health.Issue) string { return "" }, nil)))
				}
				if len(r.Incomplete) > 0 && show(HealthIncomplete) {
					items := make([]health.Issue, len(r.Incomplete))
					for i, inc := range r.Incomplete {
						items[i] = inc.Issue
					}
					blocks = append(blocks, section(locales.HealthIncomplete(cx), healthList(cx, m, items, func(i int, it health.Issue) string {
						inc := r.Incomplete[i]
						switch {
						case inc.NoPassword && inc.NoWebsite:
							return locales.IncompleteNoPasswordOrWebsite(cx)
						case inc.NoPassword:
							return locales.IncompleteNoPassword(cx)
						default:
							return locales.IncompleteNoWebsite(cx)
						}
					}, nil)))
				}
				if len(r.Stale) > 0 && show(HealthStale) {
					items := make([]health.Issue, len(r.Stale))
					for i, s := range r.Stale {
						items[i] = s.Issue
					}
					blocks = append(blocks, section(locales.HealthStale(cx), healthList(cx, m, items, func(i int, it health.Issue) string {
						return locales.StaleSince(cx, fmt.Sprintf("%d", r.Stale[i].Since))
					}, newPassword)))
				}
				if len(r.Cards) > 0 && show(HealthCards) {
					items := make([]health.Issue, len(r.Cards))
					for i, c := range r.Cards {
						items[i] = c.Issue
					}
					blocks = append(blocks, section(locales.HealthExpiringCards(cx), healthList(cx, m, items, func(i int, it health.Issue) string {
						return cardExpiryText(cx, it, r.Cards[i].Expired)
					}, func(i int, it health.Issue) *healthRowAction {
						if !r.Cards[i].Expired {
							return nil
						}
						return archiveRowAction(cx, m, it)
					})))
				}
				if len(r.Documents) > 0 && show(HealthDocuments) {
					items := make([]health.Issue, len(r.Documents))
					for i, d := range r.Documents {
						items[i] = d.Issue
					}
					blocks = append(blocks, section(locales.HealthExpiringDocuments(cx), healthList(cx, m, items, func(i int, it health.Issue) string {
						return documentExpiryText(cx, r.Documents[i])
					}, func(i int, it health.Issue) *healthRowAction {
						if !r.Documents[i].Expired {
							return nil
						}
						return archiveRowAction(cx, m, it)
					})))
				}
				if len(r.Unsecured) > 0 && show(HealthUnsecured) {
					blocks = append(blocks, section(locales.UnsecuredWebsites(cx), healthList(cx, m, r.Unsecured, func(_ int, it health.Issue) string { return it.URI },
						func(_ int, it health.Issue) *healthRowAction { return switchHTTPSRowAction(cx, m, it) })))
				}
				for i, g := range r.Duplicates {
					if !show(HealthDuplicates) {
						break
					}
					group := g
					title := ""
					if i == 0 {
						title = locales.DuplicateLogins(cx)
					}
					header := locales.DuplicateGroup(cx, g.Site, g.Username, len(g.Items))
					if g.Username == "" {
						header = locales.DuplicateGroupNoUsername(cx, g.Site, len(g.Items))
					}
					ids := make([]string, 0, len(g.Items))
					for _, it := range g.Items {
						ids = append(ids, it.CipherID)
					}
					ciphers := m.duplicateCiphers(ids)
					var keeper *state.Cipher
					if len(ciphers) > 0 {
						keeper, _ = pickMergeKeeper(ciphers)
					}
					hints := make(map[string]string, len(ciphers))
					for _, c := range ciphers {
						if keeper != nil && c.ID == keeper.ID {
							hint := locales.MergeDuplicatesKeptNewest(cx)
							if rev := cipherRevisionTime(c); !rev.IsZero() {
								hint += " · " + formatRelativeTime(cx, rev)
							}
							hints[c.ID] = hint
						} else {
							hints[c.ID] = mergeRowHint(cx, keeper, c)
						}
					}
					children := []core.Node{
						core.View{
							Class: "flex-row items-center gap-2 px-1",
							Children: []core.Node{
								core.Text{MaxLines: 1, Class: "flex-1 text-[12px] text-gv-fg2", Content: header},
								ui.Button{
									TestID:   "health-merge-duplicates",
									Text:     locales.MergeDuplicates(cx),
									Icon:     lucide.Merge,
									Variant:  ui.ButtonSecondary,
									Disabled: func() bool { return !m.canMergeDuplicates(ids) },
									OnPress:  func() { m.MergeDuplicates(cx, group) },
								},
							},
						},
					}
					if reason := m.mergeBlockReason(ids); reason != "" {
						children = append(children, core.Text{
							TestID:  "health-merge-reason",
							Class:   "px-1 text-[11.5px] text-gv-fg3",
							Content: reason,
						})
					}
					children = append(children, healthList(cx, m, g.Items, func(_ int, it health.Issue) string { return hints[it.CipherID] }, nil))
					blocks = append(blocks, section(title, core.View{
						TestID:   "health-duplicate-group",
						Class:    "gap-1.5",
						Children: children,
					}))
				}
				blocks = append(blocks, core.Text{
					Class:   "px-1 text-[11.5px] text-gv-fg3",
					Content: locales.HealthLocalOnly(cx),
				})
				return core.View{
					Class:    "w-full max-w-[760px] self-center px-7 pt-6 pb-10 gap-5",
					Children: blocks,
				}
			}),
		},
	}
}

func healthCount(r health.Report, c HealthCategory) int {
	switch c {
	case HealthReused:
		return r.ReusedItems()
	case HealthWeak:
		return len(r.Weak)
	case HealthCards:
		return len(r.Cards)
	case HealthDocuments:
		return len(r.Documents)
	case HealthUnsecured:
		return len(r.Unsecured)
	case HealthDuplicates:
		return len(r.Duplicates)
	case HealthNoAuthenticator:
		return len(r.NoAuthenticator)
	case HealthIncomplete:
		return len(r.Incomplete)
	case HealthStale:
		return len(r.Stale)
	}
	return r.TotalIssues()
}

// SetHealthFilter shows only category c, or every category when c is the
// active one.
func (m *AppModel) SetHealthFilter(c HealthCategory) {
	m.ResetIdleTimer()
	if m.HealthFilter.Get() == c {
		c = HealthAll
	}
	m.HealthFilter.Set(c)
}

func healthTile(m *AppModel, c HealthCategory, glyph func() *core.SVG, tint uint32, count int, label string, selected bool) core.Node {
	countClass := "text-[22px] font-semibold text-gv-fg tabular-nums"
	if count == 0 {
		countClass = "text-[22px] font-semibold text-gv-fg3 tabular-nums"
	}
	// Every tile grows to the row's tallest, whose label may wrap in
	// another language; their contents stay top-aligned alike.
	frame := "flex-1 gap-1.5 px-3 py-3 rounded-[10px] bg-gv-card border border-gv-line"
	if selected {
		frame = "flex-1 gap-1.5 px-3 py-3 rounded-[10px] bg-gv-accent-soft border border-gv-accent"
	}
	return core.View{
		TestID:   "health-count-" + string(c),
		Role:     core.RoleButton,
		Label:    label,
		Selected: func() bool { return selected },
		Class:    "flex-1",
		OnPress:  func(core.PressEvent) { m.SetHealthFilter(c) },
		Children: []core.Node{core.View{
			Class: frame,
			Style: core.Style{BorderCurve: core.BorderCurveContinuous},
			Children: []core.Node{
				core.View{
					Class: "w-[24px] h-[24px] rounded-[6px] items-center justify-center",
					Style: core.Style{Background: core.RGB(tint)},
					Children: []core.Node{
						core.Icon{SVG: glyph(), Style: core.Style{Width: core.Pt(13), Height: core.Pt(13), Color: core.RGB(0xffffff)}},
					},
				},
				core.Text{Class: countClass, Content: fmt.Sprintf("%d", count)},
				core.Text{MaxLines: 2, Class: "text-[12px] text-gv-fg2", Content: label},
			},
		}},
	}
}

// weaknessText says why a weak password is weak.
func weaknessText(cx *core.Scope) func(int, health.Issue) string {
	return func(_ int, it health.Issue) string {
		return weaknessReasonText(cx, it.Weakness)
	}
}

// weaknessReasonText says why a password of this weakness is weak, or
// "" when it is not weak.
func weaknessReasonText(cx *core.Scope, w health.Weakness) string {
	switch w {
	case health.WeakCommon:
		return locales.WeakCommon(cx)
	case health.WeakShort:
		return locales.WeakShort(cx, health.MinPasswordLength)
	case health.WeakPattern:
		return locales.WeakPattern(cx)
	case health.WeakOneClass:
		return locales.WeakOneClass(cx)
	case health.WeakGuessable:
		return locales.WeakGuessable(cx)
	case health.WeakPersonal:
		return locales.WeaknessPersonal(cx)
	}
	return ""
}

// documentExpiryText says when a document expired or expires, with its
// expiration date as written on the item.
func documentExpiryText(cx *core.Scope, d health.DocumentIssue) string {
	if d.Expired {
		return locales.DocumentExpired(cx, d.Expires)
	}
	return locales.DocumentExpires(cx, d.Expires)
}

// cardExpiryText says when a card expired or expires, as MM/YYYY.
func cardExpiryText(cx *core.Scope, it health.Issue, expired bool) string {
	expiry := fmt.Sprintf("%02d/%d", it.ExpMonth, it.ExpYear)
	if expired {
		return locales.CardExpired(cx, expiry)
	}
	return locales.CardExpires(cx, expiry)
}

// healthRowAction is a fix offered beside opening a flagged item.
type healthRowAction struct {
	testID   string
	label    string
	disabled func() bool
	press    func()
}

func newPasswordRowAction(cx *core.Scope, m *AppModel, it health.Issue) *healthRowAction {
	return &healthRowAction{
		testID:   "health-action-new-password",
		label:    locales.HealthNewPassword(cx),
		disabled: func() bool { return !m.canHealthEdit(it.CipherID) },
		press:    func() { m.OpenHealthItemWithNewPassword(cx, it.CipherID) },
	}
}

func switchHTTPSRowAction(cx *core.Scope, m *AppModel, it health.Issue) *healthRowAction {
	return &healthRowAction{
		testID:   "health-action-switch-https",
		label:    locales.SwitchToHTTPS(cx),
		disabled: func() bool { return !m.canSwitchHTTPS(it.CipherID) },
		press:    func() { m.SwitchToHTTPS(cx, it.CipherID) },
	}
}

func archiveRowAction(cx *core.Scope, m *AppModel, it health.Issue) *healthRowAction {
	return &healthRowAction{
		testID: "health-action-archive",
		label:  locales.ArchiveAction(cx),
		disabled: func() bool {
			c, err := m.Core.GetCipher(it.CipherID)
			return err != nil || !m.CanArchiveItem(c)
		},
		press: func() { m.ArchiveHealthItem(cx, it.CipherID) },
	}
}

// healthList lists flagged items, each with what detail says of it and,
// when action returns one, a fix button beside the part that opens it.
func healthList(cx *core.Scope, m *AppModel, items []health.Issue, detail func(int, health.Issue) string, action func(int, health.Issue) *healthRowAction) core.Node {
	rows := make([]core.Node, 0, len(items))
	for i, it := range items {
		issue := it
		children := []core.Node{
			core.View{
				Role:    core.RoleButton,
				Label:   locales.OpenItem(cx, issue.Name),
				Class:   "flex-1 flex-row items-center gap-3 active:bg-gv-fill rounded-[6px]",
				OnPress: func(core.PressEvent) { m.OpenHealthItem(cx, issue.CipherID) },
				Children: []core.Node{
					itemEmblem(issue.Name, issue.Type, "", 28),
					core.View{
						Class: "flex-1 gap-[2px] overflow-hidden",
						Children: []core.Node{
							core.Text{MaxLines: 1, Class: "text-[13.5px] text-gv-fg", Content: issue.Name},
							core.Text{MaxLines: 1, Class: "text-[11.5px] text-gv-fg3", Content: issue.Subtitle},
						},
					},
					core.Text{MaxLines: 1, Class: "text-[12px] text-gv-fg2 text-right", Content: detail(i, issue)},
					icon(lucide.ChevronRight(), 12, "text-gv-fg3"),
				},
			},
		}
		if action != nil {
			if a := action(i, issue); a != nil {
				children = append(children, ui.Button{
					TestID:   a.testID,
					Text:     a.label,
					Variant:  ui.ButtonSecondary,
					Size:     ui.SizeSmall,
					Disabled: a.disabled,
					OnPress:  a.press,
				})
			}
		}
		rows = append(rows, core.View{
			TestID:   "health-item",
			Class:    "flex-row items-center gap-3 pl-3.5 pr-3 py-2 min-h-[48px]",
			Children: children,
		})
	}
	return card(rows...)
}
