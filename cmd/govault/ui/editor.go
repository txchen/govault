package ui

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const editorFieldHeight core.Points = 28

func EditorPaneView(cx *core.Scope, m *AppModel) core.Node {
	showPW := core.NewSignal(cx, false)
	draftType := core.NewMemo(cx, func() api.CipherType {
		if d := m.EditDraft.Get(); d != nil {
			return d.Type
		}
		return api.CipherTypeLogin
	})

	return core.View{
		TestID: "editor-pane",
		Class:  "flex-1 bg-gv-canvas",
		Children: []core.Node{
			core.View{
				Class: "flex-row items-center gap-3 px-7 py-2 min-h-[60px] border-b border-gv-line",
				Children: []core.Node{
					core.Dynamic(func(cx *core.Scope) core.Node {
						name := ""
						if d := m.EditDraft.Get(); d != nil {
							name = d.Name
						}
						if name == "" {
							name = CipherTypeLabel(cx, draftType.Get())
						}
						return itemEmblem(name, draftType.Get(), "", 32)
					}),
					core.View{
						Class: "flex-1 gap-[1px]",
						Children: []core.Node{
							core.Text{
								Class: "text-[15px] font-semibold text-gv-fg",
								ContentFunc: func() string {
									d := m.EditDraft.Get()
									if d == nil {
										return ""
									}
									if d.IsNew {
										return locales.NewItemOfType(cx, cipherTypeKey(d.Type))
									}
									return locales.EditItemOfType(cx, cipherTypeKey(d.Type))
								},
							},
							core.Text{
								Class: "text-[11.5px] text-gv-fg3",
								ContentFunc: func() string {
									if m.EditDirty.Get() {
										return locales.UnsavedChanges(cx)
									}
									return locales.NoChanges(cx)
								},
							},
						},
					},
					ui.Button{
						TestID:   "editor-cancel",
						Text:     locales.Cancel(cx),
						Variant:  ui.ButtonSecondary,
						Disabled: m.EditBusy.Get,
						OnPress:  func() { m.CancelEdit(cx) },
					},
					ui.Button{
						TestID:  "editor-save",
						Text:    locales.Save(cx),
						Variant: ui.ButtonPrimary,
						Busy:    m.EditBusy.Get,
						OnPress: func() { m.SaveDraft(cx) },
					},
				},
			},
			core.Scroll{
				Class: "flex-1",
				Children: []core.Node{
					core.View{
						Class: "w-full max-w-[680px] self-center px-7 pt-5 pb-10 gap-5",
						Children: []core.Node{
							core.Show{
								When: func() bool { return m.EditError.Get() != "" },
								Then: func(cx *core.Scope) core.Node { return errorBanner("editor-error", m.EditError.Get) },
							},
							section(locales.ItemSection(cx), core.Dynamic(func(cx *core.Scope) core.Node {
								var rows []core.Node
								if d := m.EditDraft.GetUntracked(); d != nil && d.IsNew {
									rows = append(rows, formRow(locales.Type(cx), ui.Select[api.CipherType]{
										Disabled: m.EditBusy.Get,
										TestID:   "editor-type",
										Style:    core.Style{Width: core.Pt(180)},
										Options: []ui.Option[api.CipherType]{
											{Value: api.CipherTypeLogin, Label: locales.TypeLogin(cx)},
											{Value: api.CipherTypeSecureNote, Label: locales.TypeSecureNote(cx)},
											{Value: api.CipherTypeCard, Label: locales.TypeCard(cx)},
											{Value: api.CipherTypeIdentity, Label: locales.TypeIdentity(cx)},
											{Value: api.CipherTypeSSHKey, Label: locales.TypeSSHKey(cx)},
											{Value: api.CipherTypeBankAccount, Label: locales.TypeBankAccount(cx)},
											{Value: api.CipherTypeDriversLicense, Label: locales.TypeDriversLicense(cx)},
											{Value: api.CipherTypePassport, Label: locales.TypePassport(cx)},
										},
										Value:    draftType.Get,
										OnChange: func(t api.CipherType) { m.MutateDraft(func(d *EditDraft) { d.Type = t }) },
									}))
								}
								rows = append(rows,
									formRow(locales.Name(cx), draftField(m, base.Input{TestID: "editor-name", Placeholder: locales.Required(cx), AutoFocus: true}, func(d *EditDraft) string { return d.Name }, func(d *EditDraft, v string) { d.Name = v })),
									formRow(locales.Folder(cx), core.Dynamic(func(cx *core.Scope) core.Node {
										opts := []ui.Option[string]{{Value: "", Label: locales.NoFolder(cx)}}
										for _, f := range m.Folders.Get() {
											opts = append(opts, ui.Option[string]{Value: f.ID, Label: f.Name})
										}
										return ui.Select[string]{
											Disabled: m.EditBusy.Get,
											TestID:   "editor-folder",
											Style:    core.Style{Width: core.Pt(180)},
											Options:  opts,
											Value: func() string {
												if d := m.EditDraft.Get(); d != nil {
													return d.FolderID
												}
												return ""
											},
											OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.FolderID = v }) },
										}
									})),
									editorOwner(cx, m),
									favoriteRow(m),
									switchRow(locales.MasterPasswordReprompt(cx), "editor-reprompt", func(d *EditDraft) bool { return d.Reprompt }, func(d *EditDraft, v bool) { d.Reprompt = v }, m),
								)
								return card(rows...)
							})),
							core.Dynamic(func(cx *core.Scope) core.Node {
								switch draftType.Get() {
								case api.CipherTypeLogin:
									return editorLoginFields(cx, m, showPW)
								case api.CipherTypeCard:
									return editorCardFields(m)
								case api.CipherTypeIdentity:
									return editorIdentityFields(m)
								case api.CipherTypeSSHKey:
									return editorSSHKeyFields(m)
								case api.CipherTypeBankAccount, api.CipherTypeDriversLicense, api.CipherTypePassport:
									return editorRecordFields(cx, m)
								default:
									return nil
								}
							}),
							editorCustomFieldsSection(cx, m),
							section(locales.Notes(cx), card(core.View{
								Class: "p-2",
								Children: []core.Node{
									ui.Input{
										Disabled:    m.EditBusy.Get,
										TestID:      "editor-notes",
										Placeholder: locales.AddNote(cx),
										Multiline:   true,
										Style:       core.Style{MinHeight: core.Pt(96), BorderWidth: 0, Background: core.Transparent},
										Value: func() string {
											if d := m.EditDraft.Get(); d != nil {
												return d.Notes
											}
											return ""
										},
										OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Notes = v }) },
									},
								},
							})),
						},
					},
				},
			},
		},
	}
}

func editorOwner(cx *core.Scope, m *AppModel) core.Node {
	owner := core.NewMemo(cx, func() string {
		if d := m.EditDraft.Get(); d != nil {
			return d.OwnerID
		}
		return ""
	})
	return core.Dynamic(func(cx *core.Scope) core.Node {
		d := m.EditDraft.GetUntracked()
		if d == nil || len(m.Organizations.Get()) == 0 && owner.Get() == "" {
			return nil
		}
		opts := []ui.Option[string]{{Label: locales.PersonalOwner(cx)}}
		for _, org := range m.Organizations.Get() {
			if slices.ContainsFunc(m.Collections.Get(), func(col state.Collection) bool {
				return col.OrganizationID == org.ID && !col.ReadOnly
			}) {
				opts = append(opts, ui.Option[string]{Value: org.ID, Label: org.Name})
			}
		}
		name := locales.PersonalOwner(cx)
		if owner.Get() != "" {
			name = m.OrganizationName(&d.OwnerID)
			if name == "" {
				name = locales.AnOrganization(cx)
			}
		}
		var control core.Node = core.Text{TestID: "editor-owner-fixed", Class: "flex-1 text-[13px] text-gv-fg", Content: name}
		if d.IsNew && len(opts) > 1 {
			control = ui.Select[string]{
				TestID: "editor-owner", Label: locales.Owner(cx), Disabled: m.EditBusy.Get,
				Style:   core.Style{Width: core.Pct(100), MaxWidth: core.Pt(240)},
				Options: opts, Value: owner.Get,
				OnChange: func(id string) {
					m.MutateDraft(func(d *EditDraft) {
						if id != d.OwnerID {
							d.OwnerID, d.CollectionIDs = id, nil
						}
					})
				},
			}
		}
		rows := []core.Node{formRow(locales.Owner(cx), control)}
		if id := owner.Get(); id != "" {
			var checks []core.Node
			for _, col := range m.Collections.Get() {
				if col.OrganizationID != id || col.ReadOnly {
					continue
				}
				checks = append(checks, ui.Checkbox{
					TestID: "editor-collection-" + col.ID, Text: col.Name, Disabled: m.EditBusy.Get,
					Checked: func() bool {
						d := m.EditDraft.Get()
						return d != nil && slices.Contains(d.CollectionIDs, col.ID)
					},
					OnChange: func(on bool) {
						m.MutateDraft(func(d *EditDraft) {
							if on {
								d.CollectionIDs = append(d.CollectionIDs, col.ID)
							} else {
								d.CollectionIDs = slices.DeleteFunc(d.CollectionIDs, func(id string) bool { return id == col.ID })
							}
						})
					},
				})
			}
			if len(checks) > 0 {
				rows = append(rows, formRow(locales.Collections(cx), core.View{Class: "flex-1 gap-2", Children: checks}))
			}
		}
		return core.View{Children: rows}
	})
}

func formRow(label string, control core.Node) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "w-[112px] text-[12.5px] text-gv-fg2", Content: label},
			core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{control}},
		},
	}
}

// favoriteRow is the editor's Favorite switch. An archived item keeps its
// favorite once the account can no longer archive, as Bitwarden does.
func favoriteRow(m *AppModel) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "flex-1 text-[13px] text-gv-fg", Content: locales.Favorite(m.Scope)},
			ui.Switch{
				Disabled: func() bool {
					d := m.EditDraft.Get()
					return m.EditBusy.Get() || d == nil || !m.CanFavorite(d.Source)
				},
				TestID: "editor-favorite",
				Label:  locales.Favorite(m.Scope),
				Checked: func() bool {
					d := m.EditDraft.Get()
					return d != nil && d.Favorite
				},
				OnChange: func(v bool) { m.MutateDraft(func(d *EditDraft) { d.Favorite = v }) },
			},
		},
	}
}

func switchRow(label, testID string, get func(*EditDraft) bool, set func(*EditDraft, bool), m *AppModel) core.Node {
	return core.View{
		Class: "flex-row items-center gap-3 px-4 py-2 min-h-[44px]",
		Children: []core.Node{
			core.Text{Class: "flex-1 text-[13px] text-gv-fg", Content: label},
			ui.Switch{
				Disabled: m.EditBusy.Get,
				TestID:   testID,
				Label:    label,
				Checked: func() bool {
					d := m.EditDraft.Get()
					return d != nil && get(d)
				},
				OnChange: func(v bool) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
			},
		},
	}
}

func flexed(n core.Node) core.Node {
	return core.View{Class: "flex-1", Children: []core.Node{n}}
}

func draftCount(cx *core.Scope, m *AppModel, n func(*EditDraft) int) *core.Memo[int] {
	return core.NewMemo(cx, func() int {
		if d := m.EditDraft.Get(); d != nil {
			return n(d)
		}
		return 0
	})
}

func editorLoginFields(cx *core.Scope, m *AppModel, showPW *core.Signal[bool]) core.Node {
	var addingURI bool
	uriCount := draftCount(cx, m, func(d *EditDraft) int { return len(d.URIs) })
	return core.View{
		Class: "gap-5",
		Children: []core.Node{
			section(locales.Credentials(cx), card(
				formRow(locales.Username(cx), flexed(usernameField(cx, m))),
				formRow(locales.Password(cx), flexed(m.passwordField(cx, base.Input{
					Disabled:      m.EditBusy.Get,
					TestID:        "editor-password",
					Placeholder:   locales.Password(cx),
					NoAutoCorrect: true,
					Class:         "font-mono",
					Value: func() string {
						if d := m.EditDraft.Get(); d != nil {
							return d.Password
						}
						return ""
					},
					OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Password = v }) },
				}, editorFieldHeight, showPW, "editor-toggle-pw", ui.Button{
					Disabled: m.EditBusy.Get,
					TestID:   "editor-generate-pw",
					Icon:     lucide.WandSparkles,
					Label:    locales.GeneratePassword(cx),
					Variant:  ui.ButtonGhost,
					Side:     editorFieldHeight - 8,
					IconSize: 13,
					Tint:     func() core.Color { return themeColor(cx, "gv-accent") },
					OnPress:  m.OpenPasswordGenerator,
				}))),
				formRow(locales.AuthenticatorKey(cx), flexed(sizedInput(base.Input{
					Disabled:      m.EditBusy.Get,
					TestID:        "editor-totp",
					Class:         "font-mono",
					Placeholder:   locales.AuthenticatorKeyPlaceholder(cx),
					NoAutoCorrect: true,
					Value: func() string {
						if d := m.EditDraft.Get(); d != nil {
							return d.TOTP
						}
						return ""
					},
					OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.TOTP = v }) },
				}, editorFieldHeight))),
			)),
			core.Show{
				When: func() bool { return hasDraftPasskeys(m) },
				Then: func(cx *core.Scope) core.Node { return editorPasskeyRows(cx, m) },
			},
			section(locales.Websites(cx), core.Dynamic(func(cx *core.Scope) core.Node {
				n := uriCount.Get()
				focusLast := addingURI
				addingURI = false
				rows := make([]core.Node, 0, n+1)
				for i := range n {
					idx := i
					rows = append(rows, core.View{
						Class: "flex-row items-center gap-2 pl-4 pr-2 py-2",
						Children: []core.Node{
							icon(lucide.Globe(), 14, "text-gv-fg3"),
							core.View{
								Class: "flex-1 flex-row flex-wrap gap-2",
								Children: []core.Node{
									sizedInput(base.Input{
										Class:         "flex-1 min-w-[180px]",
										Disabled:      m.EditBusy.Get,
										TestID:        fmt.Sprintf("editor-uri-%d", idx),
										AutoFocus:     focusLast && idx == n-1,
										Placeholder:   "https://example.com",
										NoAutoCorrect: true,
										Value: func() string {
											cur := m.EditDraft.Get()
											if cur == nil || idx >= len(cur.URIs) {
												return ""
											}
											return cur.URIs[idx].URI
										},
										OnChange: func(v string) {
											m.MutateDraft(func(d *EditDraft) {
												if idx < len(d.URIs) {
													d.URIs[idx].URI = v
												}
											})
										},
									}, editorFieldHeight),
									editorURIMatch(cx, m, idx),
								},
							},
							removeButton(cx, m, locales.RemoveWebsite(cx), func() {
								m.MutateDraft(func(d *EditDraft) {
									if idx < len(d.URIs) {
										d.URIs = append(d.URIs[:idx], d.URIs[idx+1:]...)
									}
								})
							}),
						},
					})
				}
				rows = append(rows, addRow(m, "editor-add-uri", locales.AddWebsite(cx), func() {
					m.MutateDraft(func(d *EditDraft) {
						addingURI = true
						d.URIs = append(d.URIs, EditURIDraft{})
					})
				}))
				return card(rows...)
			})),
		},
	}
}

func editorURIMatch(cx *core.Scope, m *AppModel, idx int) core.Node {
	return ui.Select[uriMatch]{
		Disabled:    m.EditBusy.Get,
		TestID:      fmt.Sprintf("editor-uri-match-%d", idx),
		Label:       locales.UriMatchDetection(cx),
		Placeholder: locales.UriMatchUnknown(cx),
		Style:       core.Style{Width: core.Pt(180), Height: core.Pt(editorFieldHeight)},
		Options: []ui.Option[uriMatch]{
			{Value: uriMatch{}, Label: locales.UriMatchDefault(cx)},
			{Value: uriMatch{mode: 0, explicit: true}, Label: locales.UriMatchBaseDomain(cx)},
			{Value: uriMatch{mode: 1, explicit: true}, Label: locales.UriMatchHost(cx)},
			{Value: uriMatch{mode: 2, explicit: true}, Label: locales.UriMatchStartsWith(cx)},
			{Value: uriMatch{mode: 3, explicit: true}, Label: locales.UriMatchExact(cx)},
			{Value: uriMatch{mode: 4, explicit: true}, Label: locales.UriMatchRegularExpression(cx)},
			{Value: uriMatch{mode: 5, explicit: true}, Label: locales.UriMatchNever(cx)},
		},
		Value: func() uriMatch {
			d := m.EditDraft.Get()
			if d == nil || idx >= len(d.URIs) {
				return uriMatch{}
			}
			return d.URIs[idx].Match
		},
		OnChange: func(match uriMatch) {
			m.MutateDraft(func(d *EditDraft) {
				if idx < len(d.URIs) {
					d.URIs[idx].Match = match
				}
			})
		},
	}
}

func removeButton(cx *core.Scope, m *AppModel, label string, onPress func()) core.Node {
	return ui.Button{
		Disabled: m.EditBusy.Get,
		Icon:     lucide.X,
		Label:    label,
		Variant:  ui.ButtonGhost,
		Side:     24,
		IconSize: 12,
		Tint:     func() core.Color { return themeColor(cx, "gv-fg3") },
		OnPress:  onPress,
	}
}

func addRow(m *AppModel, testID, label string, onPress func()) core.Node {
	return core.View{
		Disabled: m.EditBusy.Get,
		TestID:   testID,
		Role:     core.RoleButton,
		Label:    label,
		Class:    "flex-row items-center gap-2 px-4 h-[40px] active:bg-gv-fill",
		OnPress:  func(core.PressEvent) { onPress() },
		Children: []core.Node{
			core.View{
				Class:    "w-[16px] h-[16px] rounded-full items-center justify-center bg-gv-accent",
				Children: []core.Node{icon(lucide.Plus(), 11, "text-white")},
			},
			core.Text{Class: "text-[13px] font-medium text-gv-accent", Content: label},
		},
	}
}

func editorCardFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.CardDetails(cx), card(
		formRow(locales.Cardholder(cx), draftInput(m, "editor-cardholder", locales.NameOnCard(cx), func(d *EditDraft) string { return d.Cardholder }, func(d *EditDraft, v string) { d.Cardholder = v })),
		formRow(locales.Brand(cx), draftInput(m, "editor-brand", locales.BrandPlaceholder(cx), func(d *EditDraft) string { return d.Brand }, func(d *EditDraft, v string) { d.Brand = v })),
		formRow(locales.CardNumberLabel(cx), draftInputMono(m, "editor-card-number", "1234 5678 9012 3456", func(d *EditDraft) string { return d.CardNumber }, func(d *EditDraft, v string) { d.CardNumber = v })),
		formRow(locales.Expiration(cx), core.View{
			Class: "flex-1 flex-row items-center gap-2",
			Children: []core.Node{
				flexed(draftInput(m, "editor-exp-month", locales.ExpiryMonthPlaceholder(cx), func(d *EditDraft) string { return d.ExpMonth }, func(d *EditDraft, v string) { d.ExpMonth = v })),
				core.Text{Class: "text-[13px] text-gv-fg3", Content: "/"},
				flexed(draftInput(m, "editor-exp-year", locales.ExpiryYearPlaceholder(cx), func(d *EditDraft) string { return d.ExpYear }, func(d *EditDraft, v string) { d.ExpYear = v })),
			},
		}),
		formRow(locales.SecurityCode(cx), draftInputMono(m, "editor-card-code", locales.SecurityCodePlaceholder(cx), func(d *EditDraft) string { return d.CardCode }, func(d *EditDraft, v string) { d.CardCode = v })),
	))
}

func editorIdentityFields(m *AppModel) core.Node {
	cx := m.Scope
	pair := func(a, b core.Node) core.Node {
		return core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{flexed(a), flexed(b)}}
	}
	return core.View{
		Class: "gap-5",
		Children: []core.Node{
			section(locales.Personal(cx), card(
				formRow(locales.Name(cx), pair(
					draftInput(m, "editor-first-name", locales.FirstName(cx), func(d *EditDraft) string { return d.FirstName }, func(d *EditDraft, v string) { d.FirstName = v }),
					draftInput(m, "editor-last-name", locales.LastName(cx), func(d *EditDraft) string { return d.LastName }, func(d *EditDraft, v string) { d.LastName = v }),
				)),
				formRow(locales.Company(cx), draftInput(m, "editor-company", locales.Company(cx), func(d *EditDraft) string { return d.Company }, func(d *EditDraft, v string) { d.Company = v })),
				formRow(locales.Email(cx), draftInput(m, "editor-ident-email", locales.EmailPlaceholder(cx), func(d *EditDraft) string { return d.Email }, func(d *EditDraft, v string) { d.Email = v })),
				formRow(locales.Phone(cx), draftInput(m, "editor-ident-phone", locales.PhonePlaceholder(cx), func(d *EditDraft) string { return d.Phone }, func(d *EditDraft, v string) { d.Phone = v })),
			)),
			section(locales.Address(cx), card(
				formRow(locales.Street(cx), draftInput(m, "editor-ident-addr", locales.StreetPlaceholder(cx), func(d *EditDraft) string { return d.Address1 }, func(d *EditDraft, v string) { d.Address1 = v })),
				formRow(locales.City(cx), draftInput(m, "editor-ident-city", locales.City(cx), func(d *EditDraft) string { return d.City }, func(d *EditDraft, v string) { d.City = v })),
				formRow(locales.StateZip(cx), pair(
					draftInput(m, "editor-ident-state", locales.StateRegion(cx), func(d *EditDraft) string { return d.State }, func(d *EditDraft, v string) { d.State = v }),
					draftInput(m, "editor-ident-postal", locales.PostalCode(cx), func(d *EditDraft) string { return d.PostalCode }, func(d *EditDraft, v string) { d.PostalCode = v }),
				)),
				formRow(locales.Country(cx), draftInput(m, "editor-ident-country", locales.Country(cx), func(d *EditDraft) string { return d.Country }, func(d *EditDraft, v string) { d.Country = v })),
			)),
		},
	}
}

func bankTypeOptions(cx *core.Scope, current string) []ui.Option[string] {
	opts := []ui.Option[string]{
		{Value: "", Label: "—"},
		{Value: "checking", Label: locales.BankTypeChecking(cx)},
		{Value: "savings", Label: locales.BankTypeSavings(cx)},
		{Value: "certificateOfDeposit", Label: locales.BankTypeCertificateOfDeposit(cx)},
		{Value: "lineOfCredit", Label: locales.BankTypeLineOfCredit(cx)},
		{Value: "investmentBrokerage", Label: locales.BankTypeInvestmentBrokerage(cx)},
		{Value: "moneyMarket", Label: locales.BankTypeMoneyMarket(cx)},
		{Value: "other", Label: locales.BankTypeOther(cx)},
	}
	for _, o := range opts {
		if o.Value == current {
			return opts
		}
	}
	return append(opts, ui.Option[string]{Value: current, Label: current})
}

func (d *EditDraft) recordFields() []api.FieldRef[string] {
	switch d.Type {
	case api.CipherTypeBankAccount:
		return d.BankAccount.Fields()
	case api.CipherTypeDriversLicense:
		return d.DriversLicense.Fields()
	case api.CipherTypePassport:
		return d.PassportDoc.Fields()
	}
	return nil
}

func editorRecordFields(cx *core.Scope, m *AppModel) core.Node {
	draft := m.EditDraft.GetUntracked()
	kind := draft.Type
	var rows []core.Node
	for i, f := range draft.recordFields() {
		label := recordFieldLabel(cx, f.Name)
		id := "editor-" + f.Name
		get := func() string {
			if d := m.EditDraft.Get(); d != nil && d.Type == kind {
				return *d.recordFields()[i].Value
			}
			return ""
		}
		set := func(v string) {
			m.MutateDraft(func(d *EditDraft) {
				if d.Type == kind {
					*d.recordFields()[i].Value = v
				}
			})
		}
		in := base.Input{Disabled: m.EditBusy.Get, TestID: id, Label: label, NoAutoCorrect: true, Value: get, OnChange: set}
		var control core.Node
		switch {
		case f.Name == "accountType":
			control = ui.Select[string]{
				TestID: id, Label: label, Style: core.Style{Width: core.Pct(100)},
				Options: bankTypeOptions(cx, *f.Value),
				Value:   get, OnChange: set, Disabled: m.EditBusy.Get,
			}
		case f.Secret:
			show := core.NewSignal(cx, false)
			cx.Cleanup(func() { show.Set(false) })
			control = m.passwordField(cx, in, editorFieldHeight, show, id+"-reveal")
		default:
			control = sizedInput(in, editorFieldHeight)
		}
		rows = append(rows, core.View{
			Class:    "gap-1 px-4 py-2",
			Children: []core.Node{core.Text{Class: "text-[12.5px] text-gv-fg2", Content: label}, control},
		})
	}
	return section(CipherTypeLabel(cx, kind), card(rows...))
}

func editorSSHKeyFields(m *AppModel) core.Node {
	cx := m.Scope
	keyInput := func(testID, placeholder string, multiline bool, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
		in := ui.Input{
			Disabled:    m.EditBusy.Get,
			TestID:      testID,
			Placeholder: placeholder,
			Multiline:   multiline,
			Class:       "font-mono",
			Value: func() string {
				if d := m.EditDraft.Get(); d != nil {
					return get(d)
				}
				return ""
			},
			OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { set(d, v) }) },
		}
		if multiline {
			in.Style = core.Style{MinHeight: core.Pt(120)}
		}
		return flexed(in)
	}
	return section(locales.TypeSSHKey(cx), card(
		formRow(locales.PrivateKey(cx), keyInput("editor-ssh-private", "-----BEGIN OPENSSH PRIVATE KEY-----", true,
			func(d *EditDraft) string { return d.SSHPrivate },
			func(d *EditDraft, v string) {
				d.SSHPrivate = v
				if k, err := gen.InspectSSHPrivateKey(v, sshKeyComment(d)); err == nil {
					d.SSHPublic, d.SSHFinger = k.PublicKey, k.KeyFingerprint
				}
			})),
		formRow(locales.PublicKey(cx), keyInput("editor-ssh-public", "ssh-ed25519 AAAA…", false,
			func(d *EditDraft) string { return d.SSHPublic }, func(d *EditDraft, v string) { d.SSHPublic = v })),
		formRow(locales.Fingerprint(cx), keyInput("editor-ssh-fingerprint", "SHA256:…", false,
			func(d *EditDraft) string { return d.SSHFinger }, func(d *EditDraft, v string) { d.SSHFinger = v })),
		core.View{
			Class: "flex-row items-center justify-end px-4 py-2",
			Children: []core.Node{
				ui.Button{
					Disabled: m.EditBusy.Get,
					TestID:   "editor-ssh-generate",
					Text:     locales.GenerateSSHKey(cx),
					Icon:     lucide.WandSparkles,
					Variant:  ui.ButtonSecondary,
					OnPress:  m.GenerateDraftSSHKey,
				},
			},
		},
	))
}

func sshKeyComment(d *EditDraft) string {
	return strings.TrimSpace(d.Name)
}

func (m *AppModel) GenerateDraftSSHKey() {
	d := m.EditDraft.Get()
	if d == nil {
		return
	}
	k, err := gen.GenerateEd25519SSHKey(sshKeyComment(d))
	if err != nil {
		m.EditError.Set(locales.SshKeyGenerateFailed(m.Scope, m.errorText(err)))
		return
	}
	m.MutateDraft(func(d *EditDraft) {
		d.SSHPrivate, d.SSHPublic, d.SSHFinger = k.PrivateKey, k.PublicKey, k.KeyFingerprint
	})
}

func editorCustomFieldsSection(cx *core.Scope, m *AppModel) core.Node {
	fields := &fieldEditor{
		cx: cx, m: m,
		count: draftCount(cx, m, func(d *EditDraft) int { return len(d.Fields) }),
	}
	rows := core.EachFunc(func() []EditFieldDraft {
		if d := m.EditDraft.Get(); d != nil {
			return d.Fields
		}
		return nil
	}, func(f EditFieldDraft) int { return f.rowID },
		func(a, b EditFieldDraft) bool { return a == b }, fields.row)

	add := addRow(m, "editor-add-field", locales.AddField(cx), func() {
		m.MutateDraft(func(d *EditDraft) {
			fields.adding = true
			d.appendField(EditFieldDraft{})
		})
	})
	return section(locales.CustomFields(cx), card(core.Group{rows, add}))
}

func (ed *fieldEditor) row(cx *core.Scope, field func() EditFieldDraft, index func() int) core.Node {
	m := ed.m
	row := &editorFieldRow{id: field().rowID, index: index}
	prefix := fmt.Sprintf("editor-field-%d-", row.id)
	kind := core.NewMemo(cx, func() int { return field().Type })
	change := func(fn func(*EditFieldDraft)) {
		m.MutateDraft(func(d *EditDraft) {
			if i := d.fieldIndex(row.id); i >= 0 {
				fn(&d.Fields[i])
			}
		})
	}
	input := func(cx *core.Scope, part, label string, get func() string, set func(*EditFieldDraft, string)) base.Input {
		in := base.Input{
			TestID: prefix + part, Label: label, Placeholder: label,
			Disabled: m.EditBusy.Get, NoAutoCorrect: true, Value: get,
			OnChange: func(v string) { change(func(f *EditFieldDraft) { set(f, v) }) },
		}
		ed.trackComposition(cx, &in)
		return in
	}
	name := input(cx, "name", locales.FieldName(cx), func() string { return field().Name },
		func(f *EditFieldDraft, v string) { f.Name = v })
	name.AutoFocus = ed.adding
	ed.adding = false

	value := core.Dynamic(func(cx *core.Scope) core.Node {
		label := locales.FieldValue(cx)
		if kind.Get() == 2 {
			return ui.Switch{
				TestID: prefix + "value", Label: label, Disabled: m.EditBusy.Get,
				Checked:  func() bool { return strings.EqualFold(field().Value, "true") },
				OnChange: func(v bool) { change(func(f *EditFieldDraft) { f.Value = strconv.FormatBool(v) }) },
			}
		}
		in := input(cx, "value", label, func() string { return field().Value },
			func(f *EditFieldDraft, v string) { f.Value = v })
		if kind.Get() == 1 {
			return m.passwordField(cx, in, editorFieldHeight, core.NewSignal(cx, false), prefix+"reveal")
		}
		return sizedInput(in, editorFieldHeight)
	})

	options := []ui.Option[int]{
		{Value: 0, Label: locales.FieldTypeText(cx)},
		{Value: 1, Label: locales.FieldTypeHidden(cx)},
	}
	// Show existing Boolean and Linked types without offering a conversion
	// that would need a new value or a link target.
	switch field().Type {
	case 2:
		options = append(options, ui.Option[int]{Value: 2, Label: locales.FieldTypeBoolean(cx)})
	case 3:
		options = append(options, ui.Option[int]{Value: 3, Label: locales.FieldTypeLinked(cx)})
	}
	view := core.View{
		Ref: &row.ref, TestID: prefix + "row",
		ClassFunc: func() string {
			const base = "relative flex-row items-center gap-2 pr-2 py-2 "
			if ed.count.Get() > 1 {
				return base + "pl-2"
			}
			return base + "pl-4"
		},
		Children: []core.Node{
			// Rebuild only the grips on count changes to cancel an active drag.
			// Otherwise a removed target can drop onto the row that replaced it.
			core.Dynamic(func(cx *core.Scope) core.Node {
				if ed.count.Get() < 2 {
					return nil
				}
				return ed.grip(cx, row, prefix+"grip")
			}),
			ui.Select[int]{
				TestID: prefix + "type", Label: locales.Type(cx), Disabled: m.EditBusy.Get,
				Style: core.Style{Width: core.Pt(92)}, Options: options, Value: kind.Get,
				OnChange: func(t int) { change(func(f *EditFieldDraft) { f.Type = t }) },
			},
			flexed(sizedInput(name, editorFieldHeight)),
			flexed(value),
			removeButton(cx, m, locales.RemoveField(cx), func() {
				m.MutateDraft(func(d *EditDraft) {
					if i := d.fieldIndex(row.id); i >= 0 {
						d.Fields = slices.Delete(d.Fields, i, i+1)
					}
				})
			}),
			core.View{Class: "absolute bottom-0 left-4 right-0 h-px bg-gv-line-soft"},
		},
	}
	return ed.dropTarget(cx, row, view)
}

// usernameField is the login's username input with the button that opens
// the username generator inside its rim.
func usernameField(cx *core.Scope, m *AppModel) core.Node {
	return core.View{
		Class: "relative",
		Children: []core.Node{
			sizedInput(base.Input{
				Disabled:      m.EditBusy.Get,
				TestID:        "editor-username",
				Placeholder:   locales.EmailPlaceholder(cx),
				NoAutoCorrect: true,
				Value: func() string {
					if d := m.EditDraft.Get(); d != nil {
						return d.Username
					}
					return ""
				},
				OnChange: func(v string) { m.MutateDraft(func(d *EditDraft) { d.Username = v }) },
				Style:    core.Style{Padding: core.Edges{Left: 10, Right: 34}},
			}, editorFieldHeight),
			core.View{
				Class: "absolute right-1 top-0 bottom-0 flex-row items-center",
				Children: []core.Node{
					ui.Button{
						Disabled: m.EditBusy.Get,
						TestID:   "editor-generate-username",
						Icon:     lucide.WandSparkles,
						Label:    locales.GenerateUsername(cx),
						Variant:  ui.ButtonGhost,
						Side:     editorFieldHeight - 8,
						IconSize: 13,
						Tint:     func() core.Color { return themeColor(cx, "gv-accent") },
						OnPress:  m.OpenUsernameGenerator,
					},
				},
			},
		},
	}
}

func draftInput(m *AppModel, testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return draftField(m, base.Input{TestID: testID, Placeholder: placeholder}, get, set)
}

func draftInputMono(m *AppModel, testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return draftField(m, base.Input{TestID: testID, Placeholder: placeholder, Class: "font-mono"}, get, set)
}

func draftField(m *AppModel, in base.Input, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	in.NoAutoCorrect = true
	in.Disabled = m.EditBusy.Get
	in.Value = func() string {
		if d := m.EditDraft.Get(); d != nil {
			return get(d)
		}
		return ""
	}
	in.OnChange = func(v string) {
		m.MutateDraft(func(d *EditDraft) { set(d, v) })
	}
	return flexed(sizedInput(in, editorFieldHeight))
}
