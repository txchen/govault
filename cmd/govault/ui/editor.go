package ui

import (
	"fmt"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/gen"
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
				Class: "flex-row items-center gap-3 px-7 h-[60px] border-b border-gv-line",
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
									formRow(locales.Name(cx), draftInput(m, "editor-name", locales.Required(cx), func(d *EditDraft) string { return d.Name }, func(d *EditDraft, v string) { d.Name = v })),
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
								case api.CipherTypeBankAccount:
									return editorBankAccountFields(m)
								case api.CipherTypeDriversLicense:
									return editorDriversLicenseFields(m)
								case api.CipherTypePassport:
									return editorPassportFields(m)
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
	uriCount := draftCount(cx, m, func(d *EditDraft) int { return len(d.URIs) })
	return core.View{
		Class: "gap-5",
		Children: []core.Node{
			section(locales.Credentials(cx), card(
				formRow(locales.Username(cx), flexed(usernameField(cx, m))),
				formRow(locales.Password(cx), flexed(passwordField(cx, base.Input{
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
				rows := make([]core.Node, 0, n+1)
				for i := range n {
					idx := i
					rows = append(rows, core.View{
						Class: "flex-row items-center gap-2 pl-4 pr-2 py-2",
						Children: []core.Node{
							icon(lucide.Globe(), 14, "text-gv-fg3"),
							flexed(sizedInput(base.Input{
								Disabled:      m.EditBusy.Get,
								TestID:        fmt.Sprintf("editor-uri-%d", idx),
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
							}, editorFieldHeight)),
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
					m.MutateDraft(func(d *EditDraft) { d.URIs = append(d.URIs, EditURIDraft{}) })
				}))
				return card(rows...)
			})),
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

func editorBankAccountFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.TypeBankAccount(cx), card(
		formRow(locales.BankName(cx), draftInput(m, "editor-bank-name", locales.BankName(cx), func(d *EditDraft) string { return d.BankName }, func(d *EditDraft, v string) { d.BankName = v })),
		formRow(locales.NameOnAccount(cx), draftInput(m, "editor-bank-name-on-account", locales.NameOnAccount(cx), func(d *EditDraft) string { return d.NameOnAccount }, func(d *EditDraft, v string) { d.NameOnAccount = v })),
		formRow(locales.AccountType(cx), draftInput(m, "editor-bank-account-type", locales.AccountType(cx), func(d *EditDraft) string { return d.AccountType }, func(d *EditDraft, v string) { d.AccountType = v })),
		formRow(locales.AccountNumber(cx), draftInputMono(m, "editor-bank-account-number", locales.AccountNumber(cx), func(d *EditDraft) string { return d.AccountNumber }, func(d *EditDraft, v string) { d.AccountNumber = v })),
		formRow(locales.RoutingNumber(cx), draftInputMono(m, "editor-bank-routing-number", locales.RoutingNumber(cx), func(d *EditDraft) string { return d.RoutingNumber }, func(d *EditDraft, v string) { d.RoutingNumber = v })),
		formRow(locales.BranchNumber(cx), draftInputMono(m, "editor-bank-branch-number", locales.BranchNumber(cx), func(d *EditDraft) string { return d.BranchNumber }, func(d *EditDraft, v string) { d.BranchNumber = v })),
		formRow(locales.Pin(cx), draftInputMono(m, "editor-bank-pin", locales.Pin(cx), func(d *EditDraft) string { return d.BankPin }, func(d *EditDraft, v string) { d.BankPin = v })),
		formRow(locales.SwiftCode(cx), draftInputMono(m, "editor-bank-swift", locales.SwiftCode(cx), func(d *EditDraft) string { return d.SwiftCode }, func(d *EditDraft, v string) { d.SwiftCode = v })),
		formRow(locales.Iban(cx), draftInputMono(m, "editor-bank-iban", locales.Iban(cx), func(d *EditDraft) string { return d.IBAN }, func(d *EditDraft, v string) { d.IBAN = v })),
		formRow(locales.BankContactPhone(cx), draftInput(m, "editor-bank-phone", locales.BankContactPhone(cx), func(d *EditDraft) string { return d.BankPhone }, func(d *EditDraft, v string) { d.BankPhone = v })),
	))
}

func editorDriversLicenseFields(m *AppModel) core.Node {
	cx := m.Scope
	pair := func(a, b core.Node) core.Node {
		return core.View{Class: "flex-1 flex-row items-center gap-2", Children: []core.Node{flexed(a), flexed(b)}}
	}
	return section(locales.TypeDriversLicense(cx), card(
		formRow(locales.Name(cx), pair(
			draftInput(m, "editor-lic-first-name", locales.FirstName(cx), func(d *EditDraft) string { return d.FirstName }, func(d *EditDraft, v string) { d.FirstName = v }),
			draftInput(m, "editor-lic-last-name", locales.LastName(cx), func(d *EditDraft) string { return d.LastName }, func(d *EditDraft, v string) { d.LastName = v }),
		)),
		formRow(locales.MiddleName(cx), draftInput(m, "editor-lic-middle-name", locales.MiddleName(cx), func(d *EditDraft) string { return d.MiddleName }, func(d *EditDraft, v string) { d.MiddleName = v })),
		formRow(locales.DateOfBirth(cx), draftInputMono(m, "editor-lic-dob", "1990-01-15", func(d *EditDraft) string { return d.LicDateOfBirth }, func(d *EditDraft, v string) { d.LicDateOfBirth = v })),
		formRow(locales.LicenseNumber(cx), draftInputMono(m, "editor-lic-number", locales.LicenseNumber(cx), func(d *EditDraft) string { return d.License }, func(d *EditDraft, v string) { d.License = v })),
		formRow(locales.IssuingCountry(cx), draftInput(m, "editor-lic-country", locales.IssuingCountry(cx), func(d *EditDraft) string { return d.LicIssuingCountry }, func(d *EditDraft, v string) { d.LicIssuingCountry = v })),
		formRow(locales.IssuingState(cx), draftInput(m, "editor-lic-state", locales.IssuingState(cx), func(d *EditDraft) string { return d.LicIssuingState }, func(d *EditDraft, v string) { d.LicIssuingState = v })),
		formRow(locales.IssueDate(cx), draftInputMono(m, "editor-lic-issue-date", "2020-06-01", func(d *EditDraft) string { return d.LicIssueDate }, func(d *EditDraft, v string) { d.LicIssueDate = v })),
		formRow(locales.ExpirationDate(cx), draftInputMono(m, "editor-lic-expiration", "2028-06-01", func(d *EditDraft) string { return d.LicExpirationDate }, func(d *EditDraft, v string) { d.LicExpirationDate = v })),
		formRow(locales.IssuingAuthority(cx), draftInput(m, "editor-lic-authority", locales.IssuingAuthority(cx), func(d *EditDraft) string { return d.LicIssuingAuthority }, func(d *EditDraft, v string) { d.LicIssuingAuthority = v })),
		formRow(locales.LicenseClass(cx), draftInput(m, "editor-lic-class", locales.LicenseClass(cx), func(d *EditDraft) string { return d.LicLicenseClass }, func(d *EditDraft, v string) { d.LicLicenseClass = v })),
	))
}

func editorPassportFields(m *AppModel) core.Node {
	cx := m.Scope
	return section(locales.TypePassport(cx), card(
		formRow(locales.Surname(cx), draftInput(m, "editor-pass-surname", locales.Surname(cx), func(d *EditDraft) string { return d.PassSurname }, func(d *EditDraft, v string) { d.PassSurname = v })),
		formRow(locales.GivenName(cx), draftInput(m, "editor-pass-given-name", locales.GivenName(cx), func(d *EditDraft) string { return d.PassGivenName }, func(d *EditDraft, v string) { d.PassGivenName = v })),
		formRow(locales.DateOfBirth(cx), draftInputMono(m, "editor-pass-dob", "1990-01-15", func(d *EditDraft) string { return d.PassDateOfBirth }, func(d *EditDraft, v string) { d.PassDateOfBirth = v })),
		formRow(locales.Sex(cx), draftInput(m, "editor-pass-sex", locales.Sex(cx), func(d *EditDraft) string { return d.PassSex }, func(d *EditDraft, v string) { d.PassSex = v })),
		formRow(locales.PassportType(cx), draftInput(m, "editor-pass-type", locales.PassportType(cx), func(d *EditDraft) string { return d.PassType }, func(d *EditDraft, v string) { d.PassType = v })),
		formRow(locales.BirthPlace(cx), draftInput(m, "editor-pass-birth-place", locales.BirthPlace(cx), func(d *EditDraft) string { return d.PassBirthPlace }, func(d *EditDraft, v string) { d.PassBirthPlace = v })),
		formRow(locales.Nationality(cx), draftInput(m, "editor-pass-nationality", locales.Nationality(cx), func(d *EditDraft) string { return d.PassNationality }, func(d *EditDraft, v string) { d.PassNationality = v })),
		formRow(locales.IssuingCountry(cx), draftInput(m, "editor-pass-country", locales.IssuingCountry(cx), func(d *EditDraft) string { return d.PassIssuingCountry }, func(d *EditDraft, v string) { d.PassIssuingCountry = v })),
		formRow(locales.PassportNumber(cx), draftInputMono(m, "editor-pass-number", locales.PassportNumber(cx), func(d *EditDraft) string { return d.Passport }, func(d *EditDraft, v string) { d.Passport = v })),
		formRow(locales.NationalIdentificationNumber(cx), draftInputMono(m, "editor-pass-national-id", locales.NationalIdentificationNumber(cx), func(d *EditDraft) string { return d.PassNationalID }, func(d *EditDraft, v string) { d.PassNationalID = v })),
		formRow(locales.IssuingAuthority(cx), draftInput(m, "editor-pass-authority", locales.IssuingAuthority(cx), func(d *EditDraft) string { return d.PassIssuingAuthority }, func(d *EditDraft, v string) { d.PassIssuingAuthority = v })),
		formRow(locales.IssueDate(cx), draftInputMono(m, "editor-pass-issue-date", "2020-06-01", func(d *EditDraft) string { return d.PassIssueDate }, func(d *EditDraft, v string) { d.PassIssueDate = v })),
		formRow(locales.ExpirationDate(cx), draftInputMono(m, "editor-pass-expiration", "2030-06-01", func(d *EditDraft) string { return d.PassExpirationDate }, func(d *EditDraft, v string) { d.PassExpirationDate = v })),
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
	fieldCount := draftCount(cx, m, func(d *EditDraft) int { return len(d.Fields) })
	return section(locales.CustomFields(cx), core.Dynamic(func(cx *core.Scope) core.Node {
		n := fieldCount.Get()
		rows := make([]core.Node, 0, n+1)
		for i := range n {
			idx := i
			field := func(get func(EditFieldDraft) string, set func(*EditFieldDraft, string), placeholder string) core.Node {
				return flexed(sizedInput(base.Input{
					Disabled:      m.EditBusy.Get,
					Placeholder:   placeholder,
					NoAutoCorrect: true,
					Value: func() string {
						cur := m.EditDraft.Get()
						if cur == nil || idx >= len(cur.Fields) {
							return ""
						}
						return get(cur.Fields[idx])
					},
					OnChange: func(v string) {
						m.MutateDraft(func(d *EditDraft) {
							if idx < len(d.Fields) {
								set(&d.Fields[idx], v)
							}
						})
					},
				}, editorFieldHeight))
			}
			rows = append(rows, core.View{
				Class: "flex-row items-center gap-2 pl-4 pr-2 py-2",
				Children: []core.Node{
					ui.Select[int]{
						Disabled: m.EditBusy.Get,
						Style:    core.Style{Width: core.Pt(92)},
						Options: []ui.Option[int]{
							{Value: 0, Label: locales.FieldTypeText(cx)},
							{Value: 1, Label: locales.FieldTypeHidden(cx)},
						},
						Value: func() int {
							cur := m.EditDraft.Get()
							if cur == nil || idx >= len(cur.Fields) {
								return 0
							}
							return cur.Fields[idx].Type
						},
						OnChange: func(t int) {
							m.MutateDraft(func(d *EditDraft) {
								if idx < len(d.Fields) {
									d.Fields[idx].Type = t
								}
							})
						},
					},
					field(func(f EditFieldDraft) string { return f.Name }, func(f *EditFieldDraft, v string) { f.Name = v }, locales.FieldName(cx)),
					field(func(f EditFieldDraft) string { return f.Value }, func(f *EditFieldDraft, v string) { f.Value = v }, locales.FieldValue(cx)),
					removeButton(cx, m, locales.RemoveField(cx), func() {
						m.MutateDraft(func(d *EditDraft) {
							if idx < len(d.Fields) {
								d.Fields = append(d.Fields[:idx], d.Fields[idx+1:]...)
							}
						})
					}),
				},
			})
		}
		rows = append(rows, addRow(m, "editor-add-field", locales.AddField(cx), func() {
			m.MutateDraft(func(d *EditDraft) { d.Fields = append(d.Fields, EditFieldDraft{Type: 0}) })
		}))
		return card(rows...)
	}))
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
	return draftInputClass(m, testID, placeholder, "", get, set)
}

func draftInputMono(m *AppModel, testID, placeholder string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return draftInputClass(m, testID, placeholder, "font-mono", get, set)
}

func draftInputClass(m *AppModel, testID, placeholder, class string, get func(*EditDraft) string, set func(*EditDraft, string)) core.Node {
	return flexed(sizedInput(base.Input{
		TestID:        testID,
		Class:         class,
		Placeholder:   placeholder,
		NoAutoCorrect: true,
		Value: func() string {
			if d := m.EditDraft.Get(); d != nil {
				return get(d)
			}
			return ""
		},
		OnChange: func(v string) {
			m.MutateDraft(func(d *EditDraft) { set(d, v) })
		},
		Disabled: m.EditBusy.Get,
	}, editorFieldHeight))
}
