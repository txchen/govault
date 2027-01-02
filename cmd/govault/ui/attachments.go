package ui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
	"github.com/txchen/govault/internal/vaultcore/privatefile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const attachmentUploadBusy = "upload"

func (m *AppModel) CanModifyAttachments(c *state.Cipher) bool {
	return c != nil && c.DeletedDate == nil && !m.CipherReadOnly(c) && !m.PasswordHidden(c) && m.SyncState.Get() != SyncOffline
}

func (m *AppModel) applyCipherUpdate(c *state.Cipher) {
	m.RefreshVaultData()
	if c != nil && m.SelectedID.Get() == c.ID {
		m.ActiveCipher.Set(c)
	}
}

func (m *AppModel) CanDownloadAttachments(c *state.Cipher) bool {
	return c != nil && !m.PasswordHidden(c)
}

// DownloadAttachment decrypts the attachment and writes it where the user
// chooses. The destination is only replaced, atomically, once the plaintext
// sits in a private 0600 temporary file beside it and the vault is still
// unlocked; a failed or revoked save leaves an existing file untouched.
func (m *AppModel) DownloadAttachment(cx *core.Scope, c *state.Cipher, att state.Attachment) {
	if !m.CanDownloadAttachments(c) || m.AttachmentBusy.Get() != "" {
		return
	}
	m.GateReprompt(cx, c, RepromptDownloadAttachment, func() {
		m.ResetIdleTimer()
		m.AttachmentBusy.Set(att.ID)
		gen := m.LockGeneration()
		cipherID := c.ID
		go func() {
			data, name, err := m.Core.DownloadAttachment(context.Background(), cipherID, att.ID)
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					crypto.ZeroBytes(data)
					return
				}
				m.AttachmentBusy.Set("")
				if err != nil {
					m.ShowToast(ui.ToastError, locales.DownloadFailed(cx), m.errorText(err))
					return
				}
				if name == "" {
					name = att.FileName
				}
				m.choosePrivateFile(gen, name, data, locales.SaveFailed(cx), func(path string) {
					m.ShowToast(ui.ToastSuccess, locales.AttachmentSaved(cx), filepath.Base(path))
				})
			})
		}()
	})
}

func (m *AppModel) choosePrivateFile(gen uint64, name string, data []byte, failure string, saved func(string)) {
	cx := m.navScope()
	finish := m.beginNativePrompt(cx)
	cx.ChooseSaveDestination(core.SaveOptions{Name: name}, func(path string, err error) {
		finish()
		if err != nil || path == "" || !m.StillUnlocked(gen) {
			crypto.ZeroBytes(data)
			if err != nil {
				m.ShowToast(ui.ToastError, failure, m.errorText(err))
			}
			return
		}
		go func() {
			published, err := m.savePrivateFile(gen, path, data)
			m.Scope.Post(func() {
				if err != nil {
					m.ShowToast(ui.ToastError, failure, m.errorText(err))
				} else if published {
					saved(path)
				}
			})
		}()
	})
}

func (m *AppModel) savePrivateFile(gen uint64, path string, data []byte) (bool, error) {
	defer crypto.ZeroBytes(data)
	tmp, err := privatefile.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return false, err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	return m.publishIfUnlocked(gen, func() error { return os.Rename(tmpPath, path) })
}

func (m *AppModel) AttachFile(cx *core.Scope, c *state.Cipher) {
	if !m.CanModifyAttachments(c) || m.AttachmentBusy.Get() != "" {
		return
	}
	m.ResetIdleTimer()
	cipherID := c.ID
	finish := m.beginNativePrompt(cx)
	cx.PickFiles(core.PickFilesOptions{Title: locales.AttachFile(cx), Button: locales.AttachButton(cx)}, func(files []core.File, err error) {
		finish()
		if err != nil {
			m.ShowToast(ui.ToastError, locales.CouldNotOpenFile(cx), m.errorText(err))
			return
		}
		if len(files) == 0 {
			return
		}
		f := files[0]
		if f.Size > api.MaxAttachmentSize {
			m.ShowToast(ui.ToastError, locales.FileTooLarge(cx), locales.AttachmentLimit(cx))
			return
		}
		m.AttachmentBusy.Set(attachmentUploadBusy)
		gen := m.LockGeneration()
		go func() {
			updated, err := uploadPickedFile(m.Core, cipherID, f)
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					return
				}
				m.AttachmentBusy.Set("")
				// The server has the attachment even when its local copy
				// failed; uploading again would attach it twice.
				var lc *state.LocalCopyError
				if err != nil && !errors.As(err, &lc) {
					m.ShowToast(ui.ToastError, locales.UploadFailed(cx), m.errorText(err))
					return
				}
				if updated == nil && lc != nil {
					updated = lc.Cipher
				}
				m.applyCipherUpdate(updated)
				if lc != nil {
					m.ShowLocalCopyWarning(locales.FileAttached(cx))
					return
				}
				m.ShowToast(ui.ToastSuccess, locales.FileAttached(cx), f.Name)
			})
		}()
	})
}

func uploadPickedFile(svc state.VaultService, cipherID string, f core.File) (*state.Cipher, error) {
	if f.Temporary && f.Path != "" {
		defer os.Remove(f.Path)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(rc, api.MaxAttachmentSize+1))
	_ = rc.Close()
	defer crypto.ZeroBytes(data)
	if err != nil {
		return nil, err
	}
	if len(data) > api.MaxAttachmentSize {
		return nil, api.ErrAttachmentTooLarge
	}
	return svc.UploadAttachment(context.Background(), cipherID, f.Name, data)
}

func (m *AppModel) DeleteAttachment(cx *core.Scope, c *state.Cipher, att state.Attachment) {
	if !m.CanModifyAttachments(c) || m.AttachmentBusy.Get() != "" {
		return
	}
	cipherID := c.ID
	m.showAlert(cx, core.AlertConfig{
		Title:   locales.DeleteAttachmentTitle(cx),
		Message: locales.DeleteAttachmentMessage(cx, att.FileName),
		Actions: []core.AlertAction{
			{Label: locales.Cancel(cx), Role: core.AlertCancel},
			{Label: locales.Delete(cx), Role: core.AlertDestructive},
		},
		Cancelable: true,
	}, func(idx int) {
		if idx != 1 {
			return
		}
		m.AttachmentBusy.Set(att.ID)
		gen := m.LockGeneration()
		go func() {
			updated, err := m.Core.DeleteAttachment(context.Background(), cipherID, att.ID)
			m.Scope.Post(func() {
				if !m.StillUnlocked(gen) {
					return
				}
				m.AttachmentBusy.Set("")
				var lc *state.LocalCopyError
				if err != nil && !errors.As(err, &lc) {
					m.ShowToast(ui.ToastError, locales.DeleteFailed(cx), m.errorText(err))
					return
				}
				if updated == nil && lc != nil {
					updated = lc.Cipher
				}
				m.applyCipherUpdate(updated)
				if lc != nil {
					m.ShowLocalCopyWarning(locales.AttachmentDeleted(cx))
					return
				}
				m.ShowToast(ui.ToastInfo, locales.AttachmentDeleted(cx), "")
			})
		}()
	})
}

func attachmentSizeLabel(cx *core.Scope, a state.Attachment) string {
	if a.Size > 0 || a.SizeName == "" {
		return formatByteSize(cx, a.Size)
	}
	return a.SizeName
}

func attachmentsSection(cx *core.Scope, m *AppModel, c *state.Cipher) core.Node {
	canModify := m.CanModifyAttachments(c)
	if len(c.Attachments) == 0 && !canModify {
		return nil
	}
	busy := func(id string) func() bool { return func() bool { return m.AttachmentBusy.Get() == id } }
	rows := make([]core.Node, 0, len(c.Attachments)+1)
	for i, a := range c.Attachments {
		att := a
		var actions []core.Node
		if m.CanDownloadAttachments(c) {
			actions = append(actions, ui.Button{
				TestID:   fmt.Sprintf("detail-attachment-download-%d", i),
				Icon:     lucide.Download,
				Label:    locales.DownloadFile(cx, att.FileName),
				Variant:  ui.ButtonGhost,
				Side:     28,
				IconSize: 14,
				Busy:     busy(att.ID),
				Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
				OnPress:  func() { m.DownloadAttachment(cx, c, att) },
			})
		}
		if canModify {
			actions = append(actions, ui.Button{
				TestID:   fmt.Sprintf("detail-attachment-delete-%d", i),
				Icon:     lucide.Trash,
				Label:    locales.DeleteFile(cx, att.FileName),
				Variant:  ui.ButtonGhost,
				Side:     28,
				IconSize: 14,
				Tint:     func() core.Color { return themeColor(cx, "gv-fg2") },
				OnPress:  func() { m.DeleteAttachment(cx, c, att) },
			})
		}
		rows = append(rows, core.View{
			TestID: "detail-attachment",
			Class:  "flex-row items-center gap-3 pl-4 pr-2.5 py-2 min-h-[48px]",
			Children: []core.Node{
				icon(lucide.Paperclip(), 14, "text-gv-fg3"),
				core.View{
					Class: "flex-1 gap-[2px] overflow-hidden",
					Children: []core.Node{
						core.Text{MaxLines: 1, Class: "text-[13.5px] text-gv-fg", Content: att.FileName},
						core.Text{Class: "text-[11.5px] text-gv-fg3 tabular-nums", Content: attachmentSizeLabel(cx, att)},
					},
				},
				core.View{Class: "flex-row items-center gap-0.5", Children: actions},
			},
		})
	}
	if canModify {
		rows = append(rows, core.View{
			Class: "flex-row items-center px-2.5 py-1.5",
			Children: []core.Node{
				ui.Button{
					TestID:  "detail-attach-file",
					Text:    locales.AttachFile(cx),
					Icon:    lucide.Plus,
					Variant: ui.ButtonGhost,
					Size:    ui.SizeSmall,
					Busy:    busy(attachmentUploadBusy),
					OnPress: func() { m.AttachFile(cx, c) },
				},
			},
		})
	}
	return section(locales.Attachments(cx), card(rows...))
}
