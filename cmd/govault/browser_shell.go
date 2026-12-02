package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/nsgo-dev/nsgo/ui"
	"github.com/txchen/govault/cmd/govault/locales"

	govaultui "github.com/txchen/govault/cmd/govault/ui"
	"github.com/txchen/govault/internal/browserbridge"
	"github.com/txchen/govault/internal/vaultcore/state"
)

// browserUI waits for a UI-thread decision without holding service or bridge
// locks. Disconnect, session change and timeout invalidate late callbacks.
func (s *DesktopShell) browserUI(ctx context.Context, show func(context.Context, func(bool))) bool {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	done := make(chan bool, 1)
	s.scope.Post(func() {
		if ctx.Err() == nil {
			show(ctx, func(ok bool) {
				select {
				case done <- ok:
				default:
				}
			})
		}
	})
	select {
	case <-ctx.Done():
		return false
	case ok := <-done:
		return ok && ctx.Err() == nil
	}
}

func (s *DesktopShell) browserHooks() *govaultui.BrowserHooks {
	m := browserManifests{s.dataDir}
	b := &browserBridge{path: filepath.Join(s.dataDir, browserbridge.HostName+"-pairings.json"), svc: s.service}
	b.approve = func(ctx context.Context, g browserGrant, code string) bool {
		return s.browserUI(ctx, func(ctx context.Context, answer func(bool)) {
			s.OpenMainWindow()
			req := &govaultui.BrowserPairRequest{Identity: g.Identity, Account: g.AccountLabel + " — " + g.Account.ServerOrigin, Code: code, Respond: answer}
			s.model.BrowserPair.Set(req)
			context.AfterFunc(ctx, func() {
				s.scope.Post(func() {
					if s.model.BrowserPair.Get() == req {
						s.model.BrowserPair.Set(nil)
					}
				})
			})
		})
	}
	b.prompt = func(ctx context.Context, id string) bool {
		return s.browserUI(ctx, func(ctx context.Context, answer func(bool)) { s.OpenMainWindow(); s.model.BrowserReprompt(ctx, answer) })
	}
	b.unlock = func(ctx context.Context, want state.BrowserAccount) bool {
		return s.browserUI(ctx, func(_ context.Context, answer func(bool)) {
			active, _, st, _ := s.service.BrowserStatus()
			if active != want || s.model.Prefs.Get().AccountID != want.ID || st != state.StatusLocked {
				answer(false)
				return
			}
			s.OpenMainWindow()
			answer(true)
		})
	}
	b.changed = func() { s.scope.Post(func() { s.model.BrowserRevision.Set(s.model.BrowserRevision.Get() + 1) }) }
	b.methods = func(ctx context.Context, want state.BrowserAccount) []string {
		done := make(chan []string, 1)
		s.scope.Post(func() {
			active, _, _, _ := s.service.BrowserStatus()
			if active == want && s.model.Prefs.Get().AccountID == want.ID {
				done <- s.model.BrowserUnlockMethods()
			} else {
				done <- []string{}
			}
		})
		select {
		case methods := <-done:
			return methods
		case <-ctx.Done():
			return []string{}
		}
	}
	s.scope.Cleanup(b.stop)
	statuses := map[string]string{}
	disabling := false // UI-thread only; registrations cannot be repaired before removal finishes.
	remove := func(id string) error {
		work := b.beginRemoval(id)
		go func() {
			err := work()
			if id == "" {
				_, e := m.apply(false)
				err = errors.Join(err, e)
			}
			s.scope.Post(func() {
				if id == "" {
					disabling = false
				}
				if err != nil {
					s.model.ShowToast(ui.ToastError, locales.BrowserUnavailable(s.scope), "")
				}
				s.model.BrowserRevision.Set(s.model.BrowserRevision.Get() + 1)
			})
		}()
		return nil
	}
	return &govaultui.BrowserHooks{Configure: func(on bool) error {
		if disabling {
			return errors.New("browser registrations being removed")
		}
		if !on {
			disabling = true
			statuses = nil
			return remove("")
		}
		if err := b.start(); err != nil {
			return err
		}
		var err error
		statuses, err = m.apply(true)
		if err != nil {
			b.stop()
		}
		return err
	}, Registrations: func() map[string]string { return statuses }, Clients: func() map[string]string {
		// Settings only displays labels. Do not query the OS credential store
		// while rendering; browser authorization independently verifies the origin.
		p := s.model.Prefs.Get()
		account := state.BrowserAccountForDisplay(p.AccountID, p.ServerURL)
		b.mu.Lock()
		defer b.mu.Unlock()
		out := map[string]string{}
		for _, g := range b.grants {
			if !g.PairedAt.IsZero() && g.Account == account {
				out[g.ID] = g.Label
			}
		}
		return out
	}, Pair: b.openWindow, Revoke: remove}
}
