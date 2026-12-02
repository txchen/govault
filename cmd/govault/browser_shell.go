package main

import (
	"context"
	"errors"
	"path/filepath"
	"time"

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
	return &govaultui.BrowserHooks{Configure: func(on bool) error {
		var cleanupErr error
		if on {
			if err := b.start(); err != nil {
				return err
			}
		} else {
			cleanupErr = b.disable()
		}
		var err error
		statuses, err = m.apply(on)
		if err != nil && on {
			b.stop()
		}
		return errors.Join(cleanupErr, err)
	}, Registrations: func() map[string]string { return statuses }, Clients: func() map[string]string {
		account, _, _, _ := s.service.BrowserStatus()
		b.mu.Lock()
		defer b.mu.Unlock()
		out := map[string]string{}
		for _, g := range b.grants {
			if g.Account == account {
				out[g.ID] = g.Label
			}
		}
		return out
	}, Pair: b.openWindow, Revoke: b.revoke}
}
