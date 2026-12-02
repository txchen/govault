package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/txchen/govault/internal/browserbridge"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type pairingVault struct {
	browserVault
	account state.BrowserAccount
	gen     uint64
}

func (v *pairingVault) BrowserStatus() (state.BrowserAccount, string, state.LockStatus, uint64) {
	return v.account, "Work", state.StatusUnlocked, v.gen
}
func (v *pairingVault) SessionContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithCancel(ctx)
	return ctx, cancel, nil
}
func testBridge(t *testing.T) (*browserBridge, *pairingVault) {
	v := &pairingVault{account: state.BrowserAccount{ID: "one", ServerOrigin: "https://example.org"}}
	return &browserBridge{svc: v, path: filepath.Join(t.TempDir(), "grants"), listener: &browserbridge.Listener{}, peers: map[*browserPeer]bool{}}, v
}
func TestPairAuthRevoke(t *testing.T) {
	b, v := testBridge(t)
	b.approve = func(_ context.Context, g browserGrant, code string) bool {
		return g.Identity == browserbridge.FirefoxID && g.Account == v.account && code == "012345"
	}
	if !b.openWindow() {
		t.Fatal("no window")
	}
	res, code := b.pair(t.Context(), browserbridge.FirefoxID, "Browser", "012345")
	if code != "" {
		t.Fatal(code)
	}
	credentials := res.(map[string]string)
	data, err := os.ReadFile(b.path)
	if err != nil || strings.Contains(string(data), credentials["token"]) {
		t.Fatal("bearer persisted")
	}
	args, _ := json.Marshal(credentials)
	local, remote := net.Pipe()
	defer remote.Close()
	ctx, cancel := context.WithCancel(t.Context())
	p := &browserPeer{ReadWriteCloser: local, cancel: cancel}
	b.peers[p] = true
	var grant browserGrant
	auth := bridgeRequest{Op: "auth", Args: args}
	if _, code = b.handle(ctx, p, "other", &grant, auth); code != "unauthorized" {
		t.Fatal(code)
	}
	if _, code = b.handle(ctx, p, browserbridge.FirefoxID, &grant, auth); code != "" {
		t.Fatal(code)
	}
	v.account.ServerOrigin = "https://other"
	status, code := b.handle(ctx, p, browserbridge.FirefoxID, &grant, bridgeRequest{Op: "status", Args: json.RawMessage(`{}`)})
	if code != "" || status.(map[string]any)["state"] != "account_changed" {
		t.Fatal(status, code)
	}
	if err := b.revoke(grant.ID); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("not cancelled")
	}
	if _, err := remote.Write([]byte(`{}`)); err == nil {
		t.Fatal("connection still open")
	}
	grant = browserGrant{}
	if _, code = b.handle(ctx, p, browserbridge.FirefoxID, &grant, auth); code != "unauthorized" {
		t.Fatal(code)
	}
}
func TestPairWindow(t *testing.T) {
	for _, reason := range []string{"deny", "switch", "timeout", "disconnect"} {
		t.Run(reason, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, v := testBridge(t)
				if _, code := b.pair(t.Context(), browserbridge.FirefoxID, "Browser", "000000"); code != "pairing_closed" {
					t.Fatal(code)
				}
				b.openWindow()
				entered := make(chan struct{})
				b.approve = func(ctx context.Context, _ browserGrant, _ string) bool {
					close(entered)
					switch reason {
					case "switch":
						v.gen++
						return true
					case "deny":
						return false
					default:
						<-ctx.Done()
						return false
					}
				}
				c, r := net.Pipe()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan struct{})
				go func() { b.serve(ctx, &browserPeer{ReadWriteCloser: c, cancel: cancel}); close(done) }()
				w := browserbridge.NewWriter(r)
				hello, _ := json.Marshal(map[string]string{"identity": browserbridge.FirefoxID})
				if err := w.WriteFrame(hello); err != nil {
					t.Fatal(err)
				}
				if err := w.WriteFrame([]byte(`{"v":1,"id":"1","op":"pair","args":{"label":"Browser","code":"123456"}}`)); err != nil {
					t.Fatal(err)
				}
				<-entered
				if reason == "disconnect" {
					r.Close()
				} else {
					reply, err := browserbridge.ReadFrame(r)
					want := "denied"
					if reason == "timeout" {
						want = "timeout"
					}
					if err != nil || !strings.Contains(string(reply), want) {
						t.Fatal(string(reply), err)
					}
					r.Close()
				}
				<-done
				if len(b.grants) != 0 {
					t.Fatal("grant survived", reason)
				}
			})
		})
	}
}
func TestManifestOwnership(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.json")
	r := manifestReceipt{Files: map[string]string{}}
	if err := os.WriteFile(path, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.installOwned(path, []byte("ours"), 0600); err == nil {
		t.Fatal("replaced unrelated manifest")
	}
	os.Remove(path)
	if err := r.installOwned(path, []byte("ours"), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "second.json")
	if err := r.installOwned(other, []byte("ours"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	if err := os.WriteFile(filepath.Join(dir, browserbridge.HostName+"-registrations.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := (browserManifests{dir}).apply(false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("owned manifest remained")
	}
	if raw, err := os.ReadFile(other); err != nil || string(raw) != "edited" {
		t.Fatal("removed edited manifest")
	}
}
