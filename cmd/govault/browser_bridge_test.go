package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"

	"errors"
	"github.com/txchen/govault/internal/browserbridge"
	"github.com/txchen/govault/internal/vaultcore/keyring"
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
	return &browserBridge{credentials: keyring.NewMemory(), svc: v, path: filepath.Join(t.TempDir(), "grants"), listener: &browserbridge.Listener{}, peers: map[*browserPeer]bool{}}, v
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
	var metadata []map[string]json.RawMessage
	if err := json.Unmarshal(data, &metadata); err != nil || len(metadata) != 1 {
		t.Fatal("invalid metadata")
	}
	for field := range metadata[0] {
		switch field {
		case "ID", "Identity", "Label", "AccountLabel", "Account", "PairedAt":
		default:
			t.Fatalf("unexpected metadata field %q", field)
		}
	}
	if err != nil || strings.Contains(string(data), credentials["token"]) {
		t.Fatal("bearer persisted")
	}
	enc := base64.RawURLEncoding
	nonce := enc.EncodeToString(make([]byte, 32))
	id := credentials["clientId"]
	args, _ := json.Marshal(map[string]string{"clientId": id, "clientNonce": nonce})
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
	start := func() (string, string) {
		t.Helper()
		res, code := b.handle(ctx, p, browserbridge.FirefoxID, &grant, auth)
		if code != "" || grant.ID != "" {
			t.Fatal("premature auth", code)
		}
		fields := res.(map[string]string)
		token, _ := enc.DecodeString(credentials["token"])
		key := sha256.Sum256(token)
		proof := func(role string) string {
			mac := hmac.New(sha256.New, key[:])
			mac.Write([]byte("govault-bridge-v1-" + role + "|" + id + "|" + nonce + "|" + fields["serverNonce"]))
			return enc.EncodeToString(mac.Sum(nil))
		}
		if fields["serverProof"] != proof("server") {
			t.Fatal("bad server proof")
		}
		return fields["serverProof"], proof("client")
	}
	finish := func(proof string) string {
		args, _ := json.Marshal(map[string]string{"clientId": id, "clientProof": proof})
		_, code := b.handle(ctx, p, browserbridge.FirefoxID, &grant, bridgeRequest{Op: "auth", Args: args})
		return code
	}
	// A copied metadata file alone cannot generate either proof.
	ring := b.credentials
	b.credentials = keyring.NewMemory()
	if _, code = b.handle(ctx, p, browserbridge.FirefoxID, &grant, auth); code != "unauthorized" {
		t.Fatal("authenticated without OS credential")
	}
	b.credentials = ring
	b.grants[0].Account.ID = "other"
	if _, code = b.handle(ctx, p, browserbridge.FirefoxID, &grant, auth); code != "unauthorized" {
		t.Fatal("trusted rebound metadata")
	}
	b.grants[0].Account.ID = v.account.ID
	server, old := start()
	if finish(server) != "unauthorized" || finish(old) != "unauthorized" {
		t.Fatal("reflected or consumed proof accepted")
	}
	start()
	if finish(old) != "unauthorized" {
		t.Fatal("replayed proof accepted")
	}
	_, valid := start()
	if finish(valid) != "" {
		t.Fatal("valid client rejected")
	}
	v.account.ServerOrigin = "https://other"
	status, code := b.handle(ctx, p, browserbridge.FirefoxID, &grant, bridgeRequest{Op: "status", Args: json.RawMessage(`{}`)})
	if code != "" || status.(map[string]any)["state"] != "account_changed" {
		t.Fatal(status, code)
	}
	if err := b.beginRemoval(grant.ID)(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.credentials.Get(browserGrantService, id); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("revoked OS credential remained")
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
func TestDisableDeletesBrowserKey(t *testing.T) {
	b, _ := testBridge(t)
	b.approve = func(context.Context, browserGrant, string) bool { return true }
	b.openWindow()
	if _, code := b.pair(t.Context(), browserbridge.FirefoxID, "Browser", "000000"); code != "" {
		t.Fatal(code)
	}
	g := b.grants[0]
	b.listener = nil // desktop restart, before it can listen again
	// The disk-only grant and the live grant missing from disk must both go.
	diskGrant := g
	diskGrant.ID = "disk-only"
	data, _ := json.Marshal([]browserGrant{diskGrant})
	if err := os.WriteFile(b.path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := b.credentials.Set(browserGrantService, diskGrant.ID, []byte("key")); err != nil {
		t.Fatal(err)
	}
	if err := b.beginRemoval("")(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.credentials.Get(browserGrantService, diskGrant.ID); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("disk-only key remained")
	}
	if _, ok := b.loadKey(g); ok {
		t.Fatal("disabled credential remained")
	}
	if grants, err := b.loadGrants(); err != nil || len(grants) != 0 {
		t.Fatal("disabled metadata remained")
	}
}

type pausedCredentialRead struct {
	keyring.Store
	read, resume chan struct{}
}

func (r pausedCredentialRead) Get(service, id string) ([]byte, error) {
	data, err := r.Store.Get(service, id)
	close(r.read)
	<-r.resume
	return data, err
}

func TestRevokeInvalidatesBeforeCleanup(t *testing.T) {
	b, _ := testBridge(t)
	b.approve = func(context.Context, browserGrant, string) bool { return true }
	b.openWindow()
	if _, code := b.pair(t.Context(), browserbridge.FirefoxID, "Browser", "000000"); code != "" {
		t.Fatal(code)
	}
	g := b.grants[0]
	c, r := net.Pipe()
	defer r.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.peers[&browserPeer{ReadWriteCloser: c, grantID: g.ID, cancel: cancel}] = true
	memory := b.credentials.(*keyring.Memory)
	ring := pausedCredentialRead{memory, make(chan struct{}), make(chan struct{})}
	b.credentials = ring
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	result := make(chan string, 1)
	go func() {
		_, code := b.auth(&browserPeer{}, g.Identity, &browserGrant{}, g.ID, nonce, "")
		result <- code
	}()
	<-ring.read
	cleanup := b.beginRemoval(g.ID)
	if ctx.Err() == nil {
		t.Fatal("peer still connected")
	}
	check := func() {
		t.Helper()
		nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		if _, code := b.auth(&browserPeer{}, g.Identity, &browserGrant{}, g.ID, nonce, ""); code != "unauthorized" {
			t.Fatal("revoked grant accepted")
		}
	}
	check()
	memory.Fail = errors.New("credential store locked")
	b.path = t.TempDir()
	if err := cleanup(); err == nil {
		t.Fatal("expected cleanup failure")
	}
	close(ring.resume)
	if code := <-result; code != "unauthorized" {
		t.Fatal("in-flight auth accepted after revoke")
	}
	memory.Fail = nil
	check()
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
func TestReceiptFailureRestoresRegistrations(t *testing.T) {
	dir := t.TempDir()
	updated, created := filepath.Join(dir, "existing.json"), filepath.Join(dir, "gv")
	old := []byte("old")
	if err := os.WriteFile(updated, old, 0600); err != nil {
		t.Fatal(err)
	}
	r := manifestReceipt{Files: map[string]string{updated: digest(old)}}
	if err := r.installOwned(updated, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := r.installOwned(created, []byte("copy"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := r.commit(dir); err == nil {
		t.Fatal("replaced directory with receipt")
	}
	if _, err := os.Lstat(created); !os.IsNotExist(err) {
		t.Fatal("copy not rolled back")
	}
	if got, err := os.ReadFile(updated); err != nil || string(got) != "old" {
		t.Fatal("manifest not restored")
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
