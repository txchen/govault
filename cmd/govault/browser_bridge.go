package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/txchen/govault/internal/browserbridge"
	"github.com/txchen/govault/internal/vaultcore/keyring"
	"github.com/txchen/govault/internal/vaultcore/privatefile"
	"github.com/txchen/govault/internal/vaultcore/state"
)

type browserGrant struct {
	ID, Identity, Label, AccountLabel string
	Account                           state.BrowserAccount
	PairedAt                          time.Time
}
type browserPeer struct {
	io.ReadWriteCloser
	cancel    context.CancelFunc
	grantID   string
	challenge *authChallenge
}
type browserVault interface {
	BrowserStatus() (state.BrowserAccount, string, state.LockStatus, uint64)
	SessionContext(context.Context) (context.Context, context.CancelFunc, error)
	BrowserMatches(context.Context, state.BrowserAccount, string) ([]state.BrowserMatch, error)
	BrowserSecret(context.Context, state.BrowserSelection, state.BrowserReprompt) (state.BrowserSecret, error)
	BrowserTOTP(context.Context, state.BrowserSelection, state.BrowserReprompt) (state.BrowserCode, error)
}

type browserBridge struct {
	mu            sync.Mutex
	cleanupMu     sync.Mutex // serialize workers, never held by the UI
	cleaning      int
	path          string
	credentials   keyring.Store
	svc           browserVault
	listener      *browserbridge.Listener
	peers         map[*browserPeer]bool
	grants        []browserGrant
	until         time.Time
	windowSession uint64
	pending       context.CancelFunc
	approve       func(context.Context, browserGrant, string) bool
	prompt        state.BrowserReprompt
	unlock        func(context.Context, state.BrowserAccount) bool
	methods       func(context.Context, state.BrowserAccount) []string
	changed       func()
}

func (b *browserBridge) start() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cleaning != 0 {
		return errors.New("browser credential cleanup in progress")
	}
	if b.listener != nil {
		return nil
	}
	if err := b.openCredentials(); err != nil {
		return err
	}
	grants, err := b.loadGrants()
	if err != nil {
		return err
	}
	// A zero pairing time marks unfinished deletion, or an unsafe pre-release
	// grant with a digest in its JSON. Never reactivate either.
	retry := map[string]bool{}
	for _, g := range slices.Concat(grants, b.grants) {
		if g.PairedAt.IsZero() {
			retry[g.ID] = true
		}
	}
	for id := range retry {
		if err := b.credentials.Delete(browserGrantService, id); err != nil {
			return err
		}
	}
	count := len(grants)
	grants = slices.DeleteFunc(grants, func(g browserGrant) bool { return retry[g.ID] })
	if len(grants) != count {
		if err := b.save(grants); err != nil {
			return err
		}
	}
	ln, err := browserbridge.Listen()
	if err != nil {
		return err
	}
	b.listener = ln
	b.peers = map[*browserPeer]bool{}
	b.grants = grants
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				b.mu.Lock()
				if b.listener == ln {
					b.stopLocked()
				}
				b.mu.Unlock()
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			p := &browserPeer{ReadWriteCloser: c, cancel: cancel}
			b.mu.Lock()
			if b.listener != ln {
				b.mu.Unlock()
				cancel()
				c.Close()
				return
			}
			b.peers[p] = true
			b.mu.Unlock()
			go b.serve(ctx, p)
		}
	}()
	return nil
}
func (b *browserBridge) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopLocked()
}
func (b *browserBridge) stopLocked() {
	if b.listener != nil {
		b.listener.Close()
		b.listener = nil
	}
	b.until = time.Time{}
	if b.pending != nil {
		b.pending()
	}
	for p := range b.peers {
		p.cancel()
		p.Close()
	}
}
func (b *browserBridge) loadGrants() ([]browserGrant, error) {
	raw, err := os.ReadFile(b.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var grants []browserGrant
	err = json.Unmarshal(raw, &grants)
	return grants, err
}

// The protected entry binds its MAC key to the original grant. Editing a
// metadata file must not let a paired client select a different account.
type browserCredential struct {
	Grant browserGrant
	Key   []byte
}

const browserGrantService = browserbridge.HostName + ":browsergrants"

func (b *browserBridge) openCredentials() error {
	if b.credentials != nil {
		return nil
	}
	var err error
	b.credentials, err = keyring.System()
	return err
}
func (b *browserBridge) loadKey(g browserGrant) ([32]byte, bool) {
	raw, err := b.credentials.Get(browserGrantService, g.ID)
	var c browserCredential
	if err != nil || json.Unmarshal(raw, &c) != nil || c.Grant != g || len(c.Key) != 32 {
		return [32]byte{}, false
	}
	return [32]byte(c.Key), true
}

// beginRemoval invalidates authorization before returning to the UI. The
// returned job can block on the credential store and must run off-thread.
// An empty id disables the listener and removes every grant.
func (b *browserBridge) beginRemoval(id string) func() error {
	b.mu.Lock()
	if id == "" {
		b.stopLocked()
	} else {
		for p := range b.peers {
			if p.grantID == id {
				p.cancel()
				p.Close()
			}
		}
	}
	ids := map[string]bool{}
	for i, g := range b.grants {
		if id == "" || g.ID == id {
			b.grants[i].PairedAt = time.Time{}
			ids[g.ID] = true
		}
	}
	b.cleaning++
	ring := b.credentials
	b.mu.Unlock()
	return func() error {
		b.cleanupMu.Lock()
		defer b.cleanupMu.Unlock()
		var err error
		if id == "" {
			disk, e := b.loadGrants()
			err = e
			for _, g := range disk {
				ids[g.ID] = true
			}
		} else {
			ids[id] = true
		}
		if ring == nil && len(ids) > 0 {
			var e error
			ring, e = keyring.System()
			err = errors.Join(err, e)
		}
		for grantID := range ids {
			if ring != nil {
				e := ring.Delete(browserGrantService, grantID)
				ids[grantID] = e != nil
				err = errors.Join(err, e)
			}
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.cleaning--
		// Keep failed deletions as non-authorizing tombstones for retry on start.
		remaining := slices.DeleteFunc(b.grants, func(g browserGrant) bool { _, removed := ids[g.ID]; return removed })
		for grantID, failed := range ids {
			if failed {
				remaining = append(remaining, browserGrant{ID: grantID})
			}
		}
		b.grants = remaining
		return errors.Join(err, b.save(remaining))
	}
}

func (b *browserBridge) save(grants []browserGrant) error {
	raw, err := json.Marshal(grants)
	if err == nil {
		err = privatefile.WriteFile(b.path, raw)
	}
	if err == nil {
		b.grants = grants
	}
	return err
}
func (b *browserBridge) openWindow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	account, _, st, gen := b.svc.BrowserStatus()
	if account.ServerOrigin == "" || b.listener == nil || st != state.StatusUnlocked || b.pending != nil {
		return false
	}
	b.windowSession = gen
	b.until = time.Now().Add(time.Minute)
	return true
}

type bridgeRequest struct {
	V    int             `json:"v"`
	ID   string          `json:"id"`
	Op   string          `json:"op"`
	Args json.RawMessage `json:"args"`
}

func (b *browserBridge) serve(ctx context.Context, p *browserPeer) {
	defer func() { p.cancel(); p.Close(); b.mu.Lock(); delete(b.peers, p); b.mu.Unlock() }()
	data, err := browserbridge.ReadFrame(p)
	var hello struct{ Identity string }
	if err != nil || json.Unmarshal(data, &hello) != nil || !browserbridge.AllowedIdentity(hello.Identity) {
		return
	}
	frames := make(chan []byte, 1)
	go func() {
		defer func() { p.cancel(); p.Close() }()
		for {
			data, err := browserbridge.ReadFrame(p)
			if err != nil {
				return
			}
			select {
			case frames <- data:
			default:
				return
			}
		}
	}()
	writer := browserbridge.NewWriter(p)
	var grant browserGrant
	for {
		select {
		case <-ctx.Done():
			return
		case data := <-frames:
			var r bridgeRequest
			code := "bad_request"
			var result any
			if json.Unmarshal(data, &r) == nil && r.ID != "" && len(r.ID) <= 128 && len(r.Args) > 0 && r.Args[0] == '{' {
				if r.V != 1 {
					code = "unsupported_version"
				} else {
					result, code = b.handle(ctx, p, hello.Identity, &grant, r)
				}
			}
			reply := map[string]any{"v": 1, "id": r.ID}
			if code != "" {
				reply["error"] = map[string]string{"code": code}
			} else {
				reply["result"] = result
			}
			raw, err := json.Marshal(reply)
			if err != nil || ctx.Err() != nil || writer.WriteFrame(raw) != nil {
				return
			}
		}
	}
}

func (b *browserBridge) handle(ctx context.Context, p *browserPeer, identity string, grant *browserGrant, r bridgeRequest) (any, string) {
	var a struct{ ClientID, ClientNonce, ClientProof, Label, Code, URL, ID, Revision string }
	if json.Unmarshal(r.Args, &a) != nil {
		return nil, "bad_request"
	}
	empty := struct{}{}
	switch r.Op {
	case "pair":
		if grant.ID != "" {
			return nil, "bad_request"
		}
		return b.pair(ctx, identity, a.Label, a.Code)
	case "auth":
		return b.auth(p, identity, grant, a.ClientID, a.ClientNonce, a.ClientProof)
	}
	if grant.ID == "" {
		return nil, "unauthorized"
	}
	account, _, st, _ := b.svc.BrowserStatus()
	status := "signed_out"
	if st != state.StatusLoggedOut {
		switch {
		case account != grant.Account:
			status = "account_changed"
		case st == state.StatusUnlocked:
			status = "unlocked"
		default:
			status = "locked"
		}
	}
	switch r.Op {
	case "status":
		methods := []string{}
		if account == grant.Account && status != "signed_out" {
			methods = b.methods(ctx, account)
		}
		return map[string]any{"state": status, "label": grant.AccountLabel, "unlockMethods": methods}, ""
	case "unlock":
		if status != "locked" || !b.unlock(ctx, grant.Account) {
			return nil, "unavailable"
		}
		return empty, ""
	case "list_matches", "get_secret", "get_totp":
		if status != "unlocked" {
			return nil, "unavailable"
		}
		session, cancel, err := b.svc.SessionContext(ctx)
		if err != nil {
			return nil, "unavailable"
		}
		defer cancel()
		sel := state.BrowserSelection{Account: grant.Account, URL: a.URL, ID: a.ID, Revision: a.Revision}
		var out any
		switch r.Op {
		case "list_matches":
			var matches []state.BrowserMatch
			matches, err = b.svc.BrowserMatches(session, grant.Account, a.URL)
			out = map[string]any{"matches": matches}
		case "get_secret":
			out, err = b.svc.BrowserSecret(session, sel, b.prompt)
		case "get_totp":
			out, err = b.svc.BrowserTOTP(session, sel, b.prompt)
		}
		if err != nil {
			return nil, "unavailable"
		}
		return out, ""
	}
	return nil, "unknown_op"
}

type authChallenge struct{ id, client, server string }

func (c authChallenge) proof(key [32]byte, role string) []byte {
	mac := hmac.New(sha256.New, key[:])
	io.WriteString(mac, "govault-bridge-v1-"+role+"|"+c.id+"|"+c.client+"|"+c.server)
	return mac.Sum(nil)
}

// Each connection has one single-use challenge. Look up the grant again at
// completion so revocation during the handshake cannot authorize the peer.
func (b *browserBridge) auth(p *browserPeer, identity string, grant *browserGrant, id, nonce, proof string) (any, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	previous := p.challenge
	p.challenge = nil
	if grant.ID != "" {
		return nil, "bad_request"
	}
	enc := base64.RawURLEncoding.Strict()
	for _, g := range b.grants {
		if g.PairedAt.IsZero() || g.ID != id || g.Identity != identity {
			continue
		}
		b.mu.Unlock()
		key, ok := b.loadKey(g)
		b.mu.Lock()
		if !ok || !slices.Contains(b.grants, g) {
			return nil, "unauthorized"
		}
		if nonce != "" && proof == "" {
			raw, err := enc.DecodeString(nonce)
			if err != nil || len(raw) != 32 || nonce != enc.EncodeToString(raw) {
				return nil, "bad_request"
			}
			var random [32]byte
			rand.Read(random[:])
			c := &authChallenge{id, nonce, enc.EncodeToString(random[:])}
			p.challenge = c
			return map[string]string{"serverNonce": c.server, "serverProof": enc.EncodeToString(c.proof(key, "server"))}, ""
		}
		if previous != nil && previous.id == id && nonce == "" {
			raw, err := enc.DecodeString(proof)
			if err == nil && hmac.Equal(previous.proof(key, "client"), raw) {
				*grant = g
				p.grantID = id
				return struct{}{}, ""
			}
		}
		break
	}
	return nil, "unauthorized"
}

func (b *browserBridge) pair(ctx context.Context, identity, label, code string) (any, string) {
	invalidLabel := func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" ||
		strings.TrimSpace(label) == "" || len(label) > 80 || strings.IndexFunc(label, invalidLabel) >= 0 {
		return nil, "bad_request"
	}
	b.mu.Lock()
	account, email, st, gen := b.svc.BrowserStatus()
	if b.pending != nil {
		b.mu.Unlock()
		return nil, "busy"
	}
	if b.listener == nil || st != state.StatusUnlocked || account.ServerOrigin == "" || gen != b.windowSession || !time.Now().Before(b.until) {
		b.mu.Unlock()
		return nil, "pairing_closed"
	}
	session, end, err := b.svc.SessionContext(ctx)
	if err != nil {
		b.mu.Unlock()
		return nil, "unavailable"
	}
	defer end()
	wait, cancel := context.WithDeadline(session, b.until)
	b.pending = cancel
	b.until = time.Time{}
	b.mu.Unlock()
	g := browserGrant{Identity: identity, Label: label, Account: account, AccountLabel: email}
	allowed := b.approve(wait, g, code)
	b.mu.Lock()
	defer b.mu.Unlock()
	defer cancel()
	b.pending = nil
	active, _, st, nowGen := b.svc.BrowserStatus()
	if errors.Is(wait.Err(), context.DeadlineExceeded) {
		return nil, "timeout"
	}
	if !allowed || ctx.Err() != nil || wait.Err() != nil || active != account || gen != nowGen || st != state.StatusUnlocked || b.listener == nil {
		return nil, "denied"
	}
	var token [32]byte
	rand.Read(token[:])
	g.ID = rand.Text()
	g.PairedAt = time.Now().UTC()
	key := sha256.Sum256(token[:])
	credential, _ := json.Marshal(browserCredential{g, key[:]})
	if err := b.credentials.Set(browserGrantService, g.ID, credential); err != nil {
		return nil, "internal"
	}
	if wait.Err() != nil || ctx.Err() != nil || b.save(append(b.grants, g)) != nil {
		_ = b.credentials.Delete(browserGrantService, g.ID)
		return nil, "internal"
	}
	if b.changed != nil {
		b.changed()
	}
	return map[string]string{"clientId": g.ID, "token": base64.RawURLEncoding.EncodeToString(token[:])}, ""
}
