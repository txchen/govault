// Package sshagent serves the SSH keys of the unlocked vault over a local,
// read-only ssh-agent socket or named pipe.
package sshagent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/txchen/govault/internal/vaultcore/crypto"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

var (
	errKeyNotFound     = errors.New("sshagent: key not found")
	ErrReadOnly        = errors.New("sshagent: keys are managed by the vault")
	ErrInUse           = errors.New("sshagent: another process is already serving this address")
	ErrNotSocket       = errors.New("sshagent: socket path exists and is not a socket")
	ErrPipeUnavailable = errors.New("sshagent: pipe is in use or Windows denied access")
	ErrUnsupported     = errors.New("sshagent: local agents are not supported on this platform")
)

// WindowsPipe is the address native Windows OpenSSH uses without SSH_AUTH_SOCK.
const WindowsPipe = `\\.\pipe\openssh-ssh-agent`

type Key struct {
	PrivateKey string
	Comment    string
}

type loadedKey struct {
	raw     any
	signer  ssh.Signer
	blob    []byte
	comment string
}

// SignRequest identifies the key for one request without exposing private
// key material or client-supplied data.
type SignRequest struct {
	Comment     string
	Fingerprint string
	Locked      bool
}

// ConfirmSign must return false on cancellation and stop waiting when ctx is done.
type ConfirmSign func(ctx context.Context, request SignRequest) bool

const (
	approvalTimeout   = 30 * time.Second
	maxClients        = 32
	clientIdleTimeout = 5 * time.Minute
)

type Server struct {
	ln        net.Listener
	confirm   ConfirmSign
	stop      chan struct{}
	done      chan struct{}
	acceptErr error // published by closing done

	mu            sync.RWMutex
	followVault   bool
	locked        bool
	parked        []*agent.Key
	unlockContext context.Context
	cancelUnlock  context.CancelFunc
	keys          []loadedKey
	keyContext    context.Context
	cancelKeys    context.CancelFunc
	conns         map[net.Conn]struct{}
	closed        bool
	wg            sync.WaitGroup
}

// Listen starts an empty agent on a private Unix socket or Windows named pipe.
// If WindowsPipe is unavailable, Path reports the logon-specific fallback.
// Without an approval callback, signing requests are denied.
func Listen(path string, confirm ConfirmSign) (*Server, error) {
	ln, err := listen(path)
	if err != nil {
		return nil, err
	}
	return serve(ln, confirm), nil
}

func serve(ln net.Listener, confirm ConfirmSign) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	unlockCtx, cancelUnlock := context.WithCancel(context.Background())
	s := &Server{
		ln: ln, confirm: confirm, keyContext: ctx, cancelKeys: cancel,
		stop: make(chan struct{}), done: make(chan struct{}),
		conns: map[net.Conn]struct{}{}, unlockContext: unlockCtx, cancelUnlock: cancelUnlock,
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *Server) Path() string { return s.ln.Addr().String() }

// Wait reports a listener failure or context cancellation. The caller owns Close.
func (s *Server) Wait(ctx context.Context) error {
	select {
	case <-s.done:
		return s.acceptErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

// SetKeys replaces the served keys and returns how many could be loaded.
// Keys that fail to parse, including passphrase-protected ones, are skipped.
func (s *Server) SetKeys(keys []Key, followVault bool) int {
	loaded := make([]loadedKey, 0, len(keys))
	for _, k := range keys {
		raw, err := ssh.ParseRawPrivateKey([]byte(k.PrivateKey))
		if err != nil {
			continue
		}
		signer, err := ssh.NewSignerFromKey(raw)
		if err != nil {
			zeroKey(raw)
			continue
		}
		loaded = append(loaded, loadedKey{raw: raw, signer: signer, blob: signer.PublicKey().Marshal(), comment: k.Comment})
	}
	s.mu.Lock()
	old := s.keys
	if s.closed {
		old, loaded = loaded, nil
	} else {
		s.resetKeyContext()
		if !followVault {
			s.resetUnlockContext()
		}
		s.followVault, s.locked, s.parked = followVault, false, nil
	}
	s.keys = loaded
	s.mu.Unlock()
	zeroKeys(old)
	return len(loaded)
}

// Clear drops and zeroes every served key.
func (s *Server) Clear() {
	s.SetKeys(nil, false)
}

// Lock wipes private keys. In follow-vault mode, keep only public identities
// in memory so a client can select a key before asking the vault to unlock.
func (s *Server) Lock() {
	s.mu.Lock()
	if s.closed || s.locked {
		s.mu.Unlock()
		return
	}
	s.locked = true
	s.resetKeyContext()
	s.resetUnlockContext()
	if s.followVault {
		for _, k := range s.keys {
			s.parked = append(s.parked, &agent.Key{Format: k.signer.PublicKey().Type(), Blob: k.blob})
		}
	}
	old := s.keys
	s.keys = nil
	s.mu.Unlock()
	zeroKeys(old)
}

func (s *Server) resetKeyContext() {
	s.cancelKeys()
	s.keyContext, s.cancelKeys = context.WithCancel(context.Background())
}

func (s *Server) resetUnlockContext() {
	s.cancelUnlock()
	s.unlockContext, s.cancelUnlock = context.WithCancel(context.Background())
}

func (s *Server) Close() error {
	err := s.shutdown()
	s.wg.Wait()
	return err
}

// shutdown is also called by the accept loop, which cannot wait for itself.
func (s *Server) shutdown() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stop)
	s.cancelKeys()
	s.cancelUnlock()
	s.parked = nil
	old := s.keys
	s.keys = nil
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	zeroKeys(old)
	err := s.ln.Close()
	for c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	defer close(s.done)
	var failures int
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.stop:
				return
			default:
			}
			// A new pipe instance is allocated for every Accept. Give transient
			// resource failures a bounded retry window, interruptible by Close.
			if errors.Is(err, net.ErrClosed) || failures == 6 {
				s.acceptErr = err
				_ = s.shutdown()
				return
			}
			select {
			case <-s.stop:
				return
			case <-time.After(10 * time.Millisecond << failures):
				failures++
				continue
			}
		}
		failures = 0
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		// Refuse excess clients before starting a worker or reading a frame.
		if len(s.conns) >= maxClients {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = agent.ServeAgent(readOnlyAgent{s}, idleConn{conn, clientIdleTimeout})
			// Stop any outstanding go-winio deadline timers on short-lived clients.
			_ = conn.SetDeadline(time.Time{})
			_ = conn.Close()
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
	}
}

// Refresh each deadline at the start of I/O. In particular, time spent
// waiting for a signing decision doesn't consume the reply's write budget.
type idleConn struct {
	net.Conn
	timeout time.Duration
}

func (c idleConn) Read(p []byte) (int, error) {
	if err := c.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Read(p)
}

func (c idleConn) Write(p []byte) (int, error) {
	if err := c.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

type readOnlyAgent struct{ s *Server }

var _ agent.ExtendedAgent = readOnlyAgent{}

func (a readOnlyAgent) List() ([]*agent.Key, error) {
	a.s.mu.RLock()
	defer a.s.mu.RUnlock()
	if a.s.locked {
		out := make([]*agent.Key, 0, len(a.s.parked))
		for _, key := range a.s.parked {
			out = append(out, &agent.Key{Format: key.Format, Blob: bytes.Clone(key.Blob)})
		}
		return out, nil
	}
	out := make([]*agent.Key, 0, len(a.s.keys))
	for _, k := range a.s.keys {
		pub := k.signer.PublicKey()
		out = append(out, &agent.Key{Format: pub.Type(), Blob: bytes.Clone(k.blob), Comment: k.comment})
	}
	return out, nil
}

func (a readOnlyAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a readOnlyAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	s := a.s
	want := key.Marshal()
	s.mu.RLock()
	keyContext := s.keyContext
	request := SignRequest{Fingerprint: ssh.FingerprintSHA256(key)}
	if s.locked {
		request.Locked = true
		keyContext = s.unlockContext
		if !slices.ContainsFunc(s.parked, func(k *agent.Key) bool { return bytes.Equal(k.Blob, want) }) {
			s.mu.RUnlock()
			return nil, errKeyNotFound
		}
	} else {
		k := s.findKey(want)
		if k == nil {
			s.mu.RUnlock()
			return nil, errKeyNotFound
		}
		request.Comment = k.comment
		if s.followVault {
			keyContext = s.unlockContext
		}
	}
	s.mu.RUnlock()

	// Unlocking can replace the key set while we wait. Recheck eligibility
	// under the lock before using the current signer.
	ctx, cancel := context.WithTimeout(keyContext, approvalTimeout)
	defer cancel()
	if s.confirm == nil || ctx.Err() != nil || !s.confirm(ctx, request) {
		return nil, errors.New("sshagent: signing request denied")
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if ctx.Err() != nil || s.closed || s.locked || (request.Locked && !s.followVault) {
		return nil, errors.New("sshagent: signing approval expired")
	}
	k := s.findKey(want)
	if k == nil {
		return nil, errKeyNotFound
	}
	signer := k.signer
	var alg string
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		alg = ssh.KeyAlgoRSASHA512
	case flags&agent.SignatureFlagRsaSha256 != 0:
		alg = ssh.KeyAlgoRSASHA256
	default:
		return signer.Sign(rand.Reader, data)
	}
	algSigner, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, errors.New("sshagent: key does not support the requested signature algorithm")
	}
	return algSigner.SignWithAlgorithm(rand.Reader, data, alg)
}

// findKey requires the server lock.
func (s *Server) findKey(blob []byte) *loadedKey {
	for i := range s.keys {
		if bytes.Equal(s.keys[i].blob, blob) {
			return &s.keys[i]
		}
	}
	return nil
}

func (readOnlyAgent) Add(agent.AddedKey) error       { return ErrReadOnly }
func (readOnlyAgent) Remove(ssh.PublicKey) error     { return ErrReadOnly }
func (readOnlyAgent) RemoveAll() error               { return ErrReadOnly }
func (readOnlyAgent) Lock([]byte) error              { return ErrReadOnly }
func (readOnlyAgent) Unlock([]byte) error            { return ErrReadOnly }
func (readOnlyAgent) Signers() ([]ssh.Signer, error) { return nil, ErrReadOnly }
func (readOnlyAgent) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

func zeroKeys(keys []loadedKey) {
	for _, k := range keys {
		zeroKey(k.raw)
	}
}

func zeroKey(raw any) {
	switch k := raw.(type) {
	case ed25519.PrivateKey:
		clear(k)
	case *ed25519.PrivateKey:
		clear(*k)
	case *rsa.PrivateKey:
		crypto.ZeroPrivateKey(k)
	case *ecdsa.PrivateKey:
		clear(k.D.Bits())
	}
}
