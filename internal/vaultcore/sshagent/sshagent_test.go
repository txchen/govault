//go:build unix || windows

package sshagent

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/txchen/govault/internal/vaultcore/gen"
)

type failingListener struct {
	net.Listener
	remaining int
	err       error
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.remaining > 0 {
		l.remaining--
		return nil, l.err
	}
	return l.Listener.Accept()
}

func TestAcceptRecovers(t *testing.T) {
	ln, err := listen(testAgentPath(t))
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(&failingListener{ln, 2, errors.New("temporary resource failure")}, nil)
	defer srv.Close()
	// Unix can queue the connection before the first successful Accept.
	conn, err := dialAgent(srv.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := agent.NewClient(conn).List(); err != nil {
		t.Fatalf("agent did not recover: %v", err)
	}
}

func TestAcceptFailureReleasesAddress(t *testing.T) {
	path := testAgentPath(t)
	ln, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("persistent resource failure")
	srv := serve(&failingListener{ln, 100, failure}, nil)
	defer srv.Close()
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := srv.Wait(ctx); !errors.Is(err, failure) {
		t.Fatalf("Wait = %v, want the original listener error", err)
	}
	if keys, err := (readOnlyAgent{srv}).List(); err != nil || len(keys) != 0 {
		t.Fatalf("failed agent retained keys: %v, %v", keys, err)
	}
	replacement, err := Listen(path, nil)
	if err != nil {
		t.Fatalf("failed listener held the address: %v", err)
	}
	_ = replacement.Close()
}

func TestExclusiveListen(t *testing.T) {
	path := testAgentPath(t)
	srv, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := dialAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if second, err := Listen(path, nil); !errors.Is(err, ErrInUse) && !errors.Is(err, ErrPipeUnavailable) {
		if second != nil {
			_ = second.Close()
		}
		t.Fatalf("second Listen = %v, want an address conflict", err)
	}
	if _, err := agent.NewClient(conn).List(); err != nil {
		t.Fatalf("original agent unavailable after conflicting Listen: %v", err)
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	restarted, err := Listen(path, nil)
	if err != nil {
		t.Fatalf("Listen after Close: %v", err)
	}
	_ = restarted.Close()
}

func TestIdleConnDeadlines(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := idleConn{server, 25 * time.Millisecond}
	for _, op := range []struct {
		name string
		io   func([]byte) (int, error)
	}{{"read", conn.Read}, {"write", conn.Write}} {
		if _, err := op.io([]byte{0}); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("idle %s: %v, want deadline exceeded", op.name, err)
		}
	}
}

// A successful List proves the connection has an active worker, not just
// a place in the OS accept queue.
func activeClient(t *testing.T, path string) net.Conn {
	t.Helper()
	conn, err := dialAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := agent.NewClient(conn).List(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

// Exercise both real transports, including the Windows pipe's accept queue.
func TestConnectionLimit(t *testing.T) {
	srv, err := Listen(testAgentPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	first := activeClient(t, srv.Path())
	for i := 1; i < maxClients; i++ {
		activeClient(t, srv.Path())
	}
	// The excess connection must be refused, not queued indefinitely.
	extra, err := dialAgent(srv.Path())
	if err == nil {
		defer extra.Close()
		_ = extra.SetDeadline(time.Now().Add(2 * time.Second))
		_, err = agent.NewClient(extra).List()
	}
	if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("excess client: %v, want prompt disconnect", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.mu.RLock()
		n := len(srv.conns)
		srv.mu.RUnlock()
		if n == maxClients-1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after disconnect: %d active clients, want %d", n, maxClients-1)
		}
		time.Sleep(time.Millisecond)
	}
	activeClient(t, srv.Path())
}

func TestServer_ListSignAndClear(t *testing.T) {
	path := testAgentPath(t)
	var approvals int
	srv, err := Listen(path, func(_ context.Context, req SignRequest) bool {
		approvals++
		return approvals == 1 && req.Comment == "Deploy Key" && req.Fingerprint != ""
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	if n := srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy Key"}, {PrivateKey: "garbage"}}, false); n != 1 {
		t.Fatalf("SetKeys loaded %d keys, want 1", n)
	}

	conn, err := dialAgent(path)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	client := agent.NewClient(conn)

	keys, err := client.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "Deploy Key" {
		t.Fatalf("List = (%v, %v)", keys, err)
	}
	if ssh.FingerprintSHA256(keys[0]) != key.KeyFingerprint {
		t.Fatalf("fingerprint mismatch")
	}
	data := []byte("challenge")
	sig, err := client.Sign(keys[0], data)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := keys[0].Verify(data, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	if _, err := client.Sign(keys[0], data); err == nil {
		t.Fatal("a second signing request reused the first approval")
	}

	if err := client.RemoveAll(); err == nil {
		t.Fatalf("RemoveAll succeeded on read-only agent")
	}
	if err := client.Lock([]byte("pw")); err == nil {
		t.Fatalf("Lock succeeded on read-only agent")
	}

	pub := keys[0]
	srv.Clear()
	if keys, err := client.List(); err != nil || len(keys) != 0 {
		t.Fatalf("List after Clear = (%v, %v)", keys, err)
	}
	if _, err := client.Sign(pub, data); err == nil {
		t.Fatalf("Sign after Clear succeeded")
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := client.List(); err == nil {
		t.Fatalf("List succeeded after Close")
	}
}

func TestRevokeSign(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"clear", "replace", "lock", "lock-follow", "close"} {
		t.Run(action, func(t *testing.T) {
			started := make(chan struct{})
			expired := make(chan error, 1)
			path := testAgentPath(t)
			srv, err := Listen(path, func(ctx context.Context, _ SignRequest) bool {
				close(started)
				<-ctx.Done()
				expired <- ctx.Err()
				// Simulate an approval racing with revocation.
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = srv.Close() })
			keys := []Key{{PrivateKey: key.PrivateKey}}
			srv.SetKeys(keys, action == "lock-follow")
			conn, err := dialAgent(path)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			client := agent.NewClient(conn)
			list, err := client.List()
			if err != nil || len(list) != 1 {
				t.Fatalf("List = (%v, %v)", list, err)
			}
			signed := make(chan error, 1)
			go func() {
				_, err := client.Sign(list[0], []byte("challenge"))
				signed <- err
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("no signing request arrived")
			}
			switch action {
			case "clear":
				srv.Clear()
			case "replace":
				srv.SetKeys(keys, false)
			case "lock", "lock-follow":
				srv.Lock()
			case "close":
				_ = srv.Close()
			}
			select {
			case err := <-expired:
				if err != context.Canceled {
					t.Fatalf("approval ended with %v instead of cancellation", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("approval context was not canceled")
			}
			select {
			case err := <-signed:
				if err == nil {
					t.Fatal("signature succeeded after revocation")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("signing worker did not return after revocation")
			}
		})
	}
}

func TestFollowVault(t *testing.T) {
	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	other, err := gen.GenerateEd25519SSHKey("unavailable")
	if err != nil {
		t.Fatal(err)
	}
	unknown, _, _, _, err := ssh.ParseAuthorizedKey([]byte(other.PublicKey))
	if err != nil {
		t.Fatal(err)
	}

	keys := []Key{{PrivateKey: key.PrivateKey, Comment: "Deploy Key"}}
	requests := make(chan SignRequest, 1)
	reload := make(chan []Key, 1)
	path := testAgentPath(t)
	var srv *Server
	srv, err = Listen(path, func(_ context.Context, req SignRequest) bool {
		requests <- req
		select {
		case loaded := <-reload:
			srv.SetKeys(loaded, true)
		default:
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := dialAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	client := agent.NewClient(conn)

	srv.SetKeys(keys, false)
	srv.Lock()
	if list, err := client.List(); err != nil || len(list) != 0 {
		t.Fatalf("default locked list = %v, %v", list, err)
	}

	srv.SetKeys(keys, true)
	srv.Lock()
	list, err := client.List()
	if err != nil || len(list) != 1 || list[0].Comment != "" || ssh.FingerprintSHA256(list[0]) != key.KeyFingerprint {
		t.Fatalf("locked public list = %v, %v", list, err)
	}
	data := []byte("challenge")
	if _, err := client.Sign(unknown, data); err == nil || len(requests) != 0 {
		t.Fatal("unknown key did not fail without a prompt")
	}

	if _, err := client.Sign(list[0], data); err == nil {
		t.Fatal("signed with a parked public identity before unlocking")
	}
	expectRequest := func() {
		t.Helper()
		select {
		case <-requests:
		default:
			t.Fatal("missing signing request")
		}
	}
	expectRequest()
	reload <- keys
	sig, err := client.Sign(list[0], data)
	if err != nil || list[0].Verify(data, sig) != nil {
		t.Fatalf("sign after unlock = %v", err)
	}
	if req := <-requests; !req.Locked || req.Fingerprint != key.KeyFingerprint {
		t.Fatalf("request = %+v", req)
	}

	srv.Lock()
	reload <- nil
	if _, err := client.Sign(list[0], data); err == nil {
		t.Fatal("signed with a key that was unavailable after unlocking")
	}
	expectRequest()

	srv.SetKeys(keys, true)
	srv.Lock()
	srv.Clear()
	if list, err := client.List(); err != nil || len(list) != 0 {
		t.Fatalf("list after clear = %v, %v", list, err)
	}
}
