//go:build windows

package sshagent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/txchen/govault/internal/vaultcore/gen"
)

// testPipePath returns a pipe name no other test or process uses.
func testPipePath(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf(`\\.\pipe\govault-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
}

func dialPipe(t *testing.T, path string) net.Conn {
	t.Helper()
	timeout := 2 * time.Second
	conn, err := winio.DialPipe(path, &timeout)
	if err != nil {
		t.Fatalf("DialPipe(%s): %v", path, err)
	}
	return conn
}

func TestServer_NamedPipeListSignAndClear(t *testing.T) {
	path := testPipePath(t)
	var approvals int
	srv, err := Listen(path, func(_ context.Context, req SignRequest) bool {
		approvals++
		return approvals == 1 && req.Comment == "Deploy Key" && req.Fingerprint != ""
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	if srv.Path() != path {
		t.Fatalf("Path = %q, want %q", srv.Path(), path)
	}

	key, err := gen.GenerateEd25519SSHKey("deploy")
	if err != nil {
		t.Fatal(err)
	}
	if n := srv.SetKeys([]Key{{PrivateKey: key.PrivateKey, Comment: "Deploy Key"}, {PrivateKey: "garbage"}}, false); n != 1 {
		t.Fatalf("SetKeys loaded %d keys, want 1", n)
	}

	conn := dialPipe(t, path)
	defer conn.Close()
	client := agent.NewClient(conn)

	keys, err := client.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "Deploy Key" {
		t.Fatalf("List = (%v, %v)", keys, err)
	}
	if ssh.FingerprintSHA256(keys[0]) != key.KeyFingerprint {
		t.Fatal("fingerprint mismatch")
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
		t.Fatal("RemoveAll succeeded on read-only agent")
	}

	srv.Clear()
	if keys, err := client.List(); err != nil || len(keys) != 0 {
		t.Fatalf("List after Clear = (%v, %v)", keys, err)
	}

	if err := srv.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	timeout := 250 * time.Millisecond
	if conn, err := winio.DialPipe(path, &timeout); err == nil {
		_ = conn.Close()
		t.Fatal("the pipe still accepts clients after Close")
	}
}

func TestListen_PipeInUse(t *testing.T) {
	path := testPipePath(t)
	first, err := Listen(path, nil)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = first.Close() })

	if _, err := Listen(path, nil); !errors.Is(err, ErrInUse) {
		t.Fatalf("second Listen = %v, want ErrInUse", err)
	}

	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	second, err := Listen(path, nil)
	if err != nil {
		t.Fatalf("Listen after Close: %v", err)
	}
	_ = second.Close()
}
