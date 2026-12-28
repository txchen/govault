//go:build unix

package sshagent

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func testAgentPath(t *testing.T) string {
	// Leave room for the test name in macOS's short Unix socket path limit.
	return filepath.Join(t.TempDir(), "s")
}

func dialAgent(path string) (net.Conn, error) {
	return net.Dial("unix", path)
}

func TestUnixSocket(t *testing.T) {
	path := testAgentPath(t)
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, nil); err != ErrNotSocket {
		t.Fatalf("Listen over regular file = %v, want ErrNotSocket", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	srv, err := Listen(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v", fi.Mode())
	}
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("socket not removed on Close: %v", err)
	}
}
