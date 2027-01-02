//go:build windows

package sshagent

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"github.com/txchen/govault/internal/vaultcore/gen"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
)

func testAgentPath(t *testing.T) string {
	// Never bind the user's live OpenSSH agent address in tests.
	return `\\.\pipe\govault-test-` + rand.Text()
}

func dialAgent(path string) (net.Conn, error) {
	return winio.DialPipe(path, nil)
}

func TestWindowsPipeFallback(t *testing.T) {
	sid, err := logonSID()
	if err != nil {
		t.Fatal(err)
	}
	primary, fallback := testAgentPath(t), testAgentPath(t)
	first, err := listenPipe(primary, fallback, sid)
	if err != nil {
		t.Fatal(err)
	}
	other := serve(first, nil)
	defer other.Close()
	if other.Path() != primary {
		t.Fatalf("available primary was skipped: %q", other.Path())
	}
	second, err := listenPipe(primary, fallback, sid)
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(second, nil)
	defer srv.Close()
	if srv.Path() != fallback {
		t.Fatalf("bound %q, want %q", srv.Path(), fallback)
	}
	third, err := listenPipe(primary, fallback, sid)
	if err == nil {
		third.Close()
		t.Fatal("bound a pipe already in use")
	}
	var errno windows.Errno
	if !errors.Is(err, ErrPipeUnavailable) || !errors.As(err, &errno) {
		t.Fatalf("lost Windows error on conflict: %v", err)
	}
	// Only the fallback should serve GoVault's key. Never publish keys on
	// the pre-existing listener, even when its DACL permits our logon.
	key, err := gen.GenerateEd25519SSHKey("fallback")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)
	for path, want := range map[string]int{primary: 0, fallback: 1} {
		conn, err := dialAgent(path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if keys, err := agent.NewClient(conn).List(); err != nil || len(keys) != want {
			t.Fatalf("List on %s: %d keys, %v; want %d keys", path, len(keys), err, want)
		}
	}
}

type pipeHandle interface{ Fd() uintptr }

func TestWindowsPipeLifecycle(t *testing.T) {
	// Reuse the same name: a leaked listener or server instance prevents
	// exclusive creation on the next iteration.
	path := testAgentPath(t)
	for i := 0; i < 12; i++ {
		srv, err := Listen(path, nil)
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		t.Cleanup(func() { _ = srv.shutdown() })
		clients := []net.Conn{activeClient(t, path), activeClient(t, path)}
		// Leave a partial request on one pipe and an idle read on the other.
		_ = clients[0].SetWriteDeadline(time.Now().Add(3 * time.Second))
		if _, err := clients[0].Write([]byte{0, 0}); err != nil {
			t.Fatal(err)
		}
		srv.mu.RLock()
		var pipes []pipeHandle
		for conn := range srv.conns {
			pipes = append(pipes, conn.(pipeHandle))
		}
		srv.mu.RUnlock()
		if len(pipes) != len(clients) {
			t.Fatalf("got %d server pipes, want %d", len(pipes), len(clients))
		}

		closed := make(chan error, 1)
		go func() { closed <- srv.Close() }() // Joins the accept loop and all clients.
		select {
		case err := <-closed:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("shutdown %d blocked with active clients", i)
		}
		for _, p := range pipes {
			if p.Fd() != 0 {
				t.Fatalf("shutdown %d retained server handle %v", i, p.Fd())
			}
		}
		for _, conn := range clients {
			_ = conn.Close()
		}
	}
}

func TestWindowsOpenSSH(t *testing.T) {
	sshAdd := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh-add.exe")
	if _, err := os.Stat(sshAdd); os.IsNotExist(err) {
		t.Skip("Windows OpenSSH is not installed")
	}
	key, err := gen.GenerateEd25519SSHKey("govault-test")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := Listen(testAgentPath(t), func(_ context.Context, req SignRequest) bool {
		return req.Fingerprint == key.KeyFingerprint
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.SetKeys([]Key{{PrivateKey: key.PrivateKey}}, false)

	run := func(args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, sshAdd, args...)
		cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+srv.Path())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-add %v: %v: %s", args, err, out)
		}
		return string(out)
	}
	if !strings.Contains(run("-l"), key.KeyFingerprint) {
		t.Fatal("ssh-add did not list the test key")
	}
	pub := filepath.Join(t.TempDir(), "test.pub")
	if err := os.WriteFile(pub, []byte(key.PublicKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("-T", pub) // Sign and verify with the public key's matching agent identity.
}

func TestPipeAccessRestrictedToCurrentLogon(t *testing.T) {
	srv, err := Listen(testAgentPath(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	conn, err := dialAgent(srv.Path())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h := windows.Handle(conn.(pipeHandle).Fd())
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("pipe DACL is not protected: %#x, %v", control, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		t.Fatalf("expected network deny and logon allow, got %v, %v", dacl, err)
	}
	// Check the installed DACL, independently of go-winio's transport-level
	// FILE_PIPE_REJECT_REMOTE_CLIENTS. Windows may map the generic masks.
	getSID := func(index uint32, kind byte) *windows.SID {
		t.Helper()
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, index, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != kind || ace.Header.AceFlags != 0 ||
			(ace.Mask != windows.GENERIC_READ|windows.GENERIC_WRITE &&
				ace.Mask != windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE) {
			t.Fatalf("unexpected pipe ACE %d: %+v", index, ace)
		}
		return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	}
	if !getSID(0, windows.ACCESS_DENIED_ACE_TYPE).IsWellKnown(windows.WinNetworkSid) {
		t.Fatal("first ACE must deny network logons")
	}
	sid := getSID(1, windows.ACCESS_ALLOWED_ACE_TYPE)
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID && sid.Equals(g.Sid) {
			return
		}
	}
	t.Fatalf("pipe SID %v does not belong to this logon", sid)
}
