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
	if !errors.Is(err, ErrPipeUnavailable) || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("lost Windows error on conflict: %v", err)
	}
	// Both agents must still be reachable after the failed third bind.
	for _, path := range []string{primary, fallback} {
		conn, err := dialAgent(path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if _, err := agent.NewClient(conn).List(); err != nil {
			t.Fatal(err)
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
	h := windows.Handle(conn.(interface{ Fd() uintptr }).Fd())
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("pipe DACL is not protected: %#x, %v", control, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		t.Fatalf("expected a single pipe access rule, got %v, %v", dacl, err)
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err := windows.GetAce(dacl, 0, &ace); err != nil {
		t.Fatal(err)
	}
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !sid.IsWellKnown(windows.WinLogonIdsSid) {
		t.Fatalf("expected a single allow rule for a logon SID, got %v", sid)
	}
	for _, g := range groups.AllGroups() {
		if sid.Equals(g.Sid) {
			return
		}
	}
	t.Fatalf("pipe SID %v does not belong to this logon", sid)
}
