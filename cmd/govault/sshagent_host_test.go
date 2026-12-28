package main

import (
	"strings"
	"testing"
)

func TestSSHAgentHostWindowsPipe(t *testing.T) {
	h := newSSHAgentHost("windows", t.TempDir())
	if h == nil {
		t.Fatal("Windows lost its ssh-agent host")
	}
	if got := h.SocketPath(); got != sshAgentPipePath {
		t.Fatalf("Windows ssh-agent path = %q, want %q", got, sshAgentPipePath)
	}
	if h.srv != nil {
		t.Fatal("Windows ssh-agent host started a server before Start")
	}
	// A host that never started must ignore lifecycle calls.
	h.Lock()
	h.Clear()
	h.Stop()
}

func TestSSHAgentHostUnixSocket(t *testing.T) {
	h := newSSHAgentHost("linux", t.TempDir())
	if h == nil {
		t.Fatal("Linux lost its ssh-agent host")
	}
	if got := h.SocketPath(); !strings.HasSuffix(got, "ssh-agent.sock") {
		t.Fatalf("Linux ssh-agent path = %q, want a Unix socket", got)
	}
}
