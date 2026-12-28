package main

import (
	"path/filepath"
	"testing"
)

func TestSSHAgentHostPath(t *testing.T) {
	dir := t.TempDir()
	for goos, want := range map[string]string{
		"windows": `\\.\pipe\openssh-ssh-agent`,
		"linux":   filepath.Join(dir, "ssh-agent.sock"),
		"darwin":  filepath.Join(dir, "ssh-agent.sock"),
	} {
		if got := newSSHAgentHost(goos, dir).path; got != want {
			t.Errorf("%s agent path = %q, want %q", goos, got, want)
		}
	}
}
