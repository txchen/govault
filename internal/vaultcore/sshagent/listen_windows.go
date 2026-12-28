//go:build windows

package sshagent

import (
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func listen(path string) (net.Listener, error) {
	sid, err := logonSID()
	if err != nil {
		return nil, err
	}
	var fallback string
	if path == WindowsPipe {
		fallback = `\\.\pipe\govault-ssh-agent-` + sid.String()
	}
	return listenPipe(path, fallback, sid)
}

// Each interactive logon gets its own SID, including separate logons by the
// same account. Never widen the ACL to the account if this lookup fails.
func logonSID() (*windows.SID, error) {
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return nil, err
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			return g.Sid, nil
		}
	}
	return nil, errors.New("sshagent: Windows logon SID unavailable")
}

func listenPipe(path, fallback string, sid *windows.SID) (net.Listener, error) {
	// ListenPipe exclusively creates the pipe and rejects remote clients.
	// Generic read/write covers OpenSSH clients and creating further instances.
	cfg := &winio.PipeConfig{SecurityDescriptor: "D:P(A;;GRGW;;;" + sid.String() + ")"}
	open := func(name string) (net.Listener, error) {
		ln, err := winio.ListenPipe(name, cfg)
		// Exclusive creation can report access denied for either a name
		// collision or a real permission failure. Keep the Windows error.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_PIPE_BUSY) ||
			errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return nil, fmt.Errorf("%w: %w", ErrPipeUnavailable, err)
		}
		return ln, err
	}
	ln, err := open(path)
	if fallback != "" && errors.Is(err, ErrPipeUnavailable) {
		return open(fallback)
	}
	return ln, err
}
