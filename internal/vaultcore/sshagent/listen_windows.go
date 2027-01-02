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
		fallback = `\\.\pipe\govault-ssh-agent-` + sid
	}
	return listenPipe(path, fallback, sid)
}

// Each interactive logon gets its own SID, including separate logons by the
// same account. Never widen the ACL to the account if this lookup fails.
func logonSID() (string, error) {
	groups, err := windows.GetCurrentProcessToken().GetTokenGroups()
	if err != nil {
		return "", err
	}
	for _, g := range groups.AllGroups() {
		if g.Attributes&windows.SE_GROUP_LOGON_ID == windows.SE_GROUP_LOGON_ID {
			sid := g.Sid.String()
			if sid == "" {
				return "", errors.New("sshagent: cannot convert Windows logon SID to string")
			}
			return sid, nil
		}
	}
	return "", errors.New("sshagent: Windows logon SID unavailable")
}

func listenPipe(path, fallback, sid string) (net.Listener, error) {
	// ListenPipe uses FILE_CREATE on its first handle and rejects remote
	// clients. Also deny network logons in the protected DACL. Only the
	// current logon gets read/write (including creating further instances).
	cfg := &winio.PipeConfig{SecurityDescriptor: "D:P(D;;GRGW;;;NU)(A;;GRGW;;;" + sid + ")"}
	open := func(name string) (net.Listener, error) {
		ln, err := winio.ListenPipe(name, cfg)
		// Exclusive creation can report access denied for either a name
		// collision or a real permission failure. Keep the Windows error.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_PIPE_BUSY) ||
			errors.Is(err, windows.ERROR_FILE_EXISTS) ||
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
