//go:build windows

package sshagent

import (
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// probeTimeout bounds how long listen waits for a pipe that already exists to
// answer before it gives up on the in-use check.
const probeTimeout = 250 * time.Millisecond

// listen creates the user-private named pipe at path, such as
// \\.\pipe\openssh-ssh-agent. Windows OpenSSH clients dial that name, so a
// pipe another process already serves is ErrInUse, the way a connected Unix
// socket is. A closed pipe is gone with its handles, so no stale cleanup is
// needed here.
func listen(path string) (net.Listener, error) {
	timeout := probeTimeout
	if conn, err := winio.DialPipe(path, &timeout); err == nil {
		_ = conn.Close()
		return nil, ErrInUse
	}
	sddl, err := ownerOnlySDDL()
	if err != nil {
		return nil, err
	}
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: sddl})
	if err != nil {
		// The pipe took its first instance between the probe and here.
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return nil, ErrInUse
		}
		return nil, err
	}
	return ln, nil
}

// ownerOnlySDDL grants the current user full access and no one else, matching
// the 0600 socket the Unix build creates.
func ownerOnlySDDL() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	sid := user.User.Sid.String()
	return fmt.Sprintf("D:P(A;;GA;;;%s)", sid), nil
}
