package browserbridge

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func pipeIdentity() (*uint16, *windows.SID, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, err
	}
	sid := user.User.Sid
	name, err := windows.UTF16PtrFromString(`\\.\pipe\dev.txchen.govault.browser.` + sid.String())
	return name, sid, err
}

func Dial() (*os.File, error) {
	name, sid, err := pipeIdentity()
	if err != nil {
		return nil, err
	}
	const access = windows.GENERIC_READ | windows.GENERIC_WRITE | windows.READ_CONTROL
	const flags = windows.FILE_FLAG_OVERLAPPED | windows.SECURITY_SQOS_PRESENT | windows.SECURITY_IDENTIFICATION
	// Accept creates the next instance after handing off the previous one.
	deadline := time.Now().Add(time.Second)
	var h windows.Handle
	for {
		h, err = windows.CreateFile(name, access, 0, nil, windows.OPEN_EXISTING, flags, 0)
		if err != windows.ERROR_PIPE_BUSY || time.Until(deadline) < 10*time.Millisecond {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err == nil {
		var owner *windows.SID
		owner, _, err = sd.Owner()
		if err == nil && !owner.Equals(sid) {
			err = errors.New("unexpected browser bridge pipe owner")
		}
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), "browser bridge"), nil
}

// Listener always holds a pipe instance, including between Accept calls,
// so another server cannot claim the name while the bridge is running.
type Listener struct {
	acceptMu sync.Mutex
	mu       sync.Mutex
	name     *uint16
	sa       windows.SecurityAttributes
	next     windows.Handle
	pending  *windows.Overlapped
	closed   bool
}

func Listen() (*Listener, error) {
	name, sid, err := pipeIdentity()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return nil, err
	}
	l := &Listener{name: name, sa: windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}}
	l.next, err = l.instance(windows.FILE_FLAG_FIRST_PIPE_INSTANCE)
	if err != nil {
		return nil, err
	}
	return l, nil
}
func (l *Listener) instance(flags uint32) (windows.Handle, error) {
	const access = windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED
	const mode = windows.PIPE_TYPE_BYTE | windows.PIPE_READMODE_BYTE | windows.PIPE_REJECT_REMOTE_CLIENTS
	return windows.CreateNamedPipe(l.name, access|flags, mode, windows.PIPE_UNLIMITED_INSTANCES, 16384, 16384, 0, &l.sa)
}
func (l *Listener) Accept() (*os.File, error) {
	l.acceptMu.Lock()
	defer l.acceptMu.Unlock()
	for {
		c, err := l.accept()
		if err != windows.ERROR_NO_DATA && err != windows.ERROR_BROKEN_PIPE {
			return c, err
		}
	}
}
func (l *Listener) accept() (*os.File, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil, net.ErrClosed
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(event)
	ov := &windows.Overlapped{HEvent: event}
	h := l.next
	err = windows.ConnectNamedPipe(h, ov)
	if err == windows.ERROR_IO_PENDING {
		l.pending = ov
		l.mu.Unlock()
		var n uint32
		err = windows.GetOverlappedResult(h, ov, &n, true)
		l.mu.Lock()
		l.pending = nil
		if l.closed {
			windows.CloseHandle(h)
			return nil, net.ErrClosed
		}
	}
	if err != nil && err != windows.ERROR_PIPE_CONNECTED {
		windows.DisconnectNamedPipe(h)
		return nil, err
	}
	next, err := l.instance(0)
	if err != nil {
		windows.DisconnectNamedPipe(h)
		return nil, err
	}
	l.next = next
	return os.NewFile(uintptr(h), "browser bridge"), nil
}
func (l *Listener) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.pending != nil {
		err := windows.CancelIoEx(l.next, l.pending)
		if err == windows.ERROR_NOT_FOUND {
			return nil
		}
		return err
	}
	return windows.CloseHandle(l.next)
}
