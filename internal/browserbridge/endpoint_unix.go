//go:build linux || darwin

package browserbridge

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func privateMode(path string, kind os.FileMode, perm os.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st := fi.Sys().(*syscall.Stat_t)
	if fi.Mode().Type() != kind || fi.Mode().Perm() != perm || st.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("unsafe browser bridge endpoint: %s", path)
	}
	return nil
}

func endpointDir() (string, error) {
	if runtime.GOOS == "linux" {
		base := os.Getenv("XDG_RUNTIME_DIR")
		if base == "" {
			base = fmt.Sprintf("/run/user/%d", os.Getuid())
			if errors.Is(privateMode(base, os.ModeDir, 0700), os.ErrNotExist) {
				base = ""
			}
		}
		if base != "" {
			if !filepath.IsAbs(base) {
				return "", errors.New("relative runtime directory")
			}
			if err := privateMode(base, os.ModeDir, 0700); err != nil {
				return "", err
			}
			return filepath.Join(base, "govault"), nil
		}
	}
	return fmt.Sprintf("/tmp/dev.txchen.govault-%d", os.Getuid()), nil
}

func Dial() (*net.UnixConn, error) {
	dir, err := endpointDir()
	if err != nil {
		return nil, err
	}
	if err := privateMode(dir, os.ModeDir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "bridge.sock")
	if err := privateMode(path, os.ModeSocket, 0600); err != nil {
		return nil, err
	}
	return net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
}

type Listener struct {
	*net.UnixListener
	path     string
	info     os.FileInfo
	lock     *os.File
	once     sync.Once
	closeErr error
}

func (l *Listener) Close() error {
	l.once.Do(func() {
		l.closeErr = l.UnixListener.Close()
		if info, err := os.Lstat(l.path); err == nil && os.SameFile(l.info, info) {
			_ = os.Remove(l.path)
		}
		_ = l.lock.Close()
	})
	return l.closeErr
}

func Listen() (*Listener, error) {
	dir, err := endpointDir()
	if err != nil {
		return nil, err
	}
	return listenUnix(dir)
}
func listenUnix(dir string) (listener *Listener, err error) {
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := privateMode(dir, os.ModeDir, 0700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, "bridge.lock")
	lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			lock.Close()
		}
	}()
	if err := privateMode(lockPath, 0, 0600); err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "bridge.sock")
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	switch err := privateMode(path, os.ModeSocket, 0600); {
	case err == nil:
		c, err := net.DialTimeout("unix", path, time.Second)
		if err == nil {
			c.Close()
			return nil, errors.New("bridge socket is active")
		}
		if !errors.Is(err, unix.ECONNREFUSED) {
			return nil, err
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	ln.SetUnlinkOnClose(false)
	info, err := os.Lstat(path)
	if err != nil {
		ln.Close()
		return nil, err
	}
	return &Listener{UnixListener: ln, lock: lock, path: path, info: info}, nil
}
