//go:build darwin || linux

package browserbridge

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixListener(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "gv-b-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bridge.sock")
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	for _, kind := range []string{"file", "symlink", "live", "stale"} {
		t.Run(kind, func(t *testing.T) {
			switch kind {
			case "file":
				err = os.WriteFile(path, nil, 0600)
			case "symlink":
				err = os.Symlink("missing", path)
			case "live", "stale":
				var ln *net.UnixListener
				ln, err = net.ListenUnix("unix", addr)
				if err == nil {
					err = os.Chmod(path, 0600)
					if kind == "stale" {
						ln.SetUnlinkOnClose(false)
						ln.Close()
					} else {
						defer ln.Close()
					}
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			defer os.Remove(path)
			ln, err := listenUnix(dir)
			if kind != "stale" {
				if err == nil {
					ln.Close()
					t.Fatal("replaced", kind)
				}
				if _, err := os.Lstat(path); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			if err := privateMode(path, os.ModeSocket, 0600); err != nil {
				t.Fatal(err)
			}
			if other, err := listenUnix(dir); err == nil {
				other.Close()
				t.Fatal("second listener")
			}
			var clients, peers []net.Conn
			for range 2 {
				c, err := net.DialUnix("unix", nil, addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				peer, err := ln.Accept()
				if err != nil {
					t.Fatal(err)
				}
				clients = append(clients, c)
				peers = append(peers, peer)
			}
			for i, c := range clients {
				peers[i].Close()
				if _, err = c.Read(make([]byte, 1)); err != io.EOF {
					t.Fatal(err)
				}
			}
		})
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if l, err := listenUnix(dir); err == nil {
		l.Close()
		t.Fatal("accepted public directory")
	}
}
