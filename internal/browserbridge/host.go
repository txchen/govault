package browserbridge

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

func AllowedIdentity(id string) bool {
	return id == FirefoxID || slices.Contains(ChromiumOrigins(), id)
}

// launch distinguishes a rejected browser launch (true, empty identity) from
// ordinary CLI arguments. Examine argv[1] only, not paths passed to commands.
func launch(args []string, goos string, origins []string) (bool, string) {
	if len(args) == 0 {
		return false, ""
	}
	first := args[0]
	if strings.HasPrefix(first, "chrome-extension://") {
		if len(args) == 2 && goos == "windows" {
			n, ok := strings.CutPrefix(args[1], "--parent-window=")
			if !ok {
				return true, ""
			}
			if _, err := strconv.ParseUint(n, 10, 64); err != nil {
				return true, ""
			}
		} else if len(args) != 1 {
			return true, ""
		}
		if slices.Contains(origins, first) {
			return true, first
		}
		return true, ""
	}
	name := filepath.Base(first)
	if name != "dev.txchen.govault.json" && name != "dev.txchen.govault.dev.json" {
		return false, ""
	}
	if filepath.IsAbs(first) && name == HostName+".json" && len(args) == 2 && args[1] == FirefoxID {
		return true, FirefoxID
	}
	return true, ""
}

// RunHost returns false only for a normal gv invocation. Host failure is
// deliberately quiet: stdout is a protocol stream, not a diagnostic channel.
func RunHost(args []string) bool {
	host, id := launch(args, runtime.GOOS, ChromiumOrigins())
	if !host {
		return false
	}
	if id == "" {
		return true
	}
	conn, err := Dial()
	if err != nil {
		return true
	}
	defer conn.Close()
	hello, _ := json.Marshal(struct {
		Identity string `json:"identity"`
	}{id})
	if err := NewWriter(conn).WriteFrame(hello); err != nil {
		return true
	}
	relay(os.Stdin, os.Stdout, conn)
	return true
}

// The host is a dedicated process: returning on either EOF lets main exit
// even when the other reader is blocked on a browser-owned stdio handle.
func relay(in io.Reader, out io.Writer, conn io.ReadWriter) {
	done := make(chan struct{}, 2)
	copyFrames := func(dst io.Writer, src io.Reader) {
		defer func() { done <- struct{}{} }()
		w := NewWriter(dst)
		for {
			p, err := ReadFrame(src)
			if err != nil || w.WriteFrame(p) != nil {
				return
			}
		}
	}
	go copyFrames(conn, in)
	go copyFrames(out, conn)
	<-done
}
