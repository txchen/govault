//go:build !darwin && !linux && !windows

package browserbridge

import (
	"errors"
	"io"
)

var errUnsupported = errors.New("browser bridge unavailable on this platform")

type Listener struct{}

func Listen() (*Listener, error)                      { return nil, errUnsupported }
func Dial() (io.ReadWriteCloser, error)               { return nil, errUnsupported }
func (*Listener) Accept() (io.ReadWriteCloser, error) { return nil, errUnsupported }
func (*Listener) Close() error                        { return nil }
