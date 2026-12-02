// Package browserbridge implements the bounded native-messaging transport.
package browserbridge

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"unicode/utf8"
)

const MaxFrame = 256 << 10

var ErrFrame = errors.New("invalid browser bridge frame")

func validObject(p []byte) bool {
	trimmed := bytes.TrimLeft(p, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '{' && utf8.Valid(p) && json.Valid(p)
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(header[:])
	if n == 0 || n > MaxFrame {
		return nil, ErrFrame
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if !validObject(p) {
		return nil, ErrFrame
	}
	return p, nil
}

// Writer serializes complete frames. After a write error the stream must be closed.
type Writer struct {
	mu sync.Mutex
	w  io.Writer
}

func NewWriter(w io.Writer) *Writer { return &Writer{w: w} }
func (w *Writer) WriteFrame(p []byte) error {
	if len(p) > MaxFrame || !validObject(p) {
		return ErrFrame
	}
	var header [4]byte
	binary.LittleEndian.PutUint32(header[:], uint32(len(p)))
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, part := range [][]byte{header[:], p} {
		n, err := w.w.Write(part)
		if err != nil {
			return err
		}
		if n != len(part) {
			return io.ErrShortWrite
		}
	}
	return nil
}
