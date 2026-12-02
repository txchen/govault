package browserbridge

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"testing"
)

func TestFrameBoundaries(t *testing.T) {
	packet := func(n int, body []byte) []byte {
		return append(binary.LittleEndian.AppendUint32(nil, uint32(n)), body...)
	}
	max := append(bytes.Repeat([]byte(" "), MaxFrame-2), '{', '}')
	var buf bytes.Buffer
	if err := NewWriter(&buf).WriteFrame(max); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buf)
	if err != nil || !bytes.Equal(max, got) {
		t.Fatal("maximum frame did not round-trip", err)
	}
	for _, tc := range []struct {
		name string
		data []byte
		err  error
	}{{"eof", nil, io.EOF}, {"prefix", []byte{1}, io.ErrUnexpectedEOF}, {"empty", packet(0, nil), ErrFrame}, {"oversize", packet(MaxFrame+1, nil), ErrFrame}, {"missing body", packet(2, nil), io.ErrUnexpectedEOF}, {"short body", packet(2, []byte("{")), io.ErrUnexpectedEOF}} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.data))
			if !errors.Is(err, tc.err) {
				t.Fatalf("got %v", err)
			}
		})
	}
	for _, bad := range [][]byte{nil, []byte(`[]`), []byte(`{} {}`), []byte(`{"x":"\u0000"`), []byte{'{', '"', 255, '"', ':', '1', '}'}, append(max, ' ')} {
		buf.Reset()
		if err := NewWriter(&buf).WriteFrame(bad); err != ErrFrame || buf.Len() != 0 {
			t.Fatal("wrote invalid frame")
		}
		if _, err := ReadFrame(bytes.NewReader(packet(len(bad), bad))); err != ErrFrame {
			t.Fatal("accepted invalid frame")
		}
	}
}
func TestConcurrentWrites(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := w.WriteFrame([]byte(`{"ok":true}`)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for range 20 {
		if _, err := ReadFrame(&buf); err != nil {
			t.Fatal(err)
		}
	}
}
