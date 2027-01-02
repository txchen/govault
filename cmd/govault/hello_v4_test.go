package main

import (
	"bytes"
	"testing"
)

func TestHelloVariableEnvelope(t *testing.T) {
	a := helloAccount{5}
	e := append(a.header([]byte("0123456789abcdef")), make([]byte, 5)...)
	e[4] = 4
	kek := bytes.Repeat([]byte{3}, 32)
	raw := bytes.Repeat([]byte{7}, 69)
	if err := sealHello(e, kek, raw); err != nil {
		t.Fatal(err)
	}
	got, err := openHello(e, kek)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("round trip")
	}
	if _, err := a.keyName(e); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{4, 5, helloNonceOffset, len(e) - 1} {
		e[i] ^= 1
		if _, err := openHello(e, kek); err == nil {
			t.Fatal("mutation accepted")
		}
		e[i] ^= 1
	}
	for _, n := range []int{0, 4, helloEnvelopeSize, len(e) - 1} {
		if _, err := openHello(e[:n], kek); err == nil {
			t.Fatal("truncation accepted")
		}
	}
}
