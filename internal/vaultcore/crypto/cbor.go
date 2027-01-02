package crypto

import (
	"bytes"

	"github.com/fxamacker/cbor/v2"
)

var wireDecoder = func() cbor.DecMode {
	simple, err := cbor.NewSimpleValueRegistryFromDefaults(cbor.WithRejectedSimpleValue(23))
	if err != nil {
		panic(err)
	}
	m, err := (cbor.DecOptions{
		SimpleValues: simple,
		DupMapKey:    cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden, UTF8: cbor.UTF8RejectInvalid, FieldNameMatching: cbor.FieldNameMatchingCaseSensitive,
		MaxNestedLevels: 16, MaxArrayElements: 8192, MaxMapPairs: 256,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

var wireEncoder = func() cbor.EncMode {
	m, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		panic(err)
	}
	return m
}()

func DecodeCBOR(data []byte, out any) error {
	if len(data) > 500000 || wireDecoder.Unmarshal(data, out) != nil {
		return ErrInvalidEncString
	}
	return nil
}
func EncodeCBOR(value any) ([]byte, error) { return wireEncoder.Marshal(value) }

// Only used with fixed protocol structures of primitive values.
func encode(value any) []byte {
	b, err := EncodeCBOR(value)
	if err != nil {
		panic(err)
	}
	return b
}

func padMin(raw []byte, minSize int) []byte {
	n := max(1, minSize-len(raw))
	return append(raw, bytes.Repeat([]byte{byte(n)}, n)...)
}

func unpadMin(raw []byte, minSize int) ([]byte, error) {
	if len(raw) < minSize {
		return nil, ErrInvalidPadding
	}
	n := int(raw[len(raw)-1])
	if n == 0 || n > len(raw) || (len(raw) > minSize && n != 1) || !bytes.Equal(raw[len(raw)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, ErrInvalidPadding
	}
	return raw[:len(raw)-n], nil
}
