package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestKeyEncodingAndPurpose(t *testing.T) {
	raw := make([]byte, 64)
	for i := range raw {
		raw[i] = byte(i)
	}
	old, _ := SymmetricKeyFromBytes(raw)
	if old.ID() != "ac4ecffb2e087a59180d1dd19950b8e9" || !bytes.Equal(old.Serialized(), raw) {
		t.Fatal("V1 ID or representation")
	}
	var v struct{ UserKey []byte }
	vector(t, "v2-pbkdf2-blob", &v)
	key, _ := SymmetricKeyFromBytes(v.UserKey)
	for _, s := range []string{"", "日本語", string(bytes.Repeat([]byte{'a'}, 32))} {
		wire, err := EncryptString(s, key)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecryptString(wire, key); err != nil || got != s {
			t.Fatal("string padding")
		}
		if _, err := UnwrapKey(wire, key); err == nil {
			t.Fatal("text as key")
		}
	}
	for _, i := range []int{2, 23, 29, len(v.UserKey) - 1} {
		raw := bytes.Clone(v.UserKey)
		raw[i] ^= 1
		if _, err := SymmetricKeyFromBytes(raw); err == nil {
			t.Fatal("invalid key accepted", i)
		}
	}
	k := key.Clone()
	k.Zero()
	if _, err := EncryptString("", k); err == nil {
		t.Fatal("zero key accepted")
	}
}

func TestStrictCBOR(t *testing.T) {
	for _, bad := range [][]byte{
		{0xa2, 1, 2, 1, 3}, // duplicate label
		{0xa0, 0},          // trailing bytes
		{0xbf, 0xff},       // indefinite map
		{0xc0, 0x60},       // tag
		{0x61, 0xff},       // invalid UTF-8
		bytes.Repeat([]byte{0x81}, 100),
	} {
		var v any
		if DecodeCBOR(bad, &v) == nil {
			t.Fatal("accepted malformed CBOR")
		}
	}
}

func TestType7Tampering(t *testing.T) {
	var v struct {
		UserKey             []byte
		EncryptedFolderName string
	}
	vector(t, "v2-pbkdf2-blob", &v)
	key, _ := SymmetricKeyFromBytes(v.UserKey)
	enc, _ := ParseEncString(v.EncryptedFolderName)
	var parts []any
	if err := DecodeCBOR(enc.COSE, &parts); err != nil {
		t.Fatal(err)
	}
	for _, value := range [][]byte{parts[0].([]byte), parts[1].(map[any]any)[uint64(5)].([]byte), parts[2].([]byte)} {
		for _, i := range []int{0, len(value) - 1} {
			value[i] ^= 1
			enc.COSE = encode(parts)
			if _, err := DecryptString(enc.String(), key); err == nil {
				t.Fatal("tampering not detected")
			}
			value[i] ^= 1
		}
	}
}

func TestClassifyType7(t *testing.T) {
	var v struct{ EncryptedFolderName string }
	vector(t, "v2-pbkdf2-blob", &v)
	ph := encode(header{1: -9999, 3: textContent, 4: make([]byte, 16)})
	unknown := encode([]any{ph, header{5: make([]byte, 24)}, make([]byte, 16)})
	for s, want := range map[string]EncStringKind{
		"7.2024": NotEncString,
		"7." + base64.StdEncoding.EncodeToString(unknown): MaybeEncString,
		v.EncryptedFolderName:                             IsEncString,
	} {
		if ClassifyEncString(s) != want {
			t.Fatal("wrong Type 7 classification")
		}
	}
}

func TestKeyErrorClassification(t *testing.T) {
	var master [32]byte
	stretched, err := StretchMasterKey(master)
	if err != nil {
		t.Fatal(err)
	}
	defer stretched.Zero()
	wire := func(label int, value any) []byte {
		h := header{1: 4, 2: make([]byte, 16), 3: xaes, 4: []int{3, 4, 5, 6}, -1: make([]byte, 32)}
		h[label] = value
		return padMin(encode(h), 65)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, ErrInvalidKeyLength},
		{"truncated", make([]byte, 16), ErrInvalidKeyLength},
		{"legacy CBC", make([]byte, 32), ErrUnsupportedFormat},
		{"short", make([]byte, 63), ErrInvalidKeyLength},
		{"oversized", make([]byte, 300), ErrInvalidKeyLength},
		{"padding", make([]byte, 69), ErrInvalidPadding},
		{"bad CBOR", padMin([]byte{0xff}, 65), ErrInvalidEncString},
		{"missing fields", padMin([]byte{0xa0}, 65), ErrInvalidEncString},
		{"wrong material length", wire(-1, make([]byte, 31)), ErrInvalidKeyLength},
		{"kty", wire(1, 9), ErrUnsupportedFormat},
		{"alg", wire(3, -12345), ErrUnsupportedFormat},
		{"ops", wire(4, []int{4}), ErrUnsupportedFormat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SymmetricKeyFromBytes(tc.raw); !errors.Is(err, tc.want) {
				t.Fatalf("decode: %v", err)
			}
			enc, err := EncryptBytes(tc.raw, stretched)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecryptUserKey(enc.String(), master); !errors.Is(err, tc.want) {
				t.Fatalf("unwrap: %v", err)
			}
		})
	}
}

func TestSigningKeyErrors(t *testing.T) {
	var v struct {
		UserKey     []byte
		AccountKeys struct {
			SignatureKeyPair struct{ WrappedSigningKey, VerifyingKey string }
		}
	}
	vector(t, "v2-pbkdf2-blob", &v)
	k, err := SymmetricKeyFromBytes(v.UserKey)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Zero()
	pair := v.AccountKeys.SignatureKeyPair
	alternate := func(raw []byte) []byte {
		var h header
		if err := DecodeCBOR(raw, &h); err != nil {
			t.Fatal(err)
		}
		h[3] = -9999
		return encode(h)
	}
	enc, err := ParseEncString(pair.WrappedSigningKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := openCOSE(enc.COSE, k, uint64(101))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := sealCOSE(alternate(raw), k, uint64(101))
	if err != nil {
		t.Fatal(err)
	}
	verifyKey := base64.StdEncoding.EncodeToString(alternate(decode64(t, pair.VerifyingKey)))
	for _, state := range []AccountState{
		{Signing: changed.String()},
		{Signing: pair.WrappedSigningKey, Verifying: verifyKey},
	} {
		if _, err := VerifyAccountState(k, state); !errors.Is(err, ErrUnsupportedFormat) {
			t.Fatalf("unsupported signature algorithm: %v", err)
		}
	}
}

func FuzzWire(f *testing.F) {
	f.Add([]byte("7.gA=="))
	f.Add(make([]byte, 65))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = SymmetricKeyFromBytes(b)
		_, _ = parseEncrypt0(b)
		if enc, err := ParseEncString(string(b)); err == nil {
			_, _ = ParseEncString(enc.String())
		}
	})
}
