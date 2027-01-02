package crypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
)

const (
	textContent   = "application/x.bitwarden.utf8-padded"
	legacyContent = "application/x.bitwarden.legacy-key"
	vaultContent  = "application/x.bitwarden.cbor-padded"
)

type encrypt0 struct {
	_           struct{} `cbor:",toarray"`
	Protected   []byte
	Unprotected map[int][]byte
	Ciphertext  []byte
}

type header map[int]any

func parseEncrypt0(raw []byte) (*encrypt0, error) {
	var parts []any
	if wireDecoder.Unmarshal(raw, &parts) != nil || len(parts) != 3 {
		return nil, ErrInvalidEncString
	}
	ph, _ := parts[0].([]byte)
	unprotected, _ := parts[1].(map[any]any)
	nonce, _ := unprotected[uint64(5)].([]byte)
	ct, _ := parts[2].([]byte)
	if len(ph) == 0 || len(ph) > 256 || len(unprotected) != 1 || len(ct) < 16 {
		return nil, ErrInvalidEncString
	}
	e := encrypt0{Protected: ph, Unprotected: map[int][]byte{5: nonce}, Ciphertext: ct}
	var h header
	if DecodeCBOR(e.Protected, &h) != nil {
		return nil, ErrInvalidEncString
	}
	kid, _ := h[4].([]byte)
	if len(kid) != 16 || h[3] == nil {
		return nil, ErrInvalidEncString
	}
	n := len(e.Unprotected[5])
	switch h[1] {
	case int64(xaes):
		switch h[3].(type) {
		case uint64, string:
		default:
			return nil, ErrInvalidEncString
		}
		if n != 24 || len(h) != 3 {
			return nil, ErrInvalidEncString
		}
	case uint64(gcm):
		if n != 12 || len(h) != 5 || h[-80002] != uint64(2) || h[-80001] != uint64(1) || h[3] != vaultContent {
			return nil, ErrInvalidEncString
		}
	default:
		return nil, ErrUnsupportedFormat
	}
	return &e, nil
}

// XAES-256-GCM (C2SP): CMAC counter KDF on the first nonce half,
// then ordinary AES-GCM with the second half.
func xaesGCM(key, prefix []byte) (cipher.AEAD, error) {
	if len(key) != 32 || len(prefix) != 12 {
		return nil, ErrInvalidKeyLength
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var l, block [16]byte
	defer clear(l[:])
	defer clear(block[:])
	b.Encrypt(l[:], l[:])
	mask := byte(0) - (l[0] >> 7)
	for i := range 15 {
		l[i] = l[i]<<1 | l[i+1]>>7
	}
	l[15] = l[15]<<1 ^ (0x87 & mask)
	var derived [32]byte
	defer clear(derived[:])
	for i := range 2 {
		block = [16]byte{0, byte(i + 1), 'X', 0}
		copy(block[4:], prefix)
		for j := range block {
			block[j] ^= l[j]
		}
		b.Encrypt(derived[i*16:], block[:])
	}
	return aesGCM(derived[:])
}
func aesGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (k *SymmetricKey) aead(nonce []byte) (cipher.AEAD, error) {
	if k.IsXAES() && len(nonce) == 24 {
		return xaesGCM(k.Enc[:], nonce[:12])
	}
	if k != nil && k.alg == gcm && len(nonce) == 12 {
		return aesGCM(k.Enc[:])
	}
	return nil, ErrInvalidKeyLength
}

func encStructure(ph []byte) []byte { return encode([]any{"Encrypt0", ph, []byte{}}) }

func sealCOSE(pt []byte, key *SymmetricKey, content any) (*EncString, error) {
	if !key.IsXAES() {
		return nil, ErrInvalidKeyLength
	}
	nonce := make([]byte, 24)
	rand.Read(nonce)
	ph := encode(header{1: xaes, 3: content, 4: key.kid[:]})
	a, err := key.aead(nonce)
	if err != nil {
		return nil, err
	}
	return &EncString{Type: EncCOSE, COSE: sealEncrypt0(a, nonce, ph, pt)}, nil
}
func sealEncrypt0(a cipher.AEAD, nonce, ph, pt []byte) []byte {
	ct := a.Seal(nil, nonce[len(nonce)-12:], pt, encStructure(ph))
	return encode(encrypt0{Protected: ph, Unprotected: map[int][]byte{5: nonce}, Ciphertext: ct})
}
func openCOSE(raw []byte, key *SymmetricKey, content any) ([]byte, error) {
	e, err := parseEncrypt0(raw)
	if err != nil {
		return nil, err
	}
	var h header
	if DecodeCBOR(e.Protected, &h) != nil || key == nil {
		return nil, ErrInvalidEncString
	}
	kid, _ := h[4].([]byte)
	if !bytes.Equal(kid, key.kid[:]) {
		return nil, ErrInvalidMAC
	}
	if h[3] != content {
		return nil, ErrUnsupportedFormat
	}
	nonce := e.Unprotected[5]
	a, err := key.aead(nonce)
	if err != nil {
		return nil, err
	}
	pt, err := a.Open(nil, nonce[len(nonce)-12:], e.Ciphertext, encStructure(e.Protected))
	if err != nil {
		return nil, ErrInvalidMAC
	}
	return pt, nil
}

func WrapKey(k, owner *SymmetricKey) (string, error) {
	if !k.isLegacy() && !k.IsXAES() {
		return "", ErrInvalidKeyLength
	}
	var enc *EncString
	var err error
	if owner.IsXAES() {
		var b []byte
		var ct any = legacyContent
		if k.IsXAES() {
			b = k.rawCOSE()
			ct = uint64(101)
		} else {
			b = k.Serialized()
		}
		defer clear(b)
		enc, err = sealCOSE(b, owner, ct)
	} else {
		b := k.Serialized()
		defer clear(b)
		enc, err = EncryptBytes(b, owner)
	}
	if err != nil {
		return "", err
	}
	return enc.String(), nil
}

func UnwrapKey(s string, owner *SymmetricKey) (*SymmetricKey, error) {
	e, err := ParseEncString(s)
	if err != nil {
		return nil, err
	}
	if e.Type == EncCOSE {
		var h header
		wire, err := parseEncrypt0(e.COSE)
		if err != nil || DecodeCBOR(wire.Protected, &h) != nil {
			return nil, ErrInvalidEncString
		}
		switch h[3] {
		case legacyContent:
			b, err := openCOSE(e.COSE, owner, legacyContent)
			if err != nil {
				return nil, err
			}
			defer clear(b)
			if len(b) != 64 {
				return nil, ErrUnsupportedFormat
			}
			return SymmetricKeyFromBytes(b)
		case uint64(101):
			b, err := openCOSE(e.COSE, owner, uint64(101))
			if err != nil {
				return nil, err
			}
			defer clear(b)
			return parseCOSEKey(b, xaes)
		default:
			return nil, ErrUnsupportedFormat
		}
	}
	b, err := DecryptBytes(e, owner)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return SymmetricKeyFromBytes(b)
}

func decodeBase64(s string, maxLen int) ([]byte, error) {
	if len(s) == 0 || len(s) > maxLen {
		return nil, ErrInvalidEncString
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrInvalidEncString
	}
	return raw, nil
}
