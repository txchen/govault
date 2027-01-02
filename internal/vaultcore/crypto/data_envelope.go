package crypto

import (
	"crypto/rand"
	"encoding/base64"
)

func OpenVaultItem(ik *SymmetricKey, wrapped, envelope string) ([]byte, error) {
	if !ik.isLegacy() || len(wrapped) > 1024 {
		return nil, ErrUnsupportedFormat
	}
	e, err := ParseEncString(wrapped)
	if err != nil {
		return nil, err
	}
	raw, err := DecryptBytes(e, ik)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	return OpenDataEnvelope(raw, envelope)
}

// OpenDataEnvelope accepts only the serialized, decrypt-only CEK.
func OpenDataEnvelope(raw []byte, envelope string) ([]byte, error) {
	b, err := unpadMin(raw, 65)
	if err != nil {
		return nil, err
	}
	cek, err := parseCOSEKey(b, gcm)
	if err != nil {
		return nil, err
	}
	defer cek.Zero()
	wire, err := decodeBase64(envelope, 500000)
	if err != nil {
		return nil, err
	}
	padded, err := openCOSE(wire, cek, vaultContent)
	if err != nil {
		return nil, err
	}
	pt, err := unpadMin(padded, 64)
	if err != nil {
		clear(padded)
		return nil, err
	}
	return pt, nil
}

func SealVaultItem(ik *SymmetricKey, raw []byte) (wrapped, envelope string, err error) {
	if !ik.isLegacy() || len(raw) > 500000 {
		return "", "", ErrInvalidEncString
	}
	cek := &SymmetricKey{alg: gcm}
	defer cek.Zero()
	rand.Read(cek.kid[:])
	rand.Read(cek.Enc[:])
	nonce := make([]byte, 12)
	rand.Read(nonce)
	ph := encode(header{1: gcm, 3: vaultContent, 4: cek.kid[:], -80002: 2, -80001: 1})
	a, err := cek.aead(nonce)
	if err != nil {
		return "", "", err
	}
	padded := padMin(raw[:len(raw):len(raw)], 64)
	defer clear(padded)
	wire := sealEncrypt0(a, nonce, ph, padded)

	b := cek.Serialized()
	defer clear(b)
	enc, err := EncryptBytes(b, ik)
	if err != nil {
		return "", "", err
	}
	return enc.String(), base64.StdEncoding.EncodeToString(wire), nil
}
