package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
)

// AccountState contains encrypted and signed inputs only. The server's
// verifying key, public key and version are never trust anchors.
type AccountState struct {
	Private, Signing, Verifying, Public, SignedPublic, Security string
	Version                                                     *int
}

func verifyObject(encoded string, namespace uint64, kid []byte, pk *mldsa.PublicKey) (map[string]any, error) {
	b, err := decodeBase64(encoded, 16384)
	var parts []any
	if err != nil || DecodeCBOR(b, &parts) != nil || len(parts) != 4 {
		return nil, ErrAccountState
	}
	ph, _ := parts[0].([]byte)
	unprotected, _ := parts[1].(map[any]any)
	payloadBytes, _ := parts[2].([]byte)
	signature, _ := parts[3].([]byte)
	var h header
	if unprotected == nil || len(unprotected) != 0 || len(payloadBytes) == 0 || len(signature) != 2420 ||
		DecodeCBOR(ph, &h) != nil || len(h) != 4 || h[1] != int64(-48) || h[3] != uint64(60) || h[-80000] != namespace {
		return nil, ErrAccountState
	}
	id, _ := h[4].([]byte)
	msg := encode([]any{"Signature1", ph, []byte{}, payloadBytes})
	if !bytes.Equal(id, kid) || mldsa.Verify(pk, msg, signature, &mldsa.Options{}) != nil {
		return nil, ErrAccountState
	}
	var payload map[string]any
	if DecodeCBOR(payloadBytes, &payload) != nil {
		return nil, ErrAccountState
	}
	return payload, nil
}

func VerifyAccountState(k *SymmetricKey, state AccountState) (*rsa.PrivateKey, error) {
	if !k.IsXAES() {
		return nil, ErrAccountState
	}
	enc, err := ParseEncString(state.Signing)
	if err != nil {
		return nil, err
	}
	if enc.Type != EncCOSE {
		return nil, ErrAccountState
	}
	b, err := openCOSE(enc.COSE, k, uint64(101))
	if err != nil {
		return nil, err
	}
	defer clear(b)
	signing, err := readCOSEKey(b, 7, int64(-48), 1)
	defer clear(signing.Seed)
	if err != nil {
		return nil, err
	}
	if len(signing.Seed) != 32 || len(signing.Material) != 1312 {
		return nil, ErrAccountState
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), signing.Seed)
	if err != nil {
		return nil, ErrUnsupportedFormat
	}
	pk := sk.PublicKey()
	if !bytes.Equal(pk.Bytes(), signing.Material) {
		return nil, ErrAccountState
	}
	if state.Verifying != "" {
		raw, err := decodeBase64(state.Verifying, 4096)
		if err != nil {
			return nil, ErrAccountState
		}
		v, err := readCOSEKey(raw, 7, int64(-48), 2)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(v.ID, signing.ID) || !bytes.Equal(v.Material, pk.Bytes()) {
			return nil, ErrAccountState
		}
	}
	security, err := verifyObject(state.Security, 2, signing.ID, pk)
	if err != nil {
		return nil, err
	}
	version, ok := security["version"].(uint64)
	if !ok {
		return nil, ErrAccountState
	}
	if version != 2 {
		return nil, ErrUnsupportedFormat
	}
	if state.Version != nil && *state.Version != 2 {
		return nil, ErrAccountState
	}
	public, err := verifyObject(state.SignedPublic, 1, signing.ID, pk)
	if err != nil {
		return nil, err
	}
	algorithm, hasAlg := public["algorithm"].(uint64)
	format, hasFormat := public["contentFormat"].(uint64)
	if !hasAlg || !hasFormat {
		return nil, ErrAccountState
	}
	if algorithm != 0 || format != 0 {
		return nil, ErrUnsupportedFormat
	}
	priv, err := DecryptPrivateKey(state.Private, k)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	signed, _ := public["publicKey"].([]byte)
	if err != nil || priv.N.BitLen() != 2048 || priv.Validate() != nil || !bytes.Equal(spki, signed) || (state.Public != "" && state.Public != base64.StdEncoding.EncodeToString(spki)) {
		ZeroPrivateKey(priv)
		return nil, ErrAccountState
	}
	return priv, nil
}
