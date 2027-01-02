package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

const (
	legacy           = -70011
	xaes             = -70010
	gcm              = 3
	MaxSerializedKey = 256
)

// The algorithm implies a fixed operation set. Persisted GCM keys are
// decrypt-only CEKs and never accepted as account or wrapping keys.
type SymmetricKey struct {
	Enc [32]byte
	Mac [32]byte
	alg int
	kid [16]byte
}

func (SymmetricKey) MarshalJSON() ([]byte, error) { return json.Marshal("[redacted key]") }
func (SymmetricKey) String() string               { return "[redacted key]" }
func (SymmetricKey) GoString() string             { return "[redacted key]" }
func (k *SymmetricKey) IsXAES() bool              { return k != nil && k.alg == xaes }
func (k *SymmetricKey) isLegacy() bool            { return k != nil && k.alg == legacy }
func (k *SymmetricKey) Clone() *SymmetricKey {
	if k == nil {
		return nil
	}
	v := *k
	return &v
}
func (k *SymmetricKey) Equal(other *SymmetricKey) bool {
	return k != nil && other != nil && k.alg != 0 && k.alg == other.alg && k.kid == other.kid && hmac.Equal(k.Enc[:], other.Enc[:]) && hmac.Equal(k.Mac[:], other.Mac[:])
}
func (k *SymmetricKey) Zero() {
	if k != nil {
		*k = SymmetricKey{}
	}
}
func ZeroBytes(b []byte) { clear(b) }

// Bytes returns the original V1 key representation, or an all-zero array
// for non-legacy keys. Use Serialized for storage and Clone for copies.
func (k *SymmetricKey) Bytes() [64]byte {
	var out [64]byte
	if k.isLegacy() {
		copy(out[:32], k.Enc[:])
		copy(out[32:], k.Mac[:])
	}
	return out
}

func (k *SymmetricKey) ID() string {
	if k.isLegacy() {
		raw := k.Bytes()
		defer clear(raw[:])
		b := encode(map[int]any{1: 4, -1: raw[:]})
		defer clear(b)
		hash := sha256.Sum256(b)
		return hex.EncodeToString(hash[:16])
	}
	if k == nil || k.alg == 0 {
		return ""
	}
	return hex.EncodeToString(k.kid[:])
}

func (k *SymmetricKey) rawCOSE() []byte {
	ops := []int{3, 4, 5, 6}
	if k.alg == gcm {
		ops = []int{4}
	}
	return encode(map[int]any{1: 4, 2: k.kid[:], 3: k.alg, 4: ops, -1: k.Enc[:]})
}

func (k *SymmetricKey) Serialized() []byte {
	if k.isLegacy() {
		b := k.Bytes()
		return b[:]
	}
	if k == nil || k.alg == 0 {
		return nil
	}
	raw := k.rawCOSE()
	defer clear(raw)
	out := make([]byte, len(raw), max(65, len(raw)+1))
	copy(out, raw)
	return padMin(out, 65)
}

func SymmetricKeyFromBytes(raw []byte) (*SymmetricKey, error) {
	if len(raw) == 64 {
		k := &SymmetricKey{alg: legacy}
		copy(k.Enc[:], raw[:32])
		copy(k.Mac[:], raw[32:])
		return k, nil
	}
	if len(raw) == 32 {
		return nil, ErrUnsupportedFormat
	} // Historical CBC-only key.
	if len(raw) < 65 || len(raw) > MaxSerializedKey {
		return nil, ErrInvalidKeyLength
	}
	b, err := unpadMin(raw, 65)
	if err != nil {
		return nil, err
	}
	return parseCOSEKey(b, xaes)
}

// Decode each key as a fixed COSE profile. In particular a CBOR array
// of integers is not interchangeable with a byte string, nor is null zero.
type coseKey struct{ ID, Material, Seed []byte }

func readCOSEKey(raw []byte, kty uint64, alg any, ops ...uint64) (coseKey, error) {
	var fields header
	if err := DecodeCBOR(raw, &fields); err != nil {
		return coseKey{}, err
	}
	id, _ := fields[2].([]byte)
	material, _ := fields[-1].([]byte)
	seed, _ := fields[-2].([]byte)
	list, _ := fields[4].([]any)
	count := 5
	if kty == 7 && ops[0] == 1 {
		count = 6
	}
	invalid := func(err error) (coseKey, error) {
		clear(material)
		clear(seed)
		return coseKey{}, err
	}
	if _, ok := fields[1].(uint64); !ok || len(id) != 16 || len(list) == 0 {
		return invalid(ErrInvalidEncString)
	}
	switch fields[3].(type) {
	case int64, uint64, string:
	default:
		return invalid(ErrInvalidEncString)
	}
	for _, op := range list {
		if _, ok := op.(uint64); !ok {
			return invalid(ErrInvalidEncString)
		}
	}
	if fields[1] != kty || fields[3] != alg || len(list) != len(ops) {
		return invalid(ErrUnsupportedFormat)
	}
	for i, op := range ops {
		if list[i] != op {
			return invalid(ErrUnsupportedFormat)
		}
	}
	if len(fields) != count || material == nil || count == 6 && seed == nil {
		return invalid(ErrInvalidEncString)
	}
	return coseKey{ID: id, Material: material, Seed: seed}, nil
}

func parseCOSEKey(raw []byte, alg int) (*SymmetricKey, error) {
	if len(raw) > MaxSerializedKey {
		return nil, ErrInvalidKeyLength
	}
	var wire coseKey
	var err error
	switch alg {
	case xaes:
		wire, err = readCOSEKey(raw, 4, int64(xaes), 3, 4, 5, 6)
	case gcm:
		wire, err = readCOSEKey(raw, 4, uint64(gcm), 4)
	default:
		return nil, ErrUnsupportedFormat
	}
	defer clear(wire.Material)
	if err != nil {
		return nil, err
	}
	if len(wire.Material) != 32 {
		return nil, ErrInvalidKeyLength
	}
	return &SymmetricKey{alg: alg, kid: [16]byte(wire.ID), Enc: [32]byte(wire.Material)}, nil
}
