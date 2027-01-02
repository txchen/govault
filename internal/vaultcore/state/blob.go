package state

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

type sealedBlob struct {
	Version  int    `json:"format_version"`
	Wrapped  string `json:"wrapped_cek"`
	Envelope string `json:"envelope"`
}

// Legacy credentials can be converted only if every property was
// understood and authenticated. Never put their sealed JSON into CBOR.
func checkLegacyConversion(c *Cipher) error {
	for i, extra := range c.extras()[1:] {
		for k, v := range extra {
			if i == 0 && c.Login != nil {
				switch k {
				case "autofillOnPageLoad":
					if c.Login.AutofillOnPageLoad != nil || string(v) == "null" {
						continue
					}
				case "httpAuthenticationEnabled":
					if string(v) == "true" || string(v) == "false" {
						continue
					}
				}
			}
			return ErrSealedField
		}
	}
	if c.Login != nil {
		for _, f := range c.Login.Fido2Credentials {
			if len(f.Unreadable) > 0 || len(f.Sealed) > 0 && !api.KnownCredentialFields(f.Sealed) {
				return ErrSealedField
			}
		}
	}
	return nil
}

// Only JSON-in-a-string with a format_version is a sealed blob. Never
// downgrade a recognized (including future or malformed) blob to fields.
func parseBlob(data json.RawMessage) (*sealedBlob, error) {
	raw := bytes.TrimSpace(data)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var s string
	if raw[0] != '"' {
		var obj map[string]json.RawMessage
		if json.Unmarshal(raw, &obj) != nil || obj["format_version"] != nil {
			return nil, ErrUnsupportedCipherFormat
		}
		return nil, nil
	}
	if len(raw) > 3_000_002 || json.Unmarshal(raw, &s) != nil || len(s) > 500000 {
		return nil, ErrUnsupportedCipherFormat
	}
	var fields map[string]json.RawMessage
	if !jsontext.Value(s).IsValid() || json.Unmarshal([]byte(s), &fields) != nil || fields == nil {
		return nil, ErrUnsupportedCipherFormat
	}
	if fields["format_version"] == nil {
		return nil, nil
	}
	var b sealedBlob
	if len(fields) != 3 || json.Unmarshal(fields["format_version"], &b.Version) != nil || b.Version != 1 ||
		json.Unmarshal(fields["wrapped_cek"], &b.Wrapped) != nil || b.Wrapped == "" ||
		json.Unmarshal(fields["envelope"], &b.Envelope) != nil || b.Envelope == "" {
		return nil, ErrUnsupportedCipherFormat
	}
	return &b, nil
}

func (b *sealedBlob) open(ik *crypto.SymmetricKey) (blobMap, error) {
	pt, err := crypto.OpenVaultItem(ik, b.Wrapped, b.Envelope)
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	return decodeBlob(pt)
}

func encryptBlob(c *Cipher, owner, ik *crypto.SymmetricKey) (*api.CipherPayload, error) {
	if !c.hasCipherBody() || c.ReadOnly || c.HidePassword {
		return nil, ErrInvalidCipherBody
	}
	if c.UnknownBlobFields && (c.ID == "" || len(c.Data) == 0) {
		return nil, ErrSealedField
	}
	if ik == owner {
		if len(c.Attachments) > 0 || len(c.ProvenSealed) > 0 {
			return nil, ErrSealedField
		}
		var err error
		ik, err = crypto.GenerateSymmetricKey()
		if err != nil {
			return nil, err
		}
		defer ik.Zero()
	}
	root := blobMap{}
	if c.ID != "" {
		source, err := parseBlob(c.Data)
		if err != nil {
			return nil, err
		}
		if source != nil {
			root, err = source.open(ik)
			if err != nil {
				return nil, err
			}
		} else if err := checkLegacyConversion(c); err != nil {
			return nil, err
		}
	}
	pt, err := encodeBlob(c, root)
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	wrapped, envelope, err := crypto.SealVaultItem(ik, pt)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(sealedBlob{1, wrapped, envelope})
	if err != nil || len(data) > 500000 {
		return nil, ErrUnsupportedCipherFormat
	}
	key, err := crypto.WrapKey(ik, owner)
	if err != nil {
		return nil, err
	}
	extra, err := keepSealed(c.Extra, c.SealedKeyID == sealedKeyID(ik), c.ProvenSealed)
	if err != nil {
		return nil, err
	}
	id := owner.ID()
	p := &api.CipherPayload{Extra: extra,
		Type: c.Type, FolderID: cloneStringPtr(c.FolderID), Favorite: c.Favorite, Reprompt: c.Reprompt,
		Key: &key, EncryptedByKeyID: &id, Data: string(data), LastKnownRevisionDate: c.RevisionDate, ArchivedDate: c.ArchivedDate,
	}
	if len(c.Attachments) > 0 {
		p.Attachments = map[string]string{}
		p.Attachments2 = map[string]api.AttachmentPayload{}
		for _, att := range c.Attachments {
			if att.Key == nil || *att.Key == "" || att.ID == "" {
				return nil, ErrShareAttachmentKeyMissing
			}
			name, err := crypto.EncryptString(att.FileName, ik)
			if err != nil {
				return nil, err
			}
			p.Attachments[att.ID] = name
			p.Attachments2[att.ID] = api.AttachmentPayload{FileName: name, Key: *att.Key, LastKnownRevisionDate: c.RevisionDate}
		}
	}
	return p, nil
}
