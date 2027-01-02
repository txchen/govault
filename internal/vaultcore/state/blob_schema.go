package state

import (
	"reflect"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/crypto"
)

// Keep the authenticated CBOR tree only for the duration of a read or
// edit. A save reopens the original ciphertext, not a lossy UI projection.
type blobMap = map[string]any

var blobDecoder = func() cbor.DecMode {
	simple, err := cbor.NewSimpleValueRegistryFromDefaults(cbor.WithRejectedSimpleValue(23))
	if err != nil {
		panic(err)
	}
	mode, err := (cbor.DecOptions{
		DefaultMapType: reflect.TypeFor[blobMap](), SimpleValues: simple,
		DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden,
		TagsMd: cbor.TagsForbidden, UTF8: cbor.UTF8RejectInvalid,
		MaxNestedLevels: 16, MaxArrayElements: 8192, MaxMapPairs: 256,
	}).DecMode()
	if err != nil {
		panic(err)
	}
	return mode
}()

func decodeBlob(raw []byte) (blobMap, error) {
	var root blobMap
	if len(raw) > 500000 || blobDecoder.Unmarshal(raw, &root) != nil || root == nil {
		return nil, ErrUnsupportedCipherFormat
	}
	return root, nil
}

var variants = [...]string{"", "login", "secureNote", "card", "identity", "sshKey", "bankAccount", "driversLicense", "passport"}

// A single schema for reading and writing prevents a field being decoded
// but forgotten by the writer. Unknown keys are never copied into JSON.
type blobCodec struct {
	writing      bool
	editing      bool
	unknown      bool
	extendedRows map[string]bool
	err          error
}
type blobObject struct {
	*blobCodec
	values blobMap
	seen   map[string]bool
}

func (b *blobCodec) object(m blobMap) blobObject {
	return blobObject{b, m, map[string]bool{}}
}
func (o blobObject) finish() bool {
	for k := range o.values {
		if !o.seen[k] {
			o.unknown = true
			return true
		}
	}
	return false
}
func (o blobObject) get(k string) any { o.seen[k] = true; return o.values[k] }
func (o blobObject) child(k string) blobObject {
	m, _ := o.get(k).(blobMap)
	if m == nil {
		if !o.writing {
			o.err = ErrUnsupportedCipherFormat
		}
		m = blobMap{}
		o.values[k] = m
	}
	return o.object(m)
}
func (o blobObject) text(k string, p *string, required bool) {
	v := o.get(k)
	if o.writing {
		if !utf8.ValidString(*p) {
			o.err = ErrInvalidCipherBody
		}
		if _, present := o.values[k]; o.editing && !present && !required && *p == "" {
			return
		}
		if required || *p != "" || v == "" {
			o.values[k] = *p
		} else {
			o.values[k] = nil
		}
		return
	}
	if v == nil && !required {
		return
	}
	s, ok := v.(string)
	if !ok {
		o.err = ErrUnsupportedCipherFormat
		return
	}
	*p = s
}
func (o blobObject) optional(fields map[string]*string) {
	for k, p := range fields {
		o.text(k, p, false)
	}
}
func (o blobObject) number(k string, p *int, maxValue int) {
	v := o.get(k)
	if o.writing {
		if *p < 0 || *p > maxValue {
			o.err = ErrInvalidCipherBody
		}
		o.values[k] = uint64(*p)
		return
	}
	n, ok := v.(uint64)
	if !ok || n > uint64(maxValue) {
		o.err = ErrUnsupportedCipherFormat
		return
	}
	*p = int(n)
}
func (o blobObject) optionalNumber(k string, p **int, limit int) {
	if o.writing && *p == nil {
		if _, present := o.values[k]; !o.editing || present {
			o.values[k] = nil
		}
		return
	}
	if !o.writing {
		if o.get(k) == nil {
			return
		}
		*p = new(int)
	}
	o.number(k, *p, limit)
}
func (o blobObject) date(k string, t *time.Time) {
	if o.writing {
		if t.IsZero() {
			o.err = ErrInvalidCipherBody
			return
		}
		if prev, ok := o.values[k].(string); ok {
			if original, err := time.Parse(time.RFC3339Nano, prev); err == nil && original.Equal(*t) {
				return
			}
		}
		o.values[k] = t.UTC().Format(time.RFC3339Nano)
		return
	}
	s, ok := o.get(k).(string)
	date, err := time.Parse(time.RFC3339Nano, s)
	if !ok || err != nil {
		o.err = ErrUnsupportedCipherFormat
		return
	}
	*t = date
}

// Array extensions cannot be reassigned safely by index after deletion
// or reordering. Refuse ambiguous changes rather than move hidden data.
func vector[T any](o blobObject, k string, items *[]T, visit func(blobObject, *T)) {
	v, present := o.values[k]
	o.seen[k] = true
	rows, ok := v.([]any)
	if present && !ok {
		o.err = ErrUnsupportedCipherFormat
		return
	}
	if !o.writing {
		if len(rows) == 0 {
			return
		}
		*items = make([]T, len(rows))
	}
	if len(*items) > 8192 {
		o.err = ErrInvalidCipherBody
		return
	}
	if o.writing && len(*items) == 0 {
		if present && len(rows) == 0 {
			return
		}
		delete(o.values, k)
		return
	}
	out := make([]any, len(*items))
	for i := range *items {
		var m blobMap
		if i < len(rows) {
			m, _ = rows[i].(blobMap)
		}
		if m == nil {
			if !o.writing {
				o.err = ErrUnsupportedCipherFormat
				return
			}
			m = blobMap{}
		}
		row := o.object(m)
		visit(row, &(*items)[i])
		if row.finish() && !o.writing {
			if o.extendedRows == nil {
				o.extendedRows = map[string]bool{}
			}
			o.extendedRows[k] = true
		}
		out[i] = m
	}
	if o.writing {
		o.values[k] = out
	}
}

func (b *blobCodec) apply(root blobMap, c *Cipher) error {
	if c.Type < 1 || int(c.Type) >= len(variants) {
		return ErrUnsupportedCipherFormat
	}
	r := b.object(root)
	if b.writing {
		root["version"] = "1"
	} else if r.get("version") != "1" {
		return ErrUnsupportedCipherFormat
	}
	content := r.child("content")
	d := content.child("typeData")
	if b.writing {
		d.values["type"] = variants[c.Type]
	} else if d.get("type") != variants[c.Type] {
		return ErrUnsupportedCipherFormat
	}
	content.text("name", &c.Name, true)
	content.text("notes", &c.Notes, false)
	vector(content, "fields", &c.Fields, func(f blobObject, v *CustomField) {
		f.text("name", &v.Name, false)
		f.text("value", &v.Value, false)
		f.number("type", &v.Type, 3)
		f.optionalNumber("linkedId", &v.LinkedID, 65535)
	})
	vector(content, "passwordHistory", &c.PasswordHistory, func(h blobObject, v *PasswordHistoryEntry) {
		h.text("password", &v.Password, true)
		h.date("lastUsedDate", &v.LastUsedDate)
	})
	switch c.Type {
	case api.CipherTypeLogin:
		if !b.writing {
			c.Login = &Login{}
		}
		d.login(c.Login)
	case api.CipherTypeSecureNote:
		if !b.writing {
			c.SecureNote = &SecureNote{}
		}
		d.number("secureNoteType", &c.SecureNote.Type, 0)
	case api.CipherTypeCard:
		if !b.writing {
			c.Card = &Card{}
		}
		a := c.Card
		d.optional(map[string]*string{
			"cardholderName": &a.CardholderName,
			"expMonth":       &a.ExpMonth,
			"expYear":        &a.ExpYear,
			"code":           &a.Code,
			"brand":          &a.Brand,
			"number":         &a.Number,
		})
	case api.CipherTypeIdentity:
		if !b.writing {
			c.Identity = &Identity{}
		}
		a := c.Identity
		d.optional(map[string]*string{
			"title":          &a.Title,
			"firstName":      &a.FirstName,
			"middleName":     &a.MiddleName,
			"lastName":       &a.LastName,
			"address1":       &a.Address1,
			"address2":       &a.Address2,
			"address3":       &a.Address3,
			"city":           &a.City,
			"state":          &a.State,
			"postalCode":     &a.PostalCode,
			"country":        &a.Country,
			"company":        &a.Company,
			"email":          &a.Email,
			"phone":          &a.Phone,
			"ssn":            &a.SSN,
			"username":       &a.Username,
			"passportNumber": &a.PassportNumber,
			"licenseNumber":  &a.LicenseNumber,
		})
	case api.CipherTypeSSHKey:
		if !b.writing {
			c.SSHKey = &SSHKey{}
		}
		d.text("privateKey", &c.SSHKey.PrivateKey, true)
		d.text("publicKey", &c.SSHKey.PublicKey, true)
		d.text("fingerprint", &c.SSHKey.KeyFingerprint, true)
	default:
		if !b.writing {
			switch c.Type {
			case api.CipherTypeBankAccount:
				c.BankAccount = &BankAccount{}
			case api.CipherTypeDriversLicense:
				c.DriversLicense = &DriversLicense{}
			case api.CipherTypePassport:
				c.Passport = &Passport{}
			}
		}
		for _, f := range c.RecordFields() {
			d.text(f.Name, f.Value, false)
		}
	}
	d.finish()
	content.finish()
	r.finish()
	if !b.writing {
		c.UnknownBlobFields = b.unknown
	}
	return b.err
}

func (d blobObject) login(l *Login) {
	d.optional(map[string]*string{"username": &l.Username, "password": &l.Password, "totp": &l.TOTP})
	if d.writing {
		if l.PasswordRevisionDate != nil {
			d.date("passwordRevisionDate", l.PasswordRevisionDate)
		} else if _, present := d.values["passwordRevisionDate"]; !d.editing || present {
			d.values["passwordRevisionDate"] = nil
		}
		if _, present := d.values["autofillOnPageLoad"]; !d.editing || present || l.AutofillOnPageLoad != nil {
			d.values["autofillOnPageLoad"] = l.AutofillOnPageLoad
		}
		d.values["httpAuthenticationEnabled"] = l.HTTPAuthenticationEnabled
	} else {
		if d.get("passwordRevisionDate") != nil {
			l.PasswordRevisionDate = new(time.Time)
			d.date("passwordRevisionDate", l.PasswordRevisionDate)
		}
		if v := d.get("autofillOnPageLoad"); v != nil {
			b, ok := v.(bool)
			if !ok {
				d.err = ErrUnsupportedCipherFormat
			}
			l.AutofillOnPageLoad = &b
		}
		d.seen["httpAuthenticationEnabled"] = true
		if v, present := d.values["httpAuthenticationEnabled"]; present {
			b, ok := v.(bool)
			if !ok {
				d.err = ErrUnsupportedCipherFormat
			}
			l.HTTPAuthenticationEnabled = b
		}
	}
	vector(d, "uris", &l.URIs, func(u blobObject, v *LoginURI) { u.text("uri", &v.URI, false); u.optionalNumber("match", &v.Match, 5) })
	vector(d, "fido2Credentials", &l.Fido2Credentials, func(o blobObject, f *Fido2Credential) {
		for k, p := range map[string]*string{
			"credentialId": &f.CredentialID,
			"keyType":      &f.KeyType,
			"keyAlgorithm": &f.KeyAlgorithm,
			"keyCurve":     &f.KeyCurve,
			"keyValue":     &f.KeyValue,
			"rpId":         &f.RpID,
			"creationDate": &f.CreationDate,
		} {
			o.text(k, p, true)
		}
		o.optional(map[string]*string{
			"userHandle":      &f.UserHandle,
			"userName":        &f.UserName,
			"rpName":          &f.RpName,
			"userDisplayName": &f.UserDisplayName,
		})
		if _, err := time.Parse(time.RFC3339Nano, f.CreationDate); err != nil {
			o.err = ErrUnsupportedCipherFormat
		}
		if o.writing {
			n, err := strconv.ParseUint(f.Counter, 10, 64)
			if err != nil || strconv.FormatUint(n, 10) != f.Counter || len(f.Unreadable) != 0 || (f.Discoverable != "true" && f.Discoverable != "false") {
				o.err = ErrInvalidCipherBody
				return
			}
			o.values["counter"] = n
			o.values["discoverable"] = f.Discoverable == "true"
		} else {
			n, ok := o.get("counter").(uint64)
			b, valid := o.get("discoverable").(bool)
			if !ok || !valid {
				o.err = ErrUnsupportedCipherFormat
			}
			f.Counter = strconv.FormatUint(n, 10)
			f.Discoverable = strconv.FormatBool(b)
		}
	})
}

func encodeBlob(c *Cipher, root blobMap) ([]byte, error) {
	if !c.hasCipherBody() {
		return nil, ErrInvalidCipherBody
	}
	if len(root) > 0 {
		old := &Cipher{Type: c.Type}
		reader := new(blobCodec)
		if err := reader.apply(root, old); err != nil {
			return nil, err
		}
		extended := reader.extendedRows
		if extended["fields"] && !reflect.DeepEqual(old.Fields, c.Fields) ||
			extended["passwordHistory"] && !reflect.DeepEqual(old.PasswordHistory, c.PasswordHistory) ||
			extended["uris"] && !reflect.DeepEqual(old.Login.URIs, c.Login.URIs) ||
			extended["fido2Credentials"] && !reflect.DeepEqual(old.Login.Fido2Credentials, c.Login.Fido2Credentials) {
			return nil, ErrSealedField
		}
	}
	if err := (&blobCodec{writing: true, editing: len(root) > 0}).apply(root, c); err != nil {
		return nil, err
	}
	return crypto.EncodeCBOR(root)
}
