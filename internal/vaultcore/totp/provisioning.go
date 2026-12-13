package totp

import (
	"encoding/base32"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ErrSteamNotEnrollable reports that a Steam secret has no provisioning
// QR code: Steam enrolls authenticators only through its own app.
var ErrSteamNotEnrollable = errors.New("totp: a Steam secret cannot be shown as a QR code")

// ProvisioningURI turns a stored authenticator key into the otpauth://
// URI an authenticator app scans from a QR code. A key that already is an
// otpauth URI is returned unchanged. Issuer and account name the entry in
// the authenticator app; either may be empty.
func ProvisioningURI(stored, issuer, account string) (string, error) {
	raw := strings.TrimSpace(stored)
	if raw == "" {
		return "", ErrInvalidTOTP
	}
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		return raw, nil
	}
	cfg, err := ParseTOTP(raw)
	if err != nil {
		return "", err
	}
	if cfg.Steam {
		return "", ErrSteamNotEnrollable
	}
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(cfg.Secret)
	label := account
	if issuer != "" && account != "" {
		label = issuer + ":" + account
	} else if account == "" {
		label = issuer
	}
	if label == "" {
		label = "totp"
	}
	// Escape the label's parts, keeping the issuer:account separator.
	parts := strings.SplitN(label, ":", 2)
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	q := url.Values{}
	q.Set("secret", secret)
	if issuer != "" {
		q.Set("issuer", issuer)
	}
	if cfg.Algorithm != defaultAlgorithm {
		q.Set("algorithm", cfg.Algorithm)
	}
	if cfg.Digits != defaultDigits {
		q.Set("digits", fmt.Sprint(cfg.Digits))
	}
	if cfg.Period != defaultPeriod {
		q.Set("period", fmt.Sprint(cfg.Period))
	}
	return "otpauth://totp/" + strings.Join(parts, ":") + "?" + q.Encode(), nil
}
