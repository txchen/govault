package totp

import (
	"errors"
	"testing"
)

func TestProvisioningURI(t *testing.T) {
	// JBSWY3DPEHPK3PXP is the base32 for "Hello!\xde\xad\xbe\xef".
	got, err := ProvisioningURI("JBSWY3DPEHPK3PXP", "GitHub", "alice@example.com")
	want := "otpauth://totp/GitHub:alice@example.com?issuer=GitHub&secret=JBSWY3DPEHPK3PXP"
	if err != nil || got != want {
		t.Fatalf("ProvisioningURI = (%q, %v), want %q", got, err, want)
	}

	// A stored otpauth URI is already a provisioning URI.
	raw := "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&digits=8"
	if got, err := ProvisioningURI(raw, "GitHub", "alice"); err != nil || got != raw {
		t.Fatalf("otpauth passthrough = (%q, %v)", got, err)
	}

	// A Steam secret has no QR code.
	if _, err := ProvisioningURI("steam://JBSWY3DPEHPK3PXP", "Steam", "alice"); !errors.Is(err, ErrSteamNotEnrollable) {
		t.Fatalf("steam err = %v", err)
	}
	if _, err := ProvisioningURI("not base32!!", "x", "y"); !errors.Is(err, ErrInvalidSecret) {
		t.Fatalf("bad secret err = %v", err)
	}
	if _, err := ProvisioningURI("  ", "x", "y"); !errors.Is(err, ErrInvalidTOTP) {
		t.Fatalf("empty err = %v", err)
	}

	// Account only, no issuer.
	got, err = ProvisioningURI("JBSWY3DPEHPK3PXP", "", "alice@example.com")
	want = "otpauth://totp/alice@example.com?secret=JBSWY3DPEHPK3PXP"
	if err != nil || got != want {
		t.Fatalf("account only = (%q, %v), want %q", got, err, want)
	}
}
