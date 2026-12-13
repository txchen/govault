package ui

import (
	"bytes"
	"image/png"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/txchen/govault/cmd/govault/locales"
	"github.com/txchen/govault/internal/vaultcore/state"
	"github.com/txchen/govault/internal/vaultcore/totp"
)

// The QR code shown for a TOTP secret decodes back to its provisioning URI.
func TestTotpQRCodePNGDecodes(t *testing.T) {
	uri := "otpauth://totp/GitHub:alice@example.com?issuer=GitHub&secret=JBSWY3DPEHPK3PXP"
	data := totpQRCodePNG(uri)
	if len(data) == 0 {
		t.Fatal("no PNG")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("decode PNG: %v", err)
	}
	src := gozxing.NewLuminanceSourceFromImage(img)
	bmp, err := gozxing.NewBinaryBitmap(gozxing.NewHybridBinarizer(src))
	if err != nil {
		t.Fatalf("bitmap: %v", err)
	}
	res, err := qrcode.NewQRCodeReader().Decode(bmp, nil)
	if err != nil {
		t.Fatalf("decode QR: %v", err)
	}
	if res.GetText() != uri {
		t.Fatalf("QR text = %q, want %q", res.GetText(), uri)
	}
}

func TestTotpQRDetailFlow(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-totp-section", 2*time.Second)
	app.Press("id:detail-show-totp-qr")
	app.WaitFor("id:detail-totp-qr", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "c-github" })

	// Selecting another item hides the QR code.
	app.Post(func() { m.SelectCipher(root, "c-note") })
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "" })
}

// The editor's QR panel follows the draft key: it shows the current code
// for a valid key and a hint for one that does not parse yet.
func TestEditorTotpQRPanel(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() {
		m.SelectCipher(root, "c-github")
		m.StartEditCipher(root)
	})
	app.WaitFor("id:editor-totp-qr-toggle", 2*time.Second)
	app.Press("id:editor-totp-qr-toggle")
	app.WaitFor("id:editor-totp-qr", 2*time.Second)
	app.Find("id:editor-totp-qr >> text:" + locales.TotpQRHint(m.Scope))

	cfg, err := totp.ParseTOTP("JBSWY3DPEHPK3PXP")
	if err != nil {
		t.Fatal(err)
	}
	app.WaitFor("id:editor-totp-code", 2*time.Second)
	found := false
	for _, at := range []time.Time{time.Now().Add(-30 * time.Second), time.Now(), time.Now().Add(30 * time.Second)} {
		code, _, _, err := totp.Generate(cfg, at)
		if err == nil && app.Exists("id:editor-totp-qr >> text:"+FormatTOTPCode(code)) {
			found = true
		}
	}
	if !found {
		t.Fatal("editor QR panel does not show the current code")
	}

	app.Post(func() {
		m.MutateDraft(func(d *EditDraft) { d.TOTP = "not a key!!" })
	})
	app.WaitFor("id:editor-totp-qr >> text:"+locales.EditorTotpQRHint(m.Scope), 2*time.Second)
}

func TestTotpQRBehindReprompt(t *testing.T) {
	svc := newMockVaultService(state.StatusUnlocked)
	svc.ciphers["c-github"].Reprompt = 1
	app, m, root := startSecurityApp(t, svc, PlatformHooks{})

	app.Post(func() { m.SelectCipher(root, "c-github") })
	app.WaitFor("id:detail-totp-section", 2*time.Second)
	app.Press("id:detail-show-totp-qr")
	app.WaitUntil(2*time.Second, func() bool { return m.Reprompt.Get().Open })
	if app.Exists("id:detail-totp-qr") {
		t.Fatal("QR code shown before reprompt")
	}
	verifyReprompt(app, m)
	app.WaitFor("id:detail-totp-qr", 2*time.Second)
	app.WaitUntil(2*time.Second, func() bool { return m.TOTPQRID.Get() == "c-github" })
}
