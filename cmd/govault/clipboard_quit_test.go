package main

import (
	"runtime"
	"testing"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/nsgotest"
)

func TestClipboardConcealment(t *testing.T) {
	platforms := map[string]bool{"darwin": true, "windows": true, "linux": false}
	for goos, want := range platforms {
		if got := clipboardConcealedOn(goos); got != want {
			t.Errorf("clipboardConcealedOn(%q) = %v, want %v", goos, got, want)
		}
	}
	if got, want := NewClipboardAdapter(nil).IsConcealed(), platforms[runtime.GOOS]; got != want {
		t.Fatalf("IsConcealed on %s = %v, want %v", runtime.GOOS, got, want)
	}
}

func TestSensitiveClipboardExpiryAndQuit(t *testing.T) {
	var cleared []string
	var c *ClipboardAdapter
	app := nsgotest.Start(t, func(cx *core.Scope) core.Node {
		c = &ClipboardAdapter{scope: cx, clear: func(s string) { cleared = append(cleared, s) }}
		return core.View{}
	})
	copySecret := func(d time.Duration) {
		t.Helper()
		app.Post(func() {
			concealed, err := c.CopySecret("secret", d)
			if err != nil || concealed != c.IsConcealed() {
				t.Errorf("CopySecret = (%v, %v), want (%v, nil)", concealed, err, c.IsConcealed())
			}
		})
		app.Settle()
		if app.Clipboard != "secret" || !app.ClipboardSensitive {
			t.Fatal("secret not marked sensitive")
		}
	}
	copySecret(2 * time.Second)
	app.Advance(time.Second)
	if app.Clipboard != "secret" {
		t.Fatal("early expiry")
	}
	app.Advance(time.Second)
	if app.Clipboard != "" {
		t.Fatal("secret did not expire")
	}
	copySecret(time.Second)
	app.Post(func() { c.CopyPlain("secret"); c.ClearOnQuit() })
	app.Advance(2 * time.Second)
	if app.Clipboard != "secret" || app.ClipboardSensitive || len(cleared) != 0 {
		t.Fatal("plain replacement retained expiry or quit ownership")
	}
	copySecret(time.Second)
	copySecret(0)
	app.Advance(2 * time.Second)
	c.ClearOnQuit()
	if app.Clipboard != "secret" || len(cleared) != 0 {
		t.Fatal("untimed replacement retained expiry or quit ownership")
	}
	copySecret(time.Minute)
	c.ClearOnQuit()
	c.ClearOnQuit()
	if len(cleared) != 1 || cleared[0] != "secret" {
		t.Fatal("quit did not clear exactly one pending copy")
	}
}
