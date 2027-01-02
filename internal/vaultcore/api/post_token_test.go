package api

import "testing"

func TestSecurityMetadataAliases(t *testing.T) {
	for _, raw := range []string{`{"Key":"a","key":"b"}`, `{"opts":[{"Key":"one","Key":"two"}]}`, `{"accountKeys":{"securityVersion":1,"SecurityVersion":2}}`} {
		if validMetadata([]byte(raw)) {
			t.Fatal("ambiguous metadata accepted")
		}
	}
	if !validMetadata([]byte(`{"Key":"a","opt":{"key":"a","other":"a"},"opts":[{"Key":"a"},{"key":"a"}]}`)) {
		t.Fatal("valid metadata rejected")
	}
}
