package export

import (
	"encoding/json"
	"testing"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func TestEditLoginFlags(t *testing.T) {
	c := &state.Cipher{Type: api.CipherTypeLogin, Login: &state.Login{}}
	for _, tc := range []struct {
		input string
		want  bool
	}{
		{`{"autofillOnPageLoad":true,"httpAuthenticationEnabled":true}`, true},
		{`{}`, true},
		{`{"autofillOnPageLoad":false,"httpAuthenticationEnabled":false}`, false},
	} {
		it := Item{Type: c.Type, Name: "edited", Login: &Login{}}
		if err := json.Unmarshal([]byte(tc.input), it.Login); err != nil {
			t.Fatal(err)
		}
		if err := Edit(c, it); err != nil {
			t.Fatal(err)
		}
		if c.Login.AutofillOnPageLoad == nil || *c.Login.AutofillOnPageLoad != tc.want || c.Login.HTTPAuthenticationEnabled != tc.want {
			t.Fatal("wrong merged settings", tc.input)
		}
	}
}
