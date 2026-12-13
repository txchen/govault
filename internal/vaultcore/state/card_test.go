package state

import (
	"fmt"
	"testing"
	"time"

	"github.com/txchen/govault/internal/vaultcore/api"
)

func TestCardExpired(t *testing.T) {
	now := time.Now()
	card := func(month, year string) *Cipher {
		return &Cipher{ID: "c", Type: api.CipherTypeCard,
			Card: &Card{ExpMonth: month, ExpYear: year}}
	}
	thisMonth := fmt.Sprintf("%02d", int(now.Month()))
	nextYear := fmt.Sprintf("%d", now.Year()+1)
	cases := []struct {
		name   string
		cipher *Cipher
		want   bool
	}{
		{"expired last year", card("01", "2020"), true},
		{"expires at the end of this month", card(thisMonth, fmt.Sprintf("%d", now.Year())), false},
		{"next year", card("12", nextYear), false},
		{"two-digit year in the past", card("06", "20"), true},
		{"no month defaults to December", card("", "2020"), true},
		{"no year", card("06", ""), false},
		{"bad month", card("13", "2020"), false},
		{"bad year", card("06", "soon"), false},
		{"no card", &Cipher{ID: "n", Type: api.CipherTypeLogin, Login: &Login{}}, false},
		{"nil", nil, false},
	}
	for _, tc := range cases {
		if got := CardExpired(tc.cipher); got != tc.want {
			t.Errorf("%s: CardExpired = %v, want %v", tc.name, got, tc.want)
		}
	}
}
