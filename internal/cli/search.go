package cli

import (
	"github.com/txchen/govault/internal/vaultcore/uri"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

var guidPattern = regexp.MustCompile(`(?i)^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$`)

func isGUID(s string) bool { return guidPattern.MatchString(s) }

// normalizeSearch removes combining diacritics, as bw's
// normalizeSearchQuery does.
func normalizeSearch(s string) string {
	decomposed := norm.NFD.String(s)
	return strings.Map(func(r rune) rune {
		if r >= 0x300 && r <= 0x36f {
			return -1
		}
		return r
	}, decomposed)
}

// lowerJS lowercases like String.prototype.toLowerCase for the cases that
// matter here.
func lowerJS(s string) string { return strings.ToLower(s) }

// subtitle is the item's list subtitle, which search also matches.
func subtitle(c *state.Cipher) string {
	switch c.Type {
	case api.CipherTypeLogin:
		if c.Login == nil {
			return ""
		}
		if c.Login.Username == "" && len(c.Login.Fido2Credentials) > 0 {
			return c.Login.Fido2Credentials[0].UserName
		}
		return c.Login.Username
	case api.CipherTypeCard:
		if c.Card == nil {
			return ""
		}
		sub := c.Card.Brand
		if n := c.Card.Number; len(n) >= 4 {
			if sub != "" {
				sub += ", "
			}
			count := 4
			if len(n) >= 5 && (strings.HasPrefix(n, "34") || strings.HasPrefix(n, "37")) {
				count = 5
			}
			sub += "*" + n[len(n)-count:]
		}
		return sub
	case api.CipherTypeIdentity:
		if c.Identity == nil {
			return ""
		}
		return strings.TrimSpace(c.Identity.FirstName + " " + c.Identity.LastName)
	case api.CipherTypeSSHKey:
		if c.SSHKey != nil {
			return c.SSHKey.KeyFingerprint
		}
	}
	return ""
}

const matchRegex = 4

// searchBasic keeps the items in which every word of query occurs in the
// name, subtitle, a login host name or the notes; words of eight or more
// characters also match the start of the ID. This is bw's
// searchCiphersBasic.
func searchBasic(items []*state.Cipher, query string) []*state.Cipher {
	terms := strings.Fields(normalizeSearch(lowerJS(strings.TrimSpace(query))))
	var out []*state.Cipher
	for _, c := range items {
		if matchesAll(c, terms) {
			out = append(out, c)
		}
	}
	return out
}

func matchesAll(c *state.Cipher, terms []string) bool {
	contains := func(s, term string) bool {
		return s != "" && strings.Contains(normalizeSearch(lowerJS(s)), term)
	}
	for _, term := range terms {
		switch {
		case contains(c.Name, term):
		case len(term) >= 8 && strings.HasPrefix(c.ID, term):
		case contains(subtitle(c), term):
		case c.Login != nil && slices.ContainsFunc(c.Login.URIs, func(u state.LoginURI) bool {
			if u.URI == "" || (u.Match != nil && *u.Match == matchRegex) {
				return false
			}
			return contains(uri.Hostname(u.URI), term)
		}):
		case contains(c.Notes, term):
		default:
			return false
		}
	}
	return true
}

// collator is not safe for concurrent use: in-process callers, such as
// tests running several commands, take it under collatorMu.
var (
	collatorMu sync.Mutex
	collator   = collate.New(language.English, collate.IgnoreCase, collate.IgnoreDiacritics, collate.Numeric)
)

func compareNames(a, b string) int {
	collatorMu.Lock()
	defer collatorMu.Unlock()
	return collator.CompareString(a, b)
}

// sortItems orders items by name, then login items by name and username,
// as bw's locale sorting function does.
func sortItems(items []*state.Cipher) {
	slices.SortStableFunc(items, func(a, b *state.Cipher) int {
		if r := compareNames(a.Name, b.Name); r != 0 || a.Type != api.CipherTypeLogin || b.Type != api.CipherTypeLogin {
			return r
		}
		an, bn := a.Name, b.Name
		if a.Login != nil {
			an += a.Login.Username
		}
		if b.Login != nil {
			bn += b.Login.Username
		}
		return compareNames(an, bn)
	})
}

func isBlank(s string) bool { return strings.TrimFunc(s, unicode.IsSpace) == "" }
