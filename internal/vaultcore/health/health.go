// Package health analyzes the decrypted vault locally for password, card
// and document hygiene issues. It performs no network calls.
package health

import (
	"cmp"
	"github.com/txchen/govault/internal/vaultcore/uri"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/state"
)

const (
	MinPasswordLength = 10
	ExpiringWindow    = 60 * 24 * time.Hour
)

// Weakness is why a password looks weak; the UI words it.
type Weakness int

const (
	NotWeak Weakness = iota
	WeakCommon
	WeakShort
	WeakPattern
	WeakOneClass
	WeakGuessable
	WeakPersonal
)

// StalePasswordYears is how long a password may go unchanged before it
// counts as stale.
const StalePasswordYears = 5

// Issue points at one flagged item. It never carries secret values. Which
// of its details are set depends on the list it is in.
type Issue struct {
	CipherID string
	Type     api.CipherType
	Name     string
	Subtitle string
	// Weakness is set for weak passwords.
	Weakness Weakness
	// ReusedCount is how many items share the password, for reused ones.
	ReusedCount int
	// ExpMonth and ExpYear are a card's expiry, its year in full.
	ExpMonth, ExpYear int
	// URI is the insecure website of an unsecured login.
	URI string
}

type ReusedGroup struct {
	Count int
	Items []Issue
}

// DuplicateGroup is logins for the same site, by registrable domain, with
// the same username, compared without case; an empty username is one too.
type DuplicateGroup struct {
	Site     string
	Username string
	Items    []Issue
}

type CardIssue struct {
	Issue
	Expired bool
}

// DocumentIssue is a passport or driver's license that has expired or
// expires soon. Expires is the expiration date as written on the item.
type DocumentIssue struct {
	Issue
	Expired bool
	Expires string
}

// IncompleteIssue is a login that cannot sign in by itself: it has no
// password, no website, or neither.
type IncompleteIssue struct {
	Issue
	NoPassword bool
	NoWebsite  bool
}

// StaleIssue is a login whose password has not changed for years.
// Since is the year it was last set.
type StaleIssue struct {
	Issue
	Since int
}

type Report struct {
	Reused    []ReusedGroup
	Weak      []Issue
	Cards     []CardIssue
	Documents []DocumentIssue
	Unsecured []Issue
	// Duplicates counts in TotalIssues by group.
	Duplicates []DuplicateGroup
	// NoAuthenticator lists logins with neither an authenticator key
	// nor a passkey.
	NoAuthenticator []Issue
	Incomplete      []IncompleteIssue
	Stale           []StaleIssue
}

func (r Report) ReusedItems() int {
	n := 0
	for _, g := range r.Reused {
		n += len(g.Items)
	}
	return n
}

func (r Report) TotalIssues() int {
	return r.ReusedItems() + len(r.Weak) + len(r.Cards) + len(r.Documents) + len(r.Unsecured) + len(r.Duplicates) +
		len(r.NoAuthenticator) + len(r.Incomplete) + len(r.Stale)
}

// Analyze inspects active items. Items in Trash or the Archive are
// skipped, so archiving an item settles its findings, and logins whose
// password is hidden by an organization are left out of the checks that
// need to see one.
func Analyze(ciphers []*state.Cipher, now time.Time) Report {
	var r Report
	byPassword := map[string][]*state.Cipher{}
	type siteUser struct{ site, user string }
	bySiteUser := map[siteUser][]*state.Cipher{}
	for _, c := range ciphers {
		if c == nil || c.DeletedDate != nil || c.ArchivedDate != nil {
			continue
		}
		switch {
		case c.Login != nil && c.Type == api.CipherTypeLogin:
			user := strings.ToLower(strings.TrimSpace(c.Login.Username))
			seen := map[string]bool{}
			for _, u := range c.Login.URIs {
				if site := uri.Domain(u.URI); site != "" && !seen[site] {
					seen[site] = true
					k := siteUser{site, user}
					bySiteUser[k] = append(bySiteUser[k], c)
				}
			}
			if insecure, ok := insecureURI(c.Login.URIs); ok {
				it := issue(c)
				it.URI = insecure
				r.Unsecured = append(r.Unsecured, it)
			}
			if c.HidePassword {
				continue
			}
			if strings.TrimSpace(c.Login.TOTP) == "" && len(c.Login.Fido2Credentials) == 0 {
				r.NoAuthenticator = append(r.NoAuthenticator, issue(c))
			}
			hasURI := false
			for _, u := range c.Login.URIs {
				if strings.TrimSpace(u.URI) != "" {
					hasURI = true
					break
				}
			}
			if c.Login.Password == "" || !hasURI {
				r.Incomplete = append(r.Incomplete, IncompleteIssue{
					Issue:      issue(c),
					NoPassword: c.Login.Password == "",
					NoWebsite:  !hasURI,
				})
			}
			if c.Login.Password == "" {
				continue
			}
			byPassword[c.Login.Password] = append(byPassword[c.Login.Password], c)
			if w := WeaknessOfCipher(c); w != NotWeak {
				it := issue(c)
				it.Weakness = w
				r.Weak = append(r.Weak, it)
			}
			if since, ok := passwordSince(c); ok && since.Before(now.AddDate(-StalePasswordYears, 0, 0)) {
				r.Stale = append(r.Stale, StaleIssue{Issue: issue(c), Since: since.Year()})
			}
		case c.Card != nil && c.Type == api.CipherTypeCard:
			if ci, ok := cardIssue(c, now); ok {
				r.Cards = append(r.Cards, ci)
			}
		case (c.Passport != nil && c.Type == api.CipherTypePassport) || (c.DriversLicense != nil && c.Type == api.CipherTypeDriversLicense):
			if di, ok := documentIssue(c, now); ok {
				r.Documents = append(r.Documents, di)
			}
		}
	}
	for _, group := range byPassword {
		if len(group) < 2 {
			continue
		}
		g := ReusedGroup{Count: len(group)}
		for _, c := range group {
			it := issue(c)
			it.ReusedCount = len(group)
			g.Items = append(g.Items, it)
		}
		sortIssues(g.Items)
		r.Reused = append(r.Reused, g)
	}
	for k, group := range bySiteUser {
		if len(group) < 2 {
			continue
		}
		g := DuplicateGroup{Site: k.site}
		for _, c := range group {
			g.Items = append(g.Items, issue(c))
		}
		sortIssues(g.Items)
		// The username as the first item, in list order, spells it.
		g.Username = g.Items[0].Subtitle
		r.Duplicates = append(r.Duplicates, g)
	}
	slices.SortFunc(r.Duplicates, func(a, b DuplicateGroup) int {
		return cmp.Or(strings.Compare(a.Site, b.Site), strings.Compare(strings.ToLower(a.Username), strings.ToLower(b.Username)))
	})
	slices.SortFunc(r.Reused, func(a, b ReusedGroup) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return compareIssue(a.Items[0], b.Items[0])
	})
	sortIssues(r.Weak)
	sortIssues(r.Unsecured)
	sortIssues(r.NoAuthenticator)
	slices.SortFunc(r.Incomplete, func(a, b IncompleteIssue) int { return compareIssue(a.Issue, b.Issue) })
	slices.SortFunc(r.Stale, func(a, b StaleIssue) int { return compareIssue(a.Issue, b.Issue) })
	slices.SortFunc(r.Cards, func(a, b CardIssue) int {
		if a.Expired != b.Expired {
			if a.Expired {
				return -1
			}
			return 1
		}
		return compareIssue(a.Issue, b.Issue)
	})
	slices.SortFunc(r.Documents, func(a, b DocumentIssue) int {
		if a.Expired != b.Expired {
			if a.Expired {
				return -1
			}
			return 1
		}
		return compareIssue(a.Issue, b.Issue)
	})
	return r
}

// WeaknessOfCipher is WeaknessOf for a login, with the personal reason
// added: a strong-looking password that contains the username or the
// site's name is still weak.
func WeaknessOfCipher(c *state.Cipher) Weakness {
	if c == nil || c.Login == nil || c.Login.Password == "" {
		return NotWeak
	}
	if w := WeaknessOf(c.Login.Password); w != NotWeak {
		return w
	}
	if passwordIsPersonal(c) {
		return WeakPersonal
	}
	return NotWeak
}

// passwordIsPersonal reports whether the password contains the item's
// username, a part of it such as an email's local part, or the name of
// the site it belongs to. Very short pieces do not count: "lee" inside
// "sleepy" is not personal.
func passwordIsPersonal(c *state.Cipher) bool {
	if c.Login == nil {
		return false
	}
	pw := strings.ToLower(c.Login.Password)
	var candidates []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if len([]rune(s)) >= 4 {
			candidates = append(candidates, s)
		}
	}
	user := strings.ToLower(strings.TrimSpace(c.Login.Username))
	add(user)
	if local, _, ok := strings.Cut(user, "@"); ok {
		add(local)
		for _, part := range strings.FieldsFunc(local, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			add(part)
		}
	}
	for _, u := range c.Login.URIs {
		domain := uri.Domain(u.URI)
		add(domain)
		if label, _, ok := strings.Cut(domain, "."); ok {
			add(label)
		}
	}
	for _, cand := range candidates {
		if strings.Contains(pw, cand) {
			return true
		}
	}
	return false
}

// passwordSince is when the password was last set: its revision date
// when the server sent one, else the item's creation.
func passwordSince(c *state.Cipher) (time.Time, bool) {
	if c.Login != nil && c.Login.PasswordRevisionDate != nil {
		return *c.Login.PasswordRevisionDate, true
	}
	if c.CreationDate != nil {
		return *c.CreationDate, true
	}
	return time.Time{}, false
}

func issue(c *state.Cipher) Issue {
	sub := ""
	switch {
	case c.Login != nil:
		sub = c.Login.Username
	case c.Card != nil:
		sub = c.Card.Brand
		if sub == "" {
			sub = c.Card.CardholderName
		}
	case c.DriversLicense != nil:
		sub = strings.TrimSpace(strings.Join([]string{c.DriversLicense.FirstName, c.DriversLicense.LastName}, " "))
	case c.Passport != nil:
		sub = strings.TrimSpace(strings.Join([]string{c.Passport.GivenName, c.Passport.Surname}, " "))
	}
	return Issue{CipherID: c.ID, Type: c.Type, Name: c.Name, Subtitle: sub}
}

func compareIssue(a, b Issue) int {
	return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.CipherID, b.CipherID))
}

func sortIssues(items []Issue) { slices.SortFunc(items, compareIssue) }

var commonPasswords = map[string]bool{
	"password": true, "passw0rd": true, "qwerty": true, "qwertyuiop": true, "asdfgh": true, "asdfghjkl": true,
	"zxcvbnm": true, "letmein": true, "welcome": true, "admin": true, "administrator": true, "login": true,
	"iloveyou": true, "monkey": true, "dragon": true, "football": true, "baseball": true, "master": true,
	"sunshine": true, "princess": true, "shadow": true, "superman": true, "trustno": true, "starwars": true,
	"secret": true, "changeme": true, "default": true, "abc": true, "test": true, "guest": true, "root": true,
	"summer": true, "winter": true, "spring": true, "autumn": true, "hello": true, "freedom": true,
}

// WeaknessOf returns why password is weak, or NotWeak when it looks strong.
func WeaknessOf(password string) Weakness {
	runes := []rune(password)
	if isCommon(password) {
		return WeakCommon
	}
	if len(runes) < MinPasswordLength {
		return WeakShort
	}
	if patternRun(runes)*2 >= len(runes) {
		return WeakPattern
	}
	bits := entropyBits(runes)
	if classes(runes) == 1 && bits < 66 {
		return WeakOneClass
	}
	if bits < 50 {
		return WeakGuessable
	}
	return NotWeak
}

var leet = strings.NewReplacer("@", "a", "4", "a", "0", "o", "1", "i", "3", "e", "$", "s", "5", "s", "7", "t")

func isCommon(password string) bool {
	p := strings.ToLower(password)
	for _, candidate := range []string{p, leet.Replace(p)} {
		if commonPasswords[candidate] {
			return true
		}
		base := strings.TrimFunc(candidate, func(r rune) bool { return !unicode.IsLetter(r) })
		if base != "" && commonPasswords[base] {
			return true
		}
	}
	return false
}

func patternRun(runes []rune) int {
	best, run, dir := 1, 1, 0
	if len(runes) == 0 {
		return 0
	}
	for i := 1; i < len(runes); i++ {
		d := int(runes[i]) - int(runes[i-1])
		if d >= -1 && d <= 1 && (run == 1 || d == dir) {
			dir = d
			run++
		} else if d >= -1 && d <= 1 {
			dir, run = d, 2
		} else {
			run = 1
		}
		best = max(best, run)
	}
	return best
}

func classes(runes []rune) int {
	var lower, upper, digit, other bool
	for _, r := range runes {
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	n := 0
	for _, b := range []bool{lower, upper, digit, other} {
		if b {
			n++
		}
	}
	return n
}

func entropyBits(runes []rune) float64 {
	var lower, upper, digit, other bool
	distinct := map[rune]bool{}
	for _, r := range runes {
		distinct[r] = true
		switch {
		case unicode.IsLower(r):
			lower = true
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsDigit(r):
			digit = true
		default:
			other = true
		}
	}
	pool := 0
	if lower {
		pool += 26
	}
	if upper {
		pool += 26
	}
	if digit {
		pool += 10
	}
	if other {
		pool += 33
	}
	effective := min(float64(len(runes)), float64(len(distinct))*1.5)
	return effective * math.Log2(float64(max(pool, 1)))
}

func cardIssue(c *state.Cipher, now time.Time) (CardIssue, bool) {
	year, err := strconv.Atoi(strings.TrimSpace(c.Card.ExpYear))
	if err != nil || year <= 0 {
		return CardIssue{}, false
	}
	if year < 100 {
		year += 2000
	}
	month := 12
	if m := strings.TrimSpace(c.Card.ExpMonth); m != "" {
		if month, err = strconv.Atoi(m); err != nil || month < 1 || month > 12 {
			return CardIssue{}, false
		}
	}
	end := time.Date(year, time.Month(month)+1, 1, 0, 0, 0, 0, now.Location())
	it := issue(c)
	it.ExpMonth, it.ExpYear = month, year
	switch {
	case !now.Before(end):
		return CardIssue{Issue: it, Expired: true}, true
	case end.Sub(now) <= ExpiringWindow:
		return CardIssue{Issue: it}, true
	}
	return CardIssue{}, false
}

// documentIssue reports a passport or driver's license past its
// expiration date, or expiring within ExpiringWindow.
func documentIssue(c *state.Cipher, now time.Time) (DocumentIssue, bool) {
	end, ok := state.DocumentExpiry(c)
	if !ok {
		return DocumentIssue{}, false
	}
	expires := ""
	switch {
	case c.Passport != nil:
		expires = strings.TrimSpace(c.Passport.ExpirationDate)
	case c.DriversLicense != nil:
		expires = strings.TrimSpace(c.DriversLicense.ExpirationDate)
	}
	switch {
	case !now.Before(end):
		return DocumentIssue{Issue: issue(c), Expired: true, Expires: expires}, true
	case end.Sub(now) <= ExpiringWindow:
		return DocumentIssue{Issue: issue(c), Expires: expires}, true
	}
	return DocumentIssue{}, false
}

func insecureURI(uris []state.LoginURI) (string, bool) {
	for _, u := range uris {
		raw := strings.TrimSpace(u.URI)
		if !strings.HasPrefix(strings.ToLower(raw), "http://") {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || isLocalHost(parsed.Hostname()) {
			continue
		}
		return raw, true
	}
	return "", false
}

func isLocalHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
