package state

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/txchen/govault/internal/vaultcore/api"
	"github.com/txchen/govault/internal/vaultcore/uri"
)

// host is a URL's host and non-default port, as URL.host gives.
func host(s string) string {
	u := uri.Parse(s)
	if u == nil {
		return ""
	}
	h := uri.Hostname(s)
	if h == "" {
		return ""
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		h += ":" + port
	}
	return h
}

// domainMatchExclusions are hosts that never match their domain.
var domainMatchExclusions = map[string][]string{"google.com": {"script.google.com"}}

// matchesURL reports whether a login URI matches target under its match
// rule, or defaultMatch when it has none. bw's CLI requests the vault
// without equivalent domains, so none apply here either.
func matchesURL(u LoginURI, target string, defaultMatch int, exclusionHost func(string) string) bool {
	if u.URI == "" || target == "" {
		return false
	}
	mode := defaultMatch
	if u.Match != nil {
		mode = *u.Match
	}
	switch mode {
	case 0:
		d := uri.Domain(u.URI)
		if d == "" || d != uri.Domain(target) {
			return false
		}
		if excluded, ok := domainMatchExclusions[d]; ok {
			return !slices.Contains(excluded, exclusionHost(target))
		}
		return true
	case 1:
		h := host(target)
		return h != "" && h == host(u.URI)
	case 2:
		return strings.HasPrefix(target, u.URI)
	case 3:
		return target == u.URI
	case 4:
		re, err := regexp.Compile("(?i)" + u.URI)
		return err == nil && re.MatchString(target)
	}
	return false
}

func matchesActiveLogin(c *Cipher, target string, defaultMatch int, limits map[int][]string, exclusionHost func(string) string) bool {
	if c.DeletedDate != nil || c.ArchivedDate != nil || Restricted(c, limits) {
		return false
	}
	if c.Type != api.CipherTypeLogin || c.Login == nil {
		return false
	}
	for _, u := range c.Login.URIs {
		if matchesURL(u, target, defaultMatch, exclusionHost) {
			return true
		}
	}
	return false
}

// Policy types from the server's enum.
const (
	policyRestrictedItemTypes = 15
	policyURIMatchDefaults    = 16
)

// PolicyApplies is the subset of an organization's policies that binds
// this user: the policy is on and the membership is accepted or confirmed.
func PolicyApplies(p Policy, orgs []ViewOrganization) bool {
	if !p.Enabled {
		return false
	}
	for _, o := range orgs {
		if o.ID == p.OrganizationID {
			return o.Status == 1 || o.Status == 2
		}
	}
	return false
}

// Restrictions maps each item type an organization policy restricts to the
// organizations that still allow it. Owners and admins are not exempt.
func (v *PolicySet) Restrictions() map[int][]string {
	var policies []Policy
	for _, p := range v.Policies {
		if p.Type == policyRestrictedItemTypes && PolicyApplies(p, v.Organizations) {
			policies = append(policies, p)
		}
	}
	if len(policies) == 0 {
		return nil
	}
	typesOf := func(p Policy) []int {
		var types []int
		if json.Unmarshal(p.Data, &types) != nil || types == nil {
			return []int{int(api.CipherTypeCard)}
		}
		return types
	}
	out := map[int][]string{}
	for _, p := range policies {
		for _, t := range typesOf(p) {
			if _, ok := out[t]; ok {
				continue
			}
			allow := []string{}
			for _, o := range v.Organizations {
				var own *Policy
				for i := range policies {
					if policies[i].OrganizationID == o.ID {
						own = &policies[i]
					}
				}
				if own == nil || !slices.Contains(typesOf(*own), t) {
					allow = append(allow, o.ID)
				}
			}
			out[t] = allow
		}
	}
	return out
}

func Restricted(c *Cipher, r map[int][]string) bool {
	allow, ok := r[int(c.Type)]
	if !ok {
		return false
	}
	if c.OrganizationID != nil && *c.OrganizationID != "" {
		return !slices.Contains(allow, *c.OrganizationID)
	}
	return true
}

// DefaultURIMatch is the organization policy's default URI match rule, or
// domain matching.
func (v *PolicySet) DefaultURIMatch() int {
	for _, p := range v.Policies {
		if p.Type != policyURIMatchDefaults || !PolicyApplies(p, v.Organizations) || len(p.Data) == 0 {
			continue
		}
		var data struct {
			URIMatchDetection *int `json:"uriMatchDetection"`
		}
		if json.Unmarshal(p.Data, &data) == nil && data.URIMatchDetection != nil && *data.URIMatchDetection >= 1 && *data.URIMatchDetection <= 5 {
			return *data.URIMatchDetection
		}
	}
	return 0
}

// MatchesActiveLogin preserves bw CLI's port-sensitive domain exclusion.
func MatchesActiveLogin(c *Cipher, target string, def int, limits map[int][]string) bool {
	return matchesActiveLogin(c, target, def, limits, host)
}
