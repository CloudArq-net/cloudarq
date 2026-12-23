package registry

import (
	_ "embed"
	"errors"
	"slices"
	"strings"
	"sync"

	"github.com/CloudArq-net/cloudarq/internal/jsonread"
	"github.com/CloudArq-net/issuers/tenancy"
)

// tenancyData is the census's tenancy data, tenancy/tenancy.json of the
// release go.mod requires, byte for byte, and matchTenancy is
// tenancy.Match written again over it. tenancy.Match reads its data with
// encoding/json's Unmarshal, which would link that package's decoder for
// every Go type into the WebAssembly engine; the engine reads the same
// bytes with jsonread. The tests hold the copy to the release's, entry by
// entry, and the matching to tenancy.Match on every entry and on issuers
// built to probe each rule.
//
//go:embed tenancy.json
var tenancyData []byte

// tenancyFile is what matchTenancy reads of tenancyData.
type tenancyFile struct {
	Issuers []tenancy.Issuer `json:"issuers"`
}

var (
	tenancyOnce  sync.Once
	tenancyRules []tenancyRule
)

// matchTenancy is tenancy.Match: the census entry for an issuer URL, a copy
// of its own, and the tenant the URL names.
func matchTenancy(issuer string) (tenancy.Issuer, string, bool) {
	tenancyOnce.Do(func() {
		var loaded tenancyFile
		if err := jsonread.Unmarshal(tenancyData, &loaded); err != nil {
			panic("registry: the tenancy data is not valid JSON: " + err.Error())
		}
		rules, err := compileTenancy(loaded.Issuers)
		if err != nil {
			panic("registry: the tenancy data does not compile: " + err.Error())
		}
		tenancyRules = rules
	})
	host, path, ok := splitIssuer(issuer)
	if !ok {
		return tenancy.Issuer{}, "", false
	}
	for n, label := range host {
		host[n] = lowerASCIIString(label)
	}
	best, tenant := -1, ""
	for n := range tenancyRules {
		r := &tenancyRules[n]
		values, ok := r.bind(host, path)
		if !ok || best >= 0 && r.literals <= tenancyRules[best].literals {
			continue
		}
		best, tenant = n, r.spell(values)
	}
	if best < 0 {
		return tenancy.Issuer{}, "", false
	}
	return cloneIssuer(tenancyRules[best].entry), tenant, true
}

// A tenancyRule is one census entry ready to match: its issuer split into
// host labels and path segments, each a literal or a whole <placeholder>.
type tenancyRule struct {
	entry tenancy.Issuer
	host  []segment
	path  []segment
	// literals counts the characters outside placeholders; of two rules
	// that match one issuer, the one with more is the more specific.
	literals int
	tenant   []segment
}

// segment is a literal, or a placeholder when name is set.
type segment struct {
	literal string
	name    string
}

// compileTenancy reads every entry's issuer into a rule, refusing what
// tenancy refuses: anything that is not a well-formed exact issuer or
// pattern, and two entries one issuer would match alike.
func compileTenancy(entries []tenancy.Issuer) ([]tenancyRule, error) {
	var rules []tenancyRule
	seen := map[string]bool{}
	for _, e := range entries {
		r, key, err := compileRule(e)
		if err != nil {
			return nil, errors.New(e.Name + ": " + err.Error())
		}
		if seen[key] {
			return nil, errors.New(e.Name + " is matched by an issuer an entry before it is")
		}
		seen[key] = true
		rules = append(rules, r)
	}
	return rules, nil
}

func compileRule(e tenancy.Issuer) (tenancyRule, string, error) {
	isPattern := strings.ContainsAny(e.Issuer, "<>")
	if isPattern && !hasHTTPSScheme(e.Issuer) {
		return tenancyRule{}, "", errors.New("a pattern must be an https URL")
	}
	host, path, ok := splitIssuer(e.Issuer)
	if !ok {
		return tenancyRule{}, "", errors.New("not an issuer URL")
	}
	var r tenancyRule
	names := map[string]bool{}
	// read turns labels or segments into a rule's; a literal is compared
	// in lower case in a host, as it is in a path.
	read := func(parts []string, inHost bool) ([]segment, error) {
		out := make([]segment, len(parts))
		for n, p := range parts {
			switch {
			case isPlaceholder(p):
				if names[p] {
					return nil, errors.New("the placeholder " + p + " appears twice")
				}
				names[p] = true
				out[n] = segment{name: p}
			case strings.ContainsAny(p, "<>"):
				return nil, errors.New(p + " mixes a placeholder with literal text")
			case inHost:
				out[n] = segment{literal: lowerASCIIString(p)}
				r.literals += len(p)
			default:
				out[n] = segment{literal: p}
				r.literals += len(p)
			}
		}
		return out, nil
	}
	var err error
	if r.host, err = read(host, true); err != nil {
		return tenancyRule{}, "", err
	}
	if r.path, err = read(path, false); err != nil {
		return tenancyRule{}, "", err
	}
	// The separators are literal characters too: len(host)-1 dots, and a
	// slash before every path segment.
	r.literals += len(host) - 1 + len(path)
	r.entry = e
	key := r.key()
	if !isPattern {
		if e.TenantPlaceholder != "" || e.TenantSyntax != "" {
			return tenancyRule{}, "", errors.New("an exact issuer names no tenant")
		}
		return r, key, nil
	}
	if r.tenant, err = tenantTemplate(e.TenantPlaceholder, names); err != nil {
		return tenancyRule{}, "", err
	}
	switch e.TenantSyntax {
	case "":
	case "guid":
		if len(r.tenant) != 1 || r.tenant[0].name == "" {
			return tenancyRule{}, "", errors.New("a tenant syntax needs a tenant that is one placeholder")
		}
	default:
		return tenancyRule{}, "", errors.New("unknown tenant syntax " + e.TenantSyntax)
	}
	return r, key, nil
}

// key is the rule's issuer as compileTenancy compares them: two entries
// with one key would match the same issuers.
func (r *tenancyRule) key() string {
	join := func(segments []segment, sep string) string {
		parts := make([]string, len(segments))
		for n, s := range segments {
			parts[n] = s.literal + s.name
		}
		return strings.Join(parts, sep)
	}
	if len(r.path) == 0 {
		return join(r.host, ".")
	}
	return join(r.host, ".") + "/" + join(r.path, "/")
}

// tenantTemplate reads a tenant such as "<project>/<location>/<cluster>"
// into literal text and the placeholders it is spelled from, each of which
// must be one of the pattern's.
func tenantTemplate(s string, names map[string]bool) ([]segment, error) {
	var out []segment
	placeholders := 0
	for s != "" {
		open := strings.IndexByte(s, '<')
		if open < 0 {
			out = append(out, segment{literal: s})
			break
		}
		if open > 0 {
			out = append(out, segment{literal: s[:open]})
		}
		end := strings.IndexByte(s[open:], '>')
		if end < 0 {
			return nil, errors.New("the tenant " + s + " has an unclosed placeholder")
		}
		p := s[open : open+end+1]
		if !isPlaceholder(p) || !names[p] {
			return nil, errors.New("the tenant's " + p + " is not one of the pattern's placeholders")
		}
		out = append(out, segment{name: p})
		placeholders++
		s = s[open+end+1:]
	}
	if placeholders == 0 {
		return nil, errors.New("a pattern needs a tenant spelled from its placeholders")
	}
	return out, nil
}

// bind lines an issuer's labels and segments up against the rule's and
// returns what each placeholder holds, or false when any position
// disagrees.
func (r *tenancyRule) bind(host, path []string) (map[string]string, bool) {
	if len(host) != len(r.host) || len(path) != len(r.path) {
		return nil, false
	}
	values := map[string]string{}
	for n, s := range r.host {
		if !s.holds(host[n], isLabelByte, values) {
			return nil, false
		}
	}
	for n, s := range r.path {
		if !s.holds(path[n], isSegmentByte, values) {
			return nil, false
		}
	}
	if r.entry.TenantSyntax == "guid" && !isGUID(values[r.tenant[0].name]) {
		return nil, false
	}
	return values, true
}

func (s segment) holds(v string, allowed func(byte) bool, values map[string]string) bool {
	if s.name == "" {
		return v == s.literal
	}
	if v == "" {
		return false
	}
	for n := 0; n < len(v); n++ {
		if !allowed(v[n]) {
			return false
		}
	}
	values[s.name] = v
	return true
}

func (r *tenancyRule) spell(values map[string]string) string {
	var b strings.Builder
	for _, s := range r.tenant {
		if s.name == "" {
			b.WriteString(s.literal)
		} else {
			b.WriteString(values[s.name])
		}
	}
	return b.String()
}

// splitIssuer reads an issuer the way the census writes one: https:// or
// no scheme, one trailing slash dropped, and every host label and path
// segment non-empty. It leaves case alone.
func splitIssuer(s string) (host, path []string, ok bool) {
	if n := strings.Index(s, "://"); n >= 0 {
		if !EqualFoldASCII(s[:n], "https") {
			return nil, nil, false
		}
		s = s[n+3:]
	}
	s = strings.TrimSuffix(s, "/")
	h, p, hasPath := strings.Cut(s, "/")
	host = strings.Split(h, ".")
	if hasPath {
		path = strings.Split(p, "/")
	}
	if slices.Contains(host, "") || slices.Contains(path, "") {
		return nil, nil, false
	}
	return host, path, true
}

func hasHTTPSScheme(s string) bool {
	return len(s) > len("https://") && EqualFoldASCII(s[:len("https://")], "https://")
}

func isPlaceholder(s string) bool {
	if len(s) < 3 || s[0] != '<' || s[len(s)-1] != '>' {
		return false
	}
	for n := 1; n < len(s)-1; n++ {
		if !isSegmentByte(s[n]) {
			return false
		}
	}
	return true
}

func isLabelByte(c byte) bool {
	return 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-'
}

func isSegmentByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_'
}

func isHexByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// isGUID reports whether s is 8-4-4-4-12 hex digits, the form Microsoft
// documents for a tenant id.
func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for n := 0; n < len(s); n++ {
		switch n {
		case 8, 13, 18, 23:
			if s[n] != '-' {
				return false
			}
		default:
			if !isHexByte(s[n]) {
				return false
			}
		}
	}
	return true
}

// cloneIssuer is the entry with slices of its own, as tenancy.Match hands
// one out, so a caller that edits what it was handed cannot change the
// entry the next caller reads.
func cloneIssuer(i tenancy.Issuer) tenancy.Issuer {
	i.NotAControlledTenant = slices.Clone(i.NotAControlledTenant)
	i.TenancyClaims = slices.Clone(i.TenancyClaims)
	i.NotTenancy = slices.Clone(i.NotTenancy)
	i.NeverPin = slices.Clone(i.NeverPin)
	i.AWSConditionKeys = slices.Clone(i.AWSConditionKeys)
	i.AWSIdentityProviderControlKeys = slices.Clone(i.AWSIdentityProviderControlKeys)
	i.MultiValuedClaims = slices.Clone(i.MultiValuedClaims)
	i.OwnerNameCharacters = slices.Clone(i.OwnerNameCharacters)
	i.RepositoryNameCharacters = slices.Clone(i.RepositoryNameCharacters)
	if i.SubjectForms != nil {
		forms := make([]tenancy.SubjectForm, len(i.SubjectForms))
		for n, f := range i.SubjectForms {
			forms[n] = tenancy.SubjectForm{LeadingLiteral: f.LeadingLiteral, OwnerParts: slices.Clone(f.OwnerParts), RepositoryParts: slices.Clone(f.RepositoryParts)}
		}
		i.SubjectForms = forms
	}
	return i
}
