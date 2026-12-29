package trust

import (
	"strings"
	"unicode"
)

// Claim returns the canonical key for a claim name as the issuer spells it,
// or false for something that is not a name at all. Which prefix a provider
// wraps around the name, an AWS key's issuer host, GCP's "assertion.", an
// Azure expression's claims['…'], is the parser's knowledge: the parser
// strips its own prefix and hands the bare name over, so adding a provider
// changes nothing here.
//
// Case is kept. Claim names belong to the issuer: GitHub's are lower-case,
// Spacelift's are camelCase, and a key that differs in case names a claim no
// token carries. AWS alone matches condition keys case-insensitively, so the
// AWS parser reconciles a policy's spelling with the issuer's through the
// registry, and records an anomaly when it cannot.
func Claim(name string) (ClaimKey, bool) {
	if name == "" || strings.ContainsFunc(name, unicode.IsSpace) {
		return "", false
	}
	return ClaimKey(name), true
}

// NormaliseIssuer turns any URL form of an issuer into the registry key:
// "https://" + host + path, or false when there is no host. An issuer is "a
// case-sensitive URL using the https scheme that contains scheme, host, and
// optionally, port number and path components and no query or fragment
// components" (https://openid.net/specs/openid-connect-core-1_0.html, read
// 2026-12-23), so two things are set aside, and nothing else.
//
// One is http or https and "://", in any case, where it stands at the very
// start. Any other word there may be the host, as "ai" is in "ai://", since
// AWS names a provider without its scheme, so its name begins with its host;
// and what stands before a later "://" is the host and its path, whoever's
// name follows.
//
// The other is one slash at the end, where it is the only one. A name that
// ends in two is another name than the one without them, and keeps both: were
// one taken off, reading the key again, as the registry does, would take off
// the other. The key of a key is itself.
//
// What is left may be no plain host and path. It is kept whole, and the
// census holds no such name (registry.Facts), so it is read as an issuer
// nobody surveyed: neither a known platform nor a tenant of one, and not ruled
// out by a claim pinned under it. A Deny of the same name does rule it out.
//
// The host's ASCII letters are lower-cased, but where a query, a fragment, a
// user's name or an escape stands beside it, whose letters may differ by
// their case. A letter outside ASCII keeps its case: no vendor documents a
// folding for one, and lower-casing it by the unicode package would choose one
// per compiler, since its tables are the toolchain's Unicode version. Two hosts that differ in such a
// letter are two issuers here; a reader that must not tell them apart
// compares them under the engine's own folding, casefold.Wide. The path is
// part of a per-tenant issuer's identity and keeps its case. A provider
// that names an issuer some other way, as AWS does through an OIDC provider
// ARN, has its parser recover the URL first.
func NormaliseIssuer(raw string) (IssuerRef, bool) {
	s := WithoutScheme(raw)
	if rest := strings.TrimSuffix(s, "/"); !strings.HasSuffix(rest, "/") {
		s = rest
	}
	host, _, _ := strings.Cut(s, "/")
	if host == "" {
		return "", false
	}
	if !strings.ContainsAny(host, "?#@%") {
		s = lowerASCII(host) + s[len(host):]
	}
	return IssuerRef("https://" + s), true
}

// WithoutScheme is an issuer's name without the scheme NormaliseIssuer sets
// aside: http or https and "://", in any case, at the very start.
func WithoutScheme(raw string) string {
	if scheme, rest, found := strings.Cut(raw, "://"); found && (lowerASCII(scheme) == "http" || lowerASCII(scheme) == "https") {
		return rest
	}
	return raw
}

// lowerASCII lower-cases the ASCII letters of s and nothing else.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}
