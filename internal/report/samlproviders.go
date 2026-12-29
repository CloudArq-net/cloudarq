package report

import (
	"slices"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/errorf"
)

// samlProvidersCall is the call a bundle lists as refused when the collector
// could not list the account's SAML sign-in providers.
const samlProvidersCall = "iam:ListSAMLProviders"

// The most the collector writes of one provider's metadata.
const (
	mostProviderKeys = 32
	mostEntityID     = 1024
)

// SAMLProvider is one of the account's SAML sign-in providers, as the
// collector's bundle holds it: the keys it signs people in with and the others
// its metadata held, by their fingerprints, with its own words for whose it is and where it sends people to
// sign in, or why its keys were not read. The findings pass it on, for a reader
// to tell the one provider in two accounts; no answer is read from it.
type SAMLProvider struct {
	Arn string
	// EntityID and SignInHost are text whoever wrote the metadata chose, and
	// prove nothing. SignInHost is "" where the metadata names no one host.
	EntityID, SignInHost string
	// Keys sign people in; OtherKeys stand elsewhere in the metadata, each behind
	// its place.
	Keys, OtherKeys []string
	// KeysNotRead is why, and "" for a provider whose keys were read.
	KeysNotRead string
}

// recordedProvider is a provider as the bundle's JSON holds it.
type recordedProvider struct {
	Arn         string    `json:"Arn"`
	EntityID    *string   `json:"entity_id"`
	SignInHost  *string   `json:"sign_in_host"`
	Keys        *[]string `json:"keys"`
	OtherKeys   *[]string `json:"other_keys"`
	KeysNotRead *string   `json:"keys_not_read"`
}

// samlProvidersOf reads the providers of a bundle of account, each of whose
// ARNs starts with prefix. No list is one not read, and nil. A key carries a
// person's answer about a provider to another of their accounts, so a bundle
// that holds one as the collector never writes it is refused, and nothing of
// it made good: a list beside the refusal of its call, a provider of another
// account or listed twice, one with a part of what its metadata says, and keys
// that are not SHA-256 fingerprints, each once, in its place and in order.
func samlProvidersOf(list *[]recordedProvider, prefix string, refused []BundleRefusal) (*[]SAMLProvider, error) {
	if list == nil {
		return nil, nil
	}
	if slices.ContainsFunc(refused, func(r BundleRefusal) bool { return r.Call == samlProvidersCall }) {
		return nil, errorf.Errorf("this bundle lists sign-in providers beside a refusal of %s, so it is not as cloudarq-collect wrote it", samlProvidersCall)
	}
	read := make([]SAMLProvider, 0, len(*list))
	seen := map[string]bool{}
	for _, p := range *list {
		if len(p.Arn) <= len(prefix) || !strings.HasPrefix(p.Arn, prefix) || seen[p.Arn] || !p.asWritten() {
			return nil, errorf.Errorf("this bundle's sign-in provider %+q is not as cloudarq-collect wrote it", p.Arn)
		}
		seen[p.Arn] = true
		provider := SAMLProvider{Arn: p.Arn, KeysNotRead: notRead(p.KeysNotRead)}
		if p.Keys != nil {
			provider.EntityID, provider.Keys = *p.EntityID, *p.Keys
		}
		if p.OtherKeys != nil {
			provider.OtherKeys = *p.OtherKeys
		}
		if p.SignInHost != nil {
			provider.SignInHost = *p.SignInHost
		}
		read = append(read, provider)
	}
	return &read, nil
}

// asWritten reports whether p holds what the collector writes: its keys and
// its entity ID, with other keys and a host or without, or why its keys were not
// read and nothing else.
func (p recordedProvider) asWritten() bool {
	if p.KeysNotRead != nil {
		return p.Keys == nil && p.OtherKeys == nil && p.EntityID == nil && p.SignInHost == nil
	}
	if p.Keys == nil || !fingerprints(*p.Keys, "") ||
		p.EntityID == nil || *p.EntityID == "" || len(*p.EntityID) > mostEntityID ||
		p.SignInHost != nil && !onlyOf(*p.SignInHost, "abcdefghijklmnopqrstuvwxyz0123456789.-") {
		return false
	}
	return p.OtherKeys == nil || len(*p.Keys)+len(*p.OtherKeys) <= mostProviderKeys &&
		fingerprints(*p.OtherKeys, "descriptor:", "encryption:", "signature:") &&
		!slices.ContainsFunc(*p.OtherKeys, func(key string) bool {
			_, fingerprint, _ := strings.Cut(key, ":")
			return slices.Contains(*p.Keys, fingerprint)
		})
}

// fingerprints reports whether keys are one or more of a key's fingerprints,
// each behind one of the places, once and in order.
func fingerprints(keys []string, places ...string) bool {
	before := ""
	for _, key := range keys {
		placed := slices.ContainsFunc(places, func(place string) bool {
			digest, is := strings.CutPrefix(key, place+"sha256:")
			return is && len(digest) == 64 && onlyOf(digest, "0123456789abcdef")
		})
		if !placed || key <= before {
			return false
		}
		before = key
	}
	return len(keys) > 0 && len(keys) <= mostProviderKeys
}

// onlyOf reports whether text is one or more of the characters in of.
func onlyOf(text, of string) bool {
	return text != "" && strings.Trim(text, of) == ""
}

// samlProviders writes the account's providers, and nothing where the bundle
// does not say which it has.
func (e *encoder) samlProviders(ps *[]SAMLProvider) {
	if ps == nil {
		return
	}
	e.key("saml_providers")
	e.b = append(e.b, '[')
	for i, p := range *ps {
		e.comma(i)
		inner := e.begin()
		e.str("arn", p.Arn)
		e.strOmit("entity_id", p.EntityID)
		e.strOmit("sign_in_host", p.SignInHost)
		if p.Keys != nil {
			e.strings("keys", p.Keys)
		}
		if p.OtherKeys != nil {
			e.strings("other_keys", p.OtherKeys)
		}
		e.strOmit("keys_not_read", p.KeysNotRead)
		e.end(inner)
	}
	e.b = append(e.b, ']')
}
