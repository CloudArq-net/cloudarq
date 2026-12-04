package gcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
)

// A policy is kept by walking its JSON, member by member, and writing each
// value Google wrote as Google wrote it, never by decoding it into a map or
// a struct, which would keep one of a member written twice and lose the
// order of a binding's members: a member's position is what the engine
// names it by. Only member strings are written anew, and only those
// withoutGooglePeople changes.
//
// The walk knows the members Google's Policy, Binding and Expr are
// documented with (https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy),
// in their JSON spelling, and nothing else: an object holding any other
// member, a member of another type than its documented one, or a member of
// a binding that is not a string is not walked, and the policy is not
// kept. A policy in a shape the collector does not know could hold people
// where it does not look, or bindings where the engine would not.

// Why a policy or a search result is not kept, for the line that says so.
var (
	errNotPolicy = errors.New("not an allow policy in the shape Google documents: an object of version, bindings, auditConfigs and etag, each binding an object of role, members and condition, each member a string, and each condition an object of expression, title, description and location")
	errNotResult = errors.New("not a search result in the shape Google documents: an object of resource, assetType, project, folders, organization, policy and explanation")
)

// keptPolicy is policy as the bundle writes it: version, bindings and each
// binding's role and members as Google wrote them, each member through
// withoutGooglePeople, and of a condition its expression alone. removed
// counts the members written otherwise than Google wrote them.
func keptPolicy(policy json.RawMessage) (kept json.RawMessage, removed int, err error) {
	kept, err = walkObject(policy, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
		switch name {
		case "version":
			return value, true, ofKind(value, '0')
		case "bindings":
			out, n, err := walkList(value, keptBinding)
			removed += n
			return out, true, err
		case "auditConfigs", "etag":
			return nil, false, nil
		}
		return nil, false, errNotPolicy
	})
	if err != nil {
		return nil, 0, errNotPolicy
	}
	return kept, removed, nil
}

// keptBinding is one binding as keptPolicy writes it.
func keptBinding(binding json.RawMessage) (json.RawMessage, int, error) {
	removed := 0
	kept, err := walkObject(binding, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
		switch name {
		case "role":
			return value, true, ofKind(value, '"')
		case "members":
			out, n, err := walkList(value, keptMember)
			removed += n
			return out, true, err
		case "condition":
			out, err := walkObject(value, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
				switch name {
				case "expression":
					return value, true, ofKind(value, '"')
				case "title", "description", "location":
					return nil, false, nil
				}
				return nil, false, errNotPolicy
			})
			return out, true, err
		}
		return nil, false, errNotPolicy
	})
	return kept, removed, err
}

// keptMember is one member as keptPolicy writes it: as Google wrote it,
// escapes and all, when withoutGooglePeople keeps it, and otherwise what
// withoutGooglePeople writes, with 1 for the member removed.
func keptMember(member json.RawMessage) (json.RawMessage, int, error) {
	var text string
	if !isKind(member, '"') || json.Unmarshal(member, &text) != nil {
		return nil, 0, errNotPolicy
	}
	written := withoutGooglePeople(text)
	if written == text {
		return member, 0, nil
	}
	out, err := json.Marshal(written)
	return out, 1, err
}

// keptResult is one of Cloud Asset's search results as the bundle writes
// it: its resource, assetType, project, folders and organization as Google
// wrote them, its policy as keptPolicy writes one, and no explanation,
// which names the permissions a permission query matched and nothing the
// engine reads.
func keptResult(result json.RawMessage) (kept json.RawMessage, removed int, err error) {
	kept, err = walkObject(result, func(name string, value json.RawMessage) (json.RawMessage, bool, error) {
		switch name {
		case "resource", "assetType", "project", "organization":
			return value, true, ofKind(value, '"')
		case "folders":
			_, _, err := walkList(value, func(folder json.RawMessage) (json.RawMessage, int, error) {
				return folder, 0, ofKind(folder, '"')
			})
			return value, true, err
		case "policy":
			if isKind(value, 'n') {
				return value, true, nil
			}
			out, n, err := keptPolicy(value)
			removed += n
			return out, true, err
		case "explanation":
			return nil, false, nil
		}
		return nil, false, errNotResult
	})
	if err != nil {
		return nil, 0, errNotResult
	}
	return kept, removed, nil
}

// providerFreeText are the members of a provider that hold free text, in
// each spelling the parser reads them by. Google's reference gives
// displayName, "A display name for the provider. Cannot exceed 32
// characters.", and description, "A description for the provider. Cannot
// exceed 256 characters."
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.providers,
// last updated 2026-09-15, read 2026-10-10), and proto3's JSON spells the
// first display_name too. Whoever made the provider can write a person's
// name or address in either, and the engine reads neither.
var providerFreeText = []string{"displayName", "display_name", "description"}

// samlMetadata is the member of a provider's saml that holds its identity
// provider's metadata, in each spelling of proto3's JSON. Google's
// discovery document gives idpMetadataXml, "SAML identity provider (IdP)
// configuration metadata XML doc. The XML document must comply with the
// [SAML 2.0 specification]"
// (https://iam.googleapis.com/$discovery/rest?version=v1, revision
// 20261106, read 2026-11-25), whose schema gives a ContactPerson a
// GivenName, a SurName, EmailAddress and TelephoneNumber
// (https://docs.oasis-open.org/security/saml/v2.0/saml-schema-metadata-2.0.xsd,
// read 2026-11-25). The engine reads of saml only that it is an object.
var samlMetadata = []string{"idpMetadataXml", "idp_metadata_xml"}

// trustStore is the member of a provider's x509 that holds the
// certificates it trusts, in each spelling of proto3's JSON. The engine
// reads of x509 only that it is an object.
var trustStore = []string{"trustStore", "trust_store"}

// keptProvider is one provider as the bundle writes it: as Google wrote
// it, byte for byte, but for the value of each member named one of
// providerFreeText, of its saml's samlMetadata, and of its x509's
// trustStore, in any ASCII case, whose text is taken out and whose kind is
// kept (withoutText); a saml or an x509 that is no object loses its text
// whole. A member's name, the space around it
// and its place among the others stay where Google wrote them, so the
// engine reads every other member as it would have, and a misspelt or
// doubled one is still there for it to see: only the text is gone. ok is
// false when raw is not one JSON object.
func keptProvider(raw json.RawMessage) (kept json.RawMessage, ok bool) {
	return withMembers(raw, func(name string, value json.RawMessage) (json.RawMessage, bool) {
		unread := trustStore
		switch {
		case namedOneOf(name, providerFreeText):
			return withoutText(value), true
		case equalFoldASCII(name, "saml"):
			unread = samlMetadata
		case !equalFoldASCII(name, "x509"):
			return value, true
		}
		switch {
		case !isKind(value, '{'):
			return withoutText(value), true
		}
		return withMembers(value, func(name string, value json.RawMessage) (json.RawMessage, bool) {
			if namedOneOf(name, unread) {
				value = withoutText(value)
			}
			return value, true
		})
	})
}

// namedOneOf is whether name is one of names, in any ASCII case.
func namedOneOf(name string, names []string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return equalFoldASCII(name, n) })
}

// withMembers is raw, one JSON object, with each member's value the one
// write gives for it, and every other byte as it stands. ok is false when
// raw is not one JSON object, or write gives none for a member.
func withMembers(raw json.RawMessage, write func(name string, value json.RawMessage) (json.RawMessage, bool)) (kept json.RawMessage, ok bool) {
	raw = bytes.TrimSpace(raw)
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, false
	}
	var out bytes.Buffer
	written := 0
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, false
		}
		name, _ := key.(string)
		// The offset is just past the member's name; its value follows the
		// colon and the space around it.
		start := int(decoder.InputOffset())
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, false
		}
		wrote, ok := write(name, value)
		if !ok {
			return nil, false
		}
		for start < len(raw) && bytes.IndexByte([]byte(" \t\n\r:"), raw[start]) >= 0 {
			start++
		}
		end := start + len(value)
		if end > len(raw) || !bytes.Equal(raw[start:end], value) {
			return nil, false
		}
		out.Write(raw[written:start])
		out.Write(wrote)
		written = end
	}
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, false
	}
	out.Write(raw[written:])
	return out.Bytes(), true
}

// withoutText is a value with its text taken out and its kind kept, so
// that a reader that checks the kind Google defines finds the one Google
// wrote: a string is written googleRemoved, an object {} and a list [];
// a number, a boolean and a null hold no text and are written as they
// stand.
func withoutText(value json.RawMessage) json.RawMessage {
	switch {
	case isKind(value, '"'):
		return json.RawMessage(`"` + googleRemoved + `"`)
	case isKind(value, '{'):
		return json.RawMessage(`{}`)
	case isKind(value, '['):
		return json.RawMessage(`[]`)
	}
	return value
}

// walkObject writes raw, which must be a JSON object, member by member:
// each member's name and value go to each, which says what to write for
// the value, whether to write the member at all, and whether the object
// can be kept. A null is written as it stands; anything else that is not an
// object is an error. Members are written in their order, each one
// written twice written twice.
func walkObject(raw json.RawMessage, each func(name string, value json.RawMessage) (json.RawMessage, bool, error)) (json.RawMessage, error) {
	if isKind(raw, 'n') {
		return raw, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if open, err := decoder.Token(); err != nil || open != json.Delim('{') {
		return nil, errNotPolicy
	}
	var out bytes.Buffer
	out.WriteByte('{')
	for decoder.More() {
		key, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		name, ok := key.(string)
		if !ok {
			return nil, errNotPolicy
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, err
		}
		written, keep, err := each(name, value)
		if err != nil {
			return nil, err
		}
		if !keep {
			continue
		}
		if out.Len() > 1 {
			out.WriteByte(',')
		}
		quoted, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		out.Write(quoted)
		out.WriteByte(':')
		out.Write(written)
	}
	out.WriteByte('}')
	if closing, err := decoder.Token(); err != nil || closing != json.Delim('}') {
		return nil, errNotPolicy
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errNotPolicy
	}
	return out.Bytes(), nil
}

// walkList writes raw, which must be a JSON list, item by item through
// each, summing what each counts. A null is written as it stands.
func walkList(raw json.RawMessage, each func(item json.RawMessage) (json.RawMessage, int, error)) (json.RawMessage, int, error) {
	if isKind(raw, 'n') {
		return raw, 0, nil
	}
	var items []json.RawMessage
	if !isKind(raw, '[') || json.Unmarshal(raw, &items) != nil {
		return nil, 0, errNotPolicy
	}
	var out bytes.Buffer
	out.WriteByte('[')
	counted := 0
	for i, item := range items {
		written, n, err := each(item)
		if err != nil {
			return nil, 0, err
		}
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(written)
		counted += n
	}
	out.WriteByte(']')
	return out.Bytes(), counted, nil
}

// isKind is whether raw, one JSON value with no space before it, begins
// with first: '"' for a string, '{' an object, '[' a list, 'n' null, 't'
// or 'f' a boolean.
func isKind(raw json.RawMessage, first byte) bool {
	return len(raw) > 0 && raw[0] == first
}

// ofKind is nil when raw is null or of the kind first names, '0' standing
// for a number, and errNotPolicy otherwise.
func ofKind(raw json.RawMessage, first byte) error {
	if isKind(raw, 'n') {
		return nil
	}
	if first == '0' {
		if len(raw) > 0 && (raw[0] == '-' || '0' <= raw[0] && raw[0] <= '9') {
			return nil
		}
		return errNotPolicy
	}
	if isKind(raw, first) {
		return nil
	}
	return errNotPolicy
}
