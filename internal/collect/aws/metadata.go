package aws

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
)

// The bounds a provider's metadata is read within. IAM takes a document of up
// to 10,000,000 characters
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateSAMLProvider.html),
// and SAML an entity ID of up to 1024.
const (
	mostMetadata = 10_000_000
	mostEntityID = 1024
	mostKeys     = 32
	mostNesting  = 64
)

// Why a provider's metadata gives no key, each a reason of its own
// (SAMLProvider.KeysNotRead). None quotes the document.
var (
	errMetadata   = errors.New("its metadata could not be read whole")
	errNoKey      = errors.New("its metadata names no key for signing people in")
	errAnotherKey = errors.New("its metadata holds a key this collector does not read")
	errWhichKey   = errors.New("its metadata names more than one key as the one that signs people in, and not which")
	errManyKeys   = errors.New("its metadata holds more than 32 keys")
	errPerson     = errors.New("its entity ID holds an @, or a %40, which stands for one, as a person's address does, so nothing of its metadata is kept")
)

// identity is what one provider's metadata says it is.
type identity struct {
	entityID string
	// host is where it sends people to sign in, "" where the document names
	// no one host.
	host string
	// keys are the fingerprints of the keys it signs people in with, and others
	// those of every other key the document holds, each behind the place it
	// stands in (place); both sorted.
	keys, others []string
}

// The places a key may stand in beside those that sign people in: the ones the
// same half of the document names for encryption, the keys of its other halves,
// and the key the document itself is signed with.
const (
	encryption = "encryption"
	descriptor = "descriptor"
	signature  = "signature"
)

// identityIn reads a SAML metadata document, the text an account's
// administrator uploaded: every key in it or none.
//
// Its keys are what a provider can prove. Its entity ID and its address are
// text anyone may write in a document of their own, and one certificate, which
// is public, can stand in it beside a stranger's. So a key left out would be a
// stranger's not seen, and whatever this does not read whole gives no key at
// all: a DOCTYPE, which could say what a name in the document stands for; more
// than one entity; a key given without its certificate, or with its numbers
// beside it; and a certificate with anything but its text in it, of which two
// readers may take different parts.
//
// No key is left out for where it stands, since AWS does not say from which of a
// document's keys it takes a signature, and none passes for one that signs
// people in: two documents may hold the same two keys in each other's place, the
// one a company's own, the other of whoever holds the second. A key in a place
// not known here is one not read.
//
// A key descriptor names one key. One that signs people in and holds a second,
// as its issuer's certificate beside its own, does not say which of them signs,
// and AWS does not say which it takes: the two in the other order would read the
// same, so neither is kept.
func identityIn(document string) (identity, error) {
	if len(document) > mostMetadata {
		return identity{}, errMetadata
	}
	m := metadataReader{tokens: xml.NewDecoder(strings.NewReader(document)), keys: map[[2]string]bool{}, hosts: map[string]bool{}}
	for {
		token, err := m.tokens.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return identity{}, errMetadata
		}
		if err := m.take(token); err != nil {
			return identity{}, err
		}
	}
	switch {
	case m.read.entityID == "":
		return identity{}, errMetadata
	case strings.Contains(m.read.entityID, "@"), strings.Contains(m.read.entityID, "%40"):
		return identity{}, errPerson
	}
	for held := range m.keys {
		switch place, key := held[0], held[1]; {
		case place == "":
			m.read.keys = append(m.read.keys, key)
		case !m.keys[[2]string{"", key}]:
			m.read.others = append(m.read.others, place+":"+key)
		}
	}
	if len(m.read.keys) == 0 {
		return identity{}, errNoKey
	}
	slices.Sort(m.read.keys)
	slices.Sort(m.read.others)
	if len(m.hosts) == 1 {
		for host := range m.hosts {
			m.read.host = host
		}
	}
	return m.read, nil
}

// metadataReader reads one document a token at a time, and holds the names of
// the elements it is in.
type metadataReader struct {
	tokens *xml.Decoder
	within []string
	read   identity
	// keys are the document's, each by its place, "" for one that signs people
	// in, and its fingerprint.
	keys  map[[2]string]bool
	hosts map[string]bool // "" among them is an address that names no host
	// signs and encrypts say what the half that signs people in names the key
	// being read for.
	signs, encrypts bool
	// signer is the key that descriptor names, "" until one is read.
	signer string
	// certificates is how many the key being read holds.
	certificates int
}

func (m *metadataReader) take(token xml.Token) error {
	switch token := token.(type) {
	case xml.Directive:
		return errMetadata
	case xml.StartElement:
		return m.open(token)
	case xml.EndElement:
		return m.close(token.Name.Local)
	case xml.CharData:
		if len(m.within) == 0 && len(strings.TrimSpace(string(token))) > 0 {
			return errMetadata
		}
	}
	return nil
}

func (m *metadataReader) open(element xml.StartElement) error {
	name := element.Name.Local
	root := len(m.within) == 0
	switch {
	case len(m.within) == mostNesting:
		return errMetadata
	// one document describes one entity, at its root
	case root != (name == "EntityDescriptor"), root && m.read.entityID != "":
		return errMetadata
	}
	// what a key may be given by; the certificate alone is read, and a name
	// beside it says nothing it does not
	if !root && m.within[len(m.within)-1] == "KeyInfo" && name != "X509Data" && name != "KeyName" {
		return errAnotherKey
	}
	m.within = append(m.within, name)
	switch name {
	case "EntityDescriptor":
		id, one := attribute(element, "entityID")
		if !one || id == "" || len(id) > mostEntityID {
			return errMetadata
		}
		m.read.entityID = id
	case "SingleSignOnService":
		address, _ := attribute(element, "Location")
		m.hosts[hostOf(address)] = true
	case "KeyDescriptor":
		if len(m.within) == 3 {
			use, one := attribute(element, "use")
			m.signs, m.encrypts = one && use == "signing" || !names(element, "use"), one && use == encryption
			m.signer = ""
		}
		m.certificates = 0
	case "KeyInfo":
		m.certificates = 0
	case "X509Certificate":
		return m.certificate()
	}
	return nil
}

func (m *metadataReader) close(name string) error {
	m.within = m.within[:len(m.within)-1]
	if (name == "KeyDescriptor" || name == "KeyInfo") && m.certificates == 0 {
		return errAnotherKey
	}
	return nil
}

// place is where the key being read stands, and whether it is a place a key is
// read in.
func (m *metadataReader) place() (string, bool) {
	if slices.Contains(m.within, "Signature") {
		return signature, true
	}
	if len(m.within) < 3 || m.within[2] != "KeyDescriptor" {
		return "", false
	}
	switch m.within[1] {
	case "IDPSSODescriptor":
		if m.encrypts {
			return encryption, true
		}
		return "", m.signs
	case "RoleDescriptor", "SPSSODescriptor", "AuthnAuthorityDescriptor", "AttributeAuthorityDescriptor", "PDPDescriptor":
		return descriptor, true
	}
	return "", false
}

// certificate reads the certificate just opened, to its end, and keeps the
// fingerprint of its public key: a certificate renewed over one key is that
// key still.
func (m *metadataReader) certificate() error {
	place, known := m.place()
	if !known {
		return errAnotherKey
	}
	var text []byte
	for {
		token, err := m.tokens.Token()
		if err != nil {
			return errMetadata
		}
		if _, ended := token.(xml.EndElement); ended {
			break
		}
		part, is := token.(xml.CharData)
		if !is {
			return errAnotherKey
		}
		text = append(text, part...)
	}
	m.within = m.within[:len(m.within)-1]
	der, err := base64.StdEncoding.Strict().DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		return errAnotherKey
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return errAnotherKey
	}
	sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	key := "sha256:" + hex.EncodeToString(sum[:])
	if place == "" {
		if m.signer != "" && m.signer != key {
			return errWhichKey
		}
		m.signer = key
	}
	m.keys[[2]string{place, key}] = true
	if len(m.keys) > mostKeys {
		return errManyKeys
	}
	m.certificates++
	return nil
}

// attribute is the element's own attribute of the name where it is written
// once, and whether it is. One behind a prefix is another attribute, or no
// attribute but the prefix's meaning.
func attribute(element xml.StartElement, name string) (string, bool) {
	value, n := "", 0
	for _, a := range element.Attr {
		if a.Name == (xml.Name{Local: name}) {
			value = a.Value
			n++
		}
	}
	if n != 1 {
		return "", false
	}
	return value, true
}

// names reports whether the element has an attribute of the name, behind a
// prefix or not.
func names(element xml.StartElement, name string) bool {
	return slices.ContainsFunc(element.Attr, func(a xml.Attr) bool { return a.Name.Local == name })
}

// hostOf is the host a web address sends a browser to, in lower case, or ""
// for an address that is not one, or that a person or another reader could take
// for another host's: with a name before the host, or a host in letters other
// than a host name's own.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || strings.Contains(address, `\`) {
		return ""
	}
	host := []byte(u.Hostname())
	for i, b := range host {
		host[i] = lower(b)
		if !isAlnum(b) && b != '.' && b != '-' {
			return ""
		}
	}
	if len(host) > 253 {
		return ""
	}
	return string(host)
}
