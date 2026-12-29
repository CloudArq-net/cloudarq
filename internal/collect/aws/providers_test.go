package aws

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

// providersXML is ListSAMLProviders' answer, each provider by its name.
func providersXML(names ...string) (int, string) {
	var list strings.Builder
	for _, name := range names {
		list.WriteString(`<member><Arn>` + providerARN(name) + `</Arn><ValidUntil>2032-05-09T16:27:11Z</ValidUntil><CreateDate>2024-05-09T16:27:03Z</CreateDate></member>`)
	}
	return 200, `<ListSAMLProvidersResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><ListSAMLProvidersResult><SAMLProviderList>` +
		list.String() + `</SAMLProviderList></ListSAMLProvidersResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></ListSAMLProvidersResponse>`
}

func providerARN(name string) string { return "arn:aws:iam::" + account + ":saml-provider/" + name }

// providerXML is GetSAMLProvider's answer holding metadata as its document.
func providerXML(metadata string) (int, string) {
	return 200, `<GetSAMLProviderResponse xmlns="https://iam.amazonaws.com/doc/2010-05-08/"><GetSAMLProviderResult>` +
		`<SAMLProviderUUID>AGPAEXAMPLE</SAMLProviderUUID><SAMLMetadataDocument>` + html.EscapeString(metadata) + `</SAMLMetadataDocument>` +
		`<CreateDate>2024-05-09T16:27:03Z</CreateDate></GetSAMLProviderResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetSAMLProviderResponse>`
}

// signer is a key pair a sign-in provider signs with.
type signer struct {
	t   *testing.T
	key *ecdsa.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{t, key}
}

// certificate is a certificate over the key, as metadata holds one: each is
// another certificate, made anew.
func (s signer) certificate() string {
	s.t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		s.t.Fatal(err)
	}
	made := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "acme"}, NotBefore: stamp, NotAfter: stamp.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, made, made, s.key.Public(), s.key)
	if err != nil {
		s.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// fingerprint is what the bundle says of the key: of its public half alone.
func (s signer) fingerprint() string {
	s.t.Helper()
	der, err := x509.MarshalPKIXPublicKey(s.key.Public())
	if err != nil {
		s.t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

const oktaEntity = "http://www.okta.com/exk1fcia6d6EMsf331d8"

func keyDescriptor(use string, certificates ...string) string {
	if use != "" {
		use = ` use="` + use + `"`
	}
	held := ""
	for _, certificate := range certificates {
		held += `<ds:X509Certificate>` + certificate + `</ds:X509Certificate>`
	}
	return `<md:KeyDescriptor` + use + `><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>` + held + `</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`
}

const signOn = `<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://acme.okta.com/app/amazon_aws/exk1/sso/saml"/>` +
	`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://ACME.okta.com:443/app/amazon_aws/exk1/sso/saml"/>`

// theirContact is what a metadata document may hold of a person.
const theirContact = `<md:ContactPerson contactType="technical"><md:GivenName>Dana</md:GivenName><md:EmailAddress>mailto:dana@acme.example</md:EmailAddress></md:ContactPerson>`

// metadata is a provider's document: the entity, with what its half for
// signing people in holds.
func metadata(inside string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + oktaEntity + `">` +
		`<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` + inside +
		`</md:IDPSSODescriptor>` + theirContact + `</md:EntityDescriptor>`
}

// asWritten is the bundle as its file holds it.
func asWritten(t *testing.T, bundle Bundle) map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := bundle.Encode(&out); err != nil {
		t.Fatal(err)
	}
	for _, person := range []string{"Dana", "dana@", "ContactPerson"} {
		if strings.Contains(out.String(), person) {
			t.Fatalf("the bundle holds %+q of a provider's contact person", person)
		}
	}
	var read map[string]any
	if err := json.Unmarshal(out.Bytes(), &read); err != nil {
		t.Fatal(err)
	}
	return read
}

// providersOf reads an account whose providers' documents are given by name,
// in the order listed.
func providersOf(t *testing.T, listed []string, document map[string]string) []any {
	t.Helper()
	s := standing(t)
	s.providers = func() (int, string) { return providersXML(listed...) }
	s.provider = func(arn string) (int, string) {
		return providerXML(document[strings.TrimPrefix(arn, providerARN(""))])
	}
	bundle := collected(t, s)
	if bundle.Partial() {
		t.Fatalf("refused %+v, limits %+v", bundle.Refused, bundle.Limits)
	}
	read, _ := asWritten(t, bundle)["saml_providers"].([]any)
	if len(read) != len(listed) {
		t.Fatalf("%d providers listed, and the bundle holds %v", len(listed), read)
	}
	return read
}

// wants is a provider whose keys were read, as the bundle writes it.
func wants(name, host string, signers ...signer) map[string]any {
	var keys []string
	for _, s := range signers {
		keys = append(keys, s.fingerprint())
	}
	slices.Sort(keys)
	want := map[string]any{"Arn": providerARN(name), "entity_id": oktaEntity, "keys": anys(keys)}
	if host != "" {
		want["sign_in_host"] = host
	}
	return want
}

func anys(texts []string) []any {
	all := make([]any, len(texts))
	for i, text := range texts {
		all[i] = text
	}
	return all
}

func same(t *testing.T, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if !bytes.Equal(g, w) {
		t.Fatalf("\n got %s\nwant %s", g, w)
	}
}

func TestAProviderIsKeptByTheKeysItSignsWithAndNothingOfItsPeople(t *testing.T) {
	okta := newSigner(t)
	read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": metadata(keyDescriptor("signing", okta.certificate()) + signOn)})
	same(t, read, []any{wants("Okta", "acme.okta.com", okta)})
}

func TestACertificateRenewedOverOneKeyIsTheSameKey(t *testing.T) {
	okta := newSigner(t)
	documents := map[string]string{}
	for _, name := range []string{"Before", "After"} {
		documents[name] = metadata(keyDescriptor("signing", okta.certificate()))
	}
	if documents["Before"] == documents["After"] {
		t.Fatal("the two certificates are one")
	}
	read := providersOf(t, []string{"Before", "After"}, documents)
	same(t, read, []any{wants("Before", "", okta), wants("After", "", okta)})
}

// elsewhere is a document whose keys stand in every place one may: the entity's
// own signature, its half for signing people in, and its halves as a service.
func elsewhere(signature, signingIn, service string) string {
	document := strings.Replace(metadata(signingIn), theirContact, `<md:SPSSODescriptor>`+service+`</md:SPSSODescriptor><md:RoleDescriptor>`+service+`</md:RoleDescriptor>`+
		`<md:AttributeAuthorityDescriptor>`+service+`</md:AttributeAuthorityDescriptor><md:PDPDescriptor>`+service+`</md:PDPDescriptor>`, 1)
	return strings.Replace(document, `<md:IDPSSODescriptor`, `<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:KeyInfo><ds:KeyName>federation</ds:KeyName><ds:X509Data><ds:X509SubjectName>CN=f</ds:X509SubjectName><ds:X509Certificate>`+signature+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature><md:IDPSSODescriptor`, 1)
}

func TestAKeyThatSignsPeopleInIsToldFromOneThatStandsElsewhere(t *testing.T) {
	old, renewed, encrypting, service, federation, issuer := newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t), newSigner(t)
	document := elsewhere(federation.certificate()+"</ds:X509Certificate><ds:X509Certificate>"+issuer.certificate(),
		keyDescriptor("signing", old.certificate())+keyDescriptor("", renewed.certificate(), renewed.certificate())+keyDescriptor("encryption", encrypting.certificate()),
		keyDescriptor("signing", service.certificate())+keyDescriptor("encryption", encrypting.certificate(), old.certificate()))
	read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": document})
	want := wants("Okta", "", old, renewed)
	want["other_keys"] = others("descriptor:"+encrypting.fingerprint(), "descriptor:"+service.fingerprint(), "encryption:"+encrypting.fingerprint(), "signature:"+federation.fingerprint(), "signature:"+issuer.fingerprint())
	same(t, read, []any{want})
}

func TestAKeyIsForWhatItsOwnDescriptorSaysAndNoneInsideIt(t *testing.T) {
	okta := newSigner(t)
	document := metadata(strings.Replace(keyDescriptor("signing", okta.certificate()), "<ds:KeyInfo", keyDescriptor("encryption", okta.certificate())+"<ds:KeyInfo", 1))
	same(t, providersOf(t, []string{"Okta"}, map[string]string{"Okta": document}), []any{wants("Okta", "", okta)})
}

func others(keys ...string) []any {
	slices.Sort(keys)
	return anys(keys)
}

// A federation's operator signs the documents of its members. One holding a
// member's key as the signer and the operator's on the document, and one the
// other way round, are not one provider: whoever holds the operator's key signs
// people in by the second alone.
func TestTwoDocumentsOfTheSameKeysInOtherPlacesAreNotOne(t *testing.T) {
	member, operator := newSigner(t), newSigner(t)
	read := providersOf(t, []string{"Hers", "Theirs"}, map[string]string{
		"Hers":   elsewhere(operator.certificate(), keyDescriptor("signing", member.certificate()), ""),
		"Theirs": elsewhere(member.certificate(), keyDescriptor("signing", operator.certificate()), ""),
	})
	hers, theirs := wants("Hers", "", member), wants("Theirs", "", operator)
	hers["other_keys"], theirs["other_keys"] = others("signature:"+operator.fingerprint()), others("signature:"+member.fingerprint())
	same(t, read, []any{hers, theirs})
}

func TestACertificateIsReadHoweverItsTextIsBroken(t *testing.T) {
	okta := newSigner(t)
	text := okta.certificate()
	broken := "\r\n\t " + text[:64] + "\r\n" + text[64:128] + "&#10;" + `<![CDATA[` + text[128:] + `]]>` + "\n"
	read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": metadata(keyDescriptor("signing", broken))})
	same(t, read, []any{wants("Okta", "", okta)})
}

func TestWherePeopleSignInIsOneHostOrNone(t *testing.T) {
	okta := newSigner(t)
	for name, c := range map[string]struct{ inside, host string }{
		"one host":                   {signOn, "acme.okta.com"},
		"none":                       {"", ""},
		"two hosts":                  {signOn + `<md:SingleSignOnService Location="https://login.example.net/"/>`, ""},
		"another kind of end":        {signOn + `<md:SingleLogoutService Location="https://login.example.net/"/>`, "acme.okta.com"},
		"a host behind a name":       {`<md:SingleSignOnService Location="https://acme.okta.com@login.example.net/"/>`, ""},
		"a backslash":                {`<md:SingleSignOnService Location="https://login.example.net\@acme.okta.com/"/>`, ""},
		"no scheme":                  {`<md:SingleSignOnService Location="acme.okta.com"/>`, ""},
		"another scheme":             {`<md:SingleSignOnService Location="javascript://acme.okta.com/"/>`, ""},
		"letters that look like it":  {`<md:SingleSignOnService Location="https://&#x430;cme.okta.com/"/>`, ""},
		"a letter that folds to one": {`<md:SingleSignOnService Location="https://acme.o&#x212A;ta.com/"/>`, ""},
		"no address":                 {signOn + `<md:SingleSignOnService/>`, ""},
		"an address written twice":   {`<md:SingleSignOnService Location="https://login.example.net/" Location="https://acme.okta.com/"/>`, ""},
		"a prefix named as one":      {`<md:SingleSignOnService Location="https://login.example.net/sso" xmlns:Location="https://acme.okta.com/"/>`, "login.example.net"},
		"another's attribute":        {`<md:SingleSignOnService xmlns:x="u" x:Location="https://acme.okta.com/"/>`, ""},
		"the longest host":           {`<md:SingleSignOnService Location="https://` + strings.Repeat("a", 253) + `/"/>`, strings.Repeat("a", 253)},
		"a longer one":               {`<md:SingleSignOnService Location="https://` + strings.Repeat("a", 254) + `/"/>`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": metadata(keyDescriptor("signing", okta.certificate()) + c.inside)})
			same(t, read, []any{wants("Okta", c.host, okta)})
		})
	}
}

// A document read in part could leave out the one key that is a stranger's,
// so nothing of it is kept, and the keys it does hold least of all.
func TestADocumentNotReadWholeKeepsNoKey(t *testing.T) {
	okta := newSigner(t)
	good := keyDescriptor("signing", okta.certificate())
	certificate := okta.certificate()
	// loose is a certificate whose text has a bit its bytes don't: one reader
	// takes it, another does not
	loose := certificate
	for !strings.HasSuffix(loose, "=") {
		loose = okta.certificate()
	}
	end := strings.TrimRight(loose, "=")
	loose = end[:len(end)-1] + string(end[len(end)-1]+1) + loose[len(end):]
	many := ""
	for range 33 {
		many += keyDescriptor("signing", newSigner(t).certificate())
	}
	keyInfo := func(inside string) string {
		return good + `<md:KeyDescriptor><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">` + inside + `</ds:KeyInfo></md:KeyDescriptor>`
	}
	const (
		unreadable = "its metadata could not be read whole"
		noKey      = "its metadata names no key for signing people in"
		either     = "its metadata names more than one key as the one that signs people in, and not which"
		another    = "its metadata holds a key this collector does not read"
		tooMany    = "its metadata holds more than 32 keys"
		person     = "its entity ID holds an @, or a %40, which stands for one, as a person's address does, so nothing of its metadata is kept"
	)
	for name, c := range map[string]struct{ document, why string }{
		"not XML":                      {"{}", unreadable},
		"cut off":                      {metadata(good)[:len(metadata(good))-9], unreadable},
		"a DOCTYPE":                    {strings.Replace(metadata(good), `<md:EntityDescriptor`, `<!DOCTYPE x [<!ENTITY k "v">]><md:EntityDescriptor`, 1), unreadable},
		"an entity of its own":         {metadata(good + `&k;`), unreadable},
		"another encoding":             {strings.Replace(metadata(good), "UTF-8", "ISO-8859-1", 1), unreadable},
		"two roots":                    {metadata(good) + `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"/>`, unreadable},
		"text after the root":          {metadata(good) + "x", unreadable},
		"several entities":             {`<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` + strings.TrimPrefix(metadata(good), `<?xml version="1.0" encoding="UTF-8"?>`) + `</md:EntitiesDescriptor>`, unreadable},
		"an entity in an entity":       {metadata(good + `<md:EntityDescriptor entityID="x"/>`), unreadable},
		"no entity ID":                 {strings.Replace(metadata(good), "entityID", "name", 1), unreadable},
		"an empty entity ID":           {strings.Replace(metadata(good), oktaEntity, "", 1), unreadable},
		"two entity IDs":               {strings.Replace(metadata(good), "entityID", `entityID="x" entityID`, 1), unreadable},
		"a long entity ID":             {strings.Replace(metadata(good), oktaEntity, strings.Repeat("e", 1025), 1), unreadable},
		"a name of two colons":         {metadata(good + `<md:x:KeyDescriptor/>`), unreadable},
		"nested without end":           {metadata(good + strings.Repeat("<md:x>", 70) + strings.Repeat("</md:x>", 70)), unreadable},
		"longer than IAM takes":        {metadata(good) + strings.Repeat(" ", 10_000_001-len(metadata(good))), unreadable},
		"an address of a person":       {strings.Replace(metadata(good), oktaEntity, "mailto:dana@acme.example", 1), person},
		"a person's address in a link": {strings.Replace(metadata(good), oktaEntity, "https://acme.example/dana%40acme.example", 1), person},
		"an entity ID of a prefix":     {strings.Replace(metadata(good), "entityID", "xmlns:entityID", 1), unreadable},
		"no key":                       {metadata(signOn), noKey},
		"no key that signs people in":  {elsewhere(certificate, keyDescriptor("encryption", certificate), good), noKey},
		"its issuer's beside its own":  {metadata(keyDescriptor("signing", certificate, newSigner(t).certificate())), either},
		"the two in the other order":   {metadata(keyDescriptor("", newSigner(t).certificate(), certificate)), either},
		"one in each of two parts":     {metadata(strings.Replace(good, `</ds:KeyInfo>`, `<ds:X509Data><ds:X509Certificate>`+newSigner(t).certificate()+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo>`, 1)), either},
		"one in each of two infos":     {metadata(strings.Replace(good, `</md:KeyDescriptor>`, `<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>`+newSigner(t).certificate()+`</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`, 1)), either},
		"another's descriptor in it":   {metadata(strings.Replace(good, "<ds:KeyInfo", keyDescriptor("encryption", newSigner(t).certificate())+"<ds:KeyInfo", 1)), either},
		"a key for another use":        {metadata(good + keyDescriptor("Signing", certificate)), another},
		"a use of another's name":      {metadata(good + strings.Replace(keyDescriptor("signing", certificate), "use=", "md:use=", 1)), another},
		"a use written twice":          {metadata(good + strings.Replace(keyDescriptor("signing", certificate), "use=", `use="signing" use=`, 1)), another},
		"a key in no known place":      {metadata(good + `<md:Extensions>` + good + `</md:Extensions>`), another},
		"a key beside the halves":      {strings.Replace(metadata(good), `</md:EntityDescriptor>`, `<md:Extensions>`+good+`</md:Extensions></md:EntityDescriptor>`, 1), another},
		"a key a level too deep":       {metadata(good + `<x>` + good + `</x>`), another},
		"a certificate on its own":     {metadata(good + `<x>` + certificate + `</x><ds:X509Certificate>` + certificate + `</ds:X509Certificate>`), another},
		"a key's place left empty":     {metadata(good + `<x><ds:KeyInfo/></x>`), another},
		"not base64 to its last bit":   {metadata(good + keyDescriptor("signing", loose)), another},
		"a key by its name":            {metadata(keyInfo(`<ds:KeyName>k</ds:KeyName>`)), another},
		"a key with no certificate":    {metadata(keyInfo(`<ds:KeyValue><ds:RSAKeyValue><ds:Modulus>AQAB</ds:Modulus><ds:Exponent>AQAB</ds:Exponent></ds:RSAKeyValue></ds:KeyValue>`)), another},
		"a key beside its certificate": {metadata(keyInfo(`<ds:X509Data><ds:X509Certificate>` + certificate + `</ds:X509Certificate></ds:X509Data><ds:KeyValue/>`)), another},
		"a key kept elsewhere":         {metadata(keyInfo(`<ds:RetrievalMethod URI="https://x.example"/>`)), another},
		"a descriptor with nothing":    {metadata(good + `<md:KeyDescriptor/>`), another},
		"a certificate's name alone":   {metadata(keyInfo(`<ds:X509Data><ds:X509SubjectName>CN=x</ds:X509SubjectName></ds:X509Data>`)), another},
		"an empty certificate":         {metadata(good + keyDescriptor("signing", "")), another},
		"not base64":                   {metadata(good + keyDescriptor("signing", "-----BEGIN CERTIFICATE-----"+certificate)), another},
		"not a certificate":            {metadata(good + keyDescriptor("signing", "aGVsbG8=")), another},
		"a comment in one":             {metadata(good + keyDescriptor("signing", certificate[:40]+"<!-- -->"+certificate[40:])), another},
		"an element in one":            {metadata(good + keyDescriptor("signing", certificate+"<ds:x/>")), another},
		"more than are read":           {metadata(many), tooMany},
	} {
		t.Run(name, func(t *testing.T) {
			read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": c.document})
			same(t, read, []any{map[string]any{"Arn": providerARN("Okta"), "keys_not_read": c.why}})
		})
	}
}

func TestThirtyTwoKeysAreRead(t *testing.T) {
	var signers []signer
	inside := ""
	for range 32 {
		s := newSigner(t)
		signers = append(signers, s)
		inside += keyDescriptor("signing", s.certificate(), s.certificate())
	}
	read := providersOf(t, []string{"Okta"}, map[string]string{"Okta": metadata(inside)})
	same(t, read, []any{wants("Okta", "", signers...)})
}

func TestAnAnswerWithNoListIsALineAndNeverAnAccountWithNone(t *testing.T) {
	s := standing(t)
	s.providers = func() (int, string) { return 200, "" }
	bundle := collected(t, s)
	if want := []Refused{{Call: "iam:ListSAMLProviders", Code: unanswered, Message: "AWS answered without a list of providers"}}; !slices.Equal(bundle.Refused, want) || bundle.SAMLProviders != nil {
		t.Fatalf("refused %+v, providers %v", bundle.Refused, bundle.SAMLProviders)
	}
}

// An answer that does not decode is quoted by the SDK in its error, and a
// provider's document names its contact people.
func TestAnAnswerThatDoesNotDecodeIsNotQuoted(t *testing.T) {
	s := standing(t)
	s.providers = func() (int, string) { return providersXML("Okta") }
	s.provider = func(string) (int, string) {
		status, body := providerXML("HERE")
		return status, strings.Replace(body, "HERE", theirContact+"<", 1)
	}
	bundle := collected(t, s)
	if want := []Refused{{Call: "iam:GetSAMLProvider", Code: unanswered, Message: "AWS's answer could not be read"}}; !slices.Equal(bundle.Refused, want) {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	same(t, asWritten(t, bundle)["saml_providers"], []any{map[string]any{"Arn": providerARN("Okta"), "keys_not_read": "iam:GetSAMLProvider was not answered"}})
}

func TestAListOfProvidersRefusedIsALineAndNeverAnAccountWithNone(t *testing.T) {
	s := standing(t)
	s.providers = func() (int, string) {
		return 403, refusedXML("AccessDenied", "User: reader is not authorized to perform: iam:ListSAMLProviders")
	}
	bundle := collected(t, s)
	if want := []Refused{{Call: "iam:ListSAMLProviders", Code: "AccessDenied", Message: "User: reader is not authorized to perform: iam:ListSAMLProviders"}}; !slices.Equal(bundle.Refused, want) {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	if held, is := asWritten(t, bundle)["saml_providers"]; is {
		t.Fatalf("the bundle says %v of providers nobody read", held)
	}
	if bundle.Roles() != 1 {
		t.Fatalf("%d roles", bundle.Roles())
	}
	none, is := asWritten(t, collected(t, standing(t)))["saml_providers"].([]any)
	if !is || len(none) != 0 {
		t.Fatalf("an account with no provider writes %v, not an empty list", none)
	}
}

func TestOneProviderRefusedIsThatOneAlone(t *testing.T) {
	okta := newSigner(t)
	s := standing(t)
	s.providers = func() (int, string) { return providersXML("Okta", "Refused", "Gone", "Entra") }
	s.provider = func(arn string) (int, string) {
		switch arn {
		case providerARN("Refused"):
			return 403, refusedXML("AccessDenied", "User: arn:aws:iam::"+account+":user/dana is not authorized to perform: iam:GetSAMLProvider")
		case providerARN("Gone"):
			return 404, refusedXML("NoSuchEntity", "Manifest not found for arn "+arn)
		}
		return providerXML(metadata(keyDescriptor("signing", okta.certificate())))
	}
	bundle := collected(t, s)
	if want := []Refused{{Call: "iam:GetSAMLProvider", Code: "AccessDenied", Message: "User: arn:aws:iam::" + account + ":user/(removed) is not authorized to perform: iam:GetSAMLProvider"}}; !slices.Equal(bundle.Refused, want) {
		t.Fatalf("refused %+v", bundle.Refused)
	}
	same(t, asWritten(t, bundle)["saml_providers"], []any{
		wants("Okta", "", okta),
		map[string]any{"Arn": providerARN("Refused"), "keys_not_read": "AWS refused iam:GetSAMLProvider with the code AccessDenied"},
		map[string]any{"Arn": providerARN("Gone"), "keys_not_read": "IAM no longer held this provider when iam:GetSAMLProvider was asked of it"},
		wants("Entra", "", okta),
	})
}

func TestTenRefusalsInARowEndTheAskingAndEachProviderSaysSo(t *testing.T) {
	s := standing(t)
	var names []string
	for i := range 13 {
		names = append(names, fmt.Sprintf("p%02d", i))
	}
	s.providers = func() (int, string) { return providersXML(names...) }
	s.provider = func(string) (int, string) { return 400, refusedXML("Throttling", "Rate exceeded") }
	bundle := collected(t, s)
	asked := 0
	for _, action := range s.actions() {
		if action == "GetSAMLProvider" {
			asked++
		}
	}
	read, _ := asWritten(t, bundle)["saml_providers"].([]any)
	if asked != 10 || len(bundle.Refused) != 10 || len(read) != 13 {
		t.Fatalf("%d asked, %d refused, %d providers", asked, len(bundle.Refused), len(read))
	}
	for i, provider := range read {
		want := "AWS refused iam:GetSAMLProvider with the code Throttling"
		if i >= 10 {
			want = "iam:GetSAMLProvider failed for 10 providers in a row before this one, so it was not asked of this provider"
		}
		same(t, provider, map[string]any{"Arn": providerARN(names[i]), "keys_not_read": want})
	}
}

// Nothing was seen of a provider AWS answers without the document of.
func TestAnAnswerWithoutADocumentIsNoneOfTheProvider(t *testing.T) {
	s := standing(t)
	s.providers = func() (int, string) { return providersXML("Okta") }
	s.provider = func(string) (int, string) { return providerXML("") }
	bundle := collected(t, s)
	same(t, asWritten(t, bundle)["saml_providers"], []any{map[string]any{"Arn": providerARN("Okta"), "keys_not_read": "iam:GetSAMLProvider was not answered"}})
	if want := (Refused{Call: "iam:GetSAMLProvider", Code: unanswered, Message: "AWS answered without this provider's document"}); len(bundle.Refused) != 1 || bundle.Refused[0] != want {
		t.Fatalf("refused %+v, want %+v", bundle.Refused, want)
	}
}

// Nine refusals, an answer and nine more are never ten in a row.
func TestAnAnswerBetweenRefusalsKeepsTheProvidersAsked(t *testing.T) {
	okta := newSigner(t)
	s := standing(t)
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("p%02d", i))
	}
	s.providers = func() (int, string) { return providersXML(names...) }
	s.provider = func(arn string) (int, string) {
		if arn == providerARN("p09") || arn == providerARN("p19") {
			return providerXML(metadata(keyDescriptor("signing", okta.certificate())))
		}
		return 403, refusedXML("AccessDenied", "not authorized")
	}
	read, _ := asWritten(t, collected(t, s))["saml_providers"].([]any)
	if len(read) != 20 {
		t.Fatalf("%d providers", len(read))
	}
	same(t, read[19], wants("p19", "", okta))
}

func TestARunThatEndsAmidTheProvidersSaysWhichWereNotAsked(t *testing.T) {
	okta := newSigner(t)
	s := standing(t)
	ctx, end := context.WithCancel(context.Background())
	defer end()
	s.providers = func() (int, string) { return providersXML("Okta", "Entra", "Ping") }
	s.provider = func(arn string) (int, string) {
		if arn == providerARN("Entra") {
			end()
		}
		return providerXML(metadata(keyDescriptor("signing", okta.certificate())))
	}
	bundle, err := reader(s, nil).Collect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	read, _ := asWritten(t, bundle)["saml_providers"].([]any)
	if len(read) != 3 || len(bundle.Refused) != 1 || bundle.Refused[0].Code != unanswered {
		t.Fatalf("%v, refused %+v", read, bundle.Refused)
	}
	same(t, read[0], wants("Okta", "", okta))
	same(t, read[1], map[string]any{"Arn": providerARN("Entra"), "keys_not_read": "iam:GetSAMLProvider was not answered"})
	same(t, read[2], map[string]any{"Arn": providerARN("Ping"), "keys_not_read": "the run ended before iam:GetSAMLProvider was asked of this provider"})
}

func TestEachCallForAProviderIsNamedBeforeItIsMadeAndAfterTheRoles(t *testing.T) {
	okta := newSigner(t)
	s := standing(t)
	s.providers = func() (int, string) { return providersXML("Okta", "Entra") }
	s.provider = func(string) (int, string) {
		return providerXML(metadata(keyDescriptor("signing", okta.certificate())))
	}
	var explained bytes.Buffer
	if _, err := reader(s, &explained).Collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"GetCallerIdentity", "ListAccountAliases", "DescribeOrganization", "ListRoles", "ListSAMLProviders", "GetSAMLProvider", "GetSAMLProvider"}; !slices.Equal(s.actions(), want) {
		t.Fatalf("asked %v", s.actions())
	}
	want := "cloudarq-collect: calling iam:ListSAMLProviders: the account's SAML sign-in providers\n" +
		"cloudarq-collect: calling iam:GetSAMLProvider: the keys provider 1 of 2 signs with\n" +
		"cloudarq-collect: calling iam:GetSAMLProvider: the keys provider 2 of 2 signs with\n"
	if !strings.HasSuffix(explained.String(), want) {
		t.Fatalf("explained:\n%s", explained.String())
	}
}
