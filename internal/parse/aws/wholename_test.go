package aws

import (
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAProviderIsItsHostWhateverItsPathHolds: a provider is filed under the
// host its name begins with, since AWS names one by its URL without the
// scheme: "The value is not normalized: letter case and any trailing slash
// are kept exactly as they appear in the provider URL."
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html,
// read 2026-12-23). A platform's name after a "://" in the path, or before
// two slashes, is no platform's, and a subject pinned under the provider's
// own key is then a claim nobody surveyed, never the platform's.
func TestAProviderIsItsHostWhateverItsPathHolds(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	for name, want := range map[string]trust.IssuerRef{
		host:                             githubIssuer,
		host + "/":                       githubIssuer,
		"https://" + host:                githubIssuer,
		"HTTPS://" + host + "/":          githubIssuer,
		"http://" + host:                 githubIssuer,
		"idp.example.com/x://" + host:    "https://idp.example.com/x://" + host,
		"IDP.example.com/X://" + host:    "https://idp.example.com/X://" + host,
		"idp.example.com://" + host:      "https://idp.example.com://" + host,
		"idp.example.com/a//b":           "https://idp.example.com/a//b",
		"https://https://" + host:        "https://https://" + host,
		"://" + host:                     "https://://" + host,
		"ai://" + host:                   "https://ai://" + host,
		"IDP://" + host:                  "https://idp://" + host,
		"localhost://" + host:            "https://localhost://" + host,
		"ftp://" + host:                  "https://ftp://" + host,
		host + "//":                      "https://" + host + "//",
		host + "///":                     "https://" + host + "///",
		"oidc.circleci.com/org/ABC//":    "https://oidc.circleci.com/org/ABC//",
		"idp.example.com/x://\u00dc.net": "https://idp.example.com/x://\u00dc.net",
		"//" + host:                      "",
		"/x://" + host:                   "",
	} {
		if got, ok := ProviderIssuer(name); got != want || ok != (want != "") {
			t.Errorf("ProviderIssuer(%+q) = %+q, %v; want %+q", name, got, ok, want)
		}
		d, err := ParseTrustPolicy([]byte(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + name + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + name + `:sub":"repo:acme/app:ref:refs/heads/main"}}}}`))
		if err != nil {
			t.Fatal(err)
		}
		gs := d.Grants(role, LowercaseVocabulary(githubIssuer))
		if len(gs) != 1 || gs[0].Issuer != want {
			t.Fatalf("%+q: grants %+v, want one of %+q", name, gs, want)
		}
		if pinned := strings.Contains(gs[0].Admits.String(), "repo:acme/app"); pinned != (want == githubIssuer) || gs[0].Exact() != pinned {
			t.Errorf("%+q: admits %s, exact %v", name, gs[0].Admits, gs[0].Exact())
		}
	}
}

// A letter outside ASCII is of the host only where the provider's host is: a
// name after "://" in the path is no host's.
func TestALetterBeyondASCIIIsOfTheHostTheNameBeginsWith(t *testing.T) {
	for name, want := range map[string]bool{
		"to\u212aen.example.com":                     true,
		"https://to\u212aen.example.com/a":           true,
		"to\u212aen.example.com/x://a.b":             true,
		"to\u212aen.example.com://a.b":               true,
		"https://idp.example.com/x://to\u212aen.net": false,
		"idp.example.com/x://to\u212aen.net":         false,
		"idp.example.com/x://y://to\u212aen.net":     false,
		"idp.example.com/\u212a":                     false,
		"idp.example.com":                            false,
		"/\u212a":                                    false,
		"":                                           false,
	} {
		if got := foldsIntoASCII(name); got != want {
			t.Errorf("foldsIntoASCII(%+q) = %v, want %v", name, got, want)
		}
	}
}

// Two principals of one name differ in what stands before it, an account's
// number among it, and the note on the Deny says so and writes none of it.
func TestADenyOnAProviderOfTheSameNameSaysWhatDiffers(t *testing.T) {
	const allowed = "arn:aws:iam::111122223333:oidc-provider/idp.example.com"
	for _, denied := range []string{
		"arn:aws:iam::444455556666:oidc-provider/idp.example.com",
		"arn:aws-cn:iam::111122223333:oidc-provider/idp.example.com",
		"oidc-provider/idp.example.com",
	} {
		d := mustParse(t, `{"Version": "2012-10-17", "Statement": [
			{"Effect": "Allow", "Principal": {"Federated": "`+allowed+`"}, "Action": "sts:AssumeRoleWithWebIdentity"},
			{"Effect": "Deny", "Principal": {"Federated": "`+denied+`"}, "Action": "sts:AssumeRoleWithWebIdentity"}]}`)
		gs := d.Grants(role, vocabulary)
		if len(gs) != 2 || gs[1].Effect != trust.Deny {
			t.Fatalf("%s: grants %+v, want the Allow and then the Deny", denied, gs)
		}
		const said = `the Federated principal "oidc-provider/idp.example.com" is written otherwise than the one of that name which statement[0] allows, in what stands before the name, and no AWS page read says that it names that principal or holds it, so whether this Deny refuses it is not known`
		if a, ok := findAnomaly(gs[1], trust.Unmodelled, "Federated"); !ok || a.Message != said || gs[1].Exact() || !gs[1].Admits.IsEmpty() {
			t.Errorf("%s: %+v; want it not applied, and %q", denied, gs[1], said)
		}
	}
}
