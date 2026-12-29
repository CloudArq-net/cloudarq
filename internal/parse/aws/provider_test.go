package aws

import (
	"strings"
	"testing"

	"pgregory.net/rapid"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestProviderNotToldReadsNoOtherCaveat: of the reasons a condition beside a
// token is not read, ProviderNotTold tells the one about whose provider the
// key names from every other, one whose key quotes the sentence among them.
func TestProviderNotToldReadsNoOtherCaveat(t *testing.T) {
	for name, c := range map[string]struct {
		condition string
		told      bool
	}{
		"a key with a slash":                 {`{"StringEquals": {"` + githubHost + `/:aud": "one"}}`, true},
		"an operator that is not read":       {`{"StringEqualsIgnoreCase": {"` + gh("aud") + `": "one"}, "StringNotEqualsIgnoreCase": {"` + gh("aud") + `": "one"}}`, false},
		"a key that names no claim":          {`{"StringEquals": {"` + gh("") + `": "one"}}`, false},
		"a letter outside ASCII":             {`{"StringEquals": {"` + gh(longS+"ub") + `": "one"}}`, false},
		"a fact about the request":           {`{"IpAddress": {"aws:SourceIp": "203.0.113.7"}}`, false},
		"an own key that quotes a sentence":  {`{"StringEquals": {"` + gh("x"+providerNotToldWords) + `": "one"}}`, false},
		"a service's key that quotes itself": {`{"StringEquals": {"aws:RequestTag/x` + providerNotToldWords + `": "one"}}`, false},
	} {
		caveats := oneGrant(t, github(c.condition)).Admits.Caveats()
		if len(caveats) == 0 {
			t.Errorf("%s: no caveat, so nothing here was examined", name)
		}
		for _, cv := range caveats {
			if ProviderNotTold(cv) != c.told {
				t.Errorf("%s: %+v; want it read as a provider not told: %v", name, cv, c.told)
			}
		}
	}
}

// TestMayBeOne: two issuers are surely two only where both are OIDC
// providers' and both named plainly, as plainName writes it apart from the
// code, or where one is no OIDC provider's, which NamedPlainly says of it;
// and the relation is the same both ways.
func TestMayBeOne(t *testing.T) {
	part := rapid.StringMatching(`[a-zA-Z0-9._~/:%@?#\x{a0} -]{0,6}`)
	drawn := rapid.Custom(func(t *rapid.T) string {
		return rapid.SampledFrom([]string{"idp.example.com", "idp.example.com/a", "gitlab.com", ""}).Draw(t, "name") + part.Draw(t, "more")
	})
	rapid.Check(t, func(t *rapid.T) {
		a, b := drawn.Draw(t, "one"), drawn.Draw(t, "other")
		plain := func(s string) bool { return plainName.MatchString(fold(s)) && !strings.HasSuffix(s, "/") }
		want := a == b || !plain(a) || !plain(b)
		one, other := trust.IssuerRef("https://"+a), trust.IssuerRef("https://"+b)
		if MayBeOne(one, other) != want || MayBeOne(other, one) != want {
			t.Fatalf("%q and %q: %v and %v, want %v", a, b, MayBeOne(one, other), MayBeOne(other, one), want)
		}
	})
	for _, other := range []trust.IssuerRef{"", AWSPrincipalIssuer, ServiceIssuerPrefix + "lambda.amazonaws.com", samlProvider} {
		if dotted := trust.IssuerRef("https://idp.example.com."); MayBeOne(dotted, other) || MayBeOne(other, dotted) || !MayBeOne(other, other) {
			t.Errorf("%q may be a provider's, or is not itself", other)
		}
		if !NamedPlainly(other) {
			t.Errorf("%q is no provider's, and is read as another name of one", other)
		}
	}
	if ProviderNotTold(eval.Caveat{}) {
		t.Error("an empty reason is read as a provider not told")
	}
}
