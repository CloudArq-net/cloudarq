package report

import (
	"strings"
	"testing"
)

// TestATokenIsNotAdmittedByAnIssuerThatOnlyHoldsItsName: a token is from a
// provider's issuer for certain where the two are one name, in any case of
// the host and with one slash at the end or none. Where one of them holds the
// other after another host, or ends in two slashes, the token is not said to
// be admitted, whichever of the two is written so.
func TestATokenIsNotAdmittedByAnIssuerThatOnlyHoldsItsName(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	explain := func(provider, iss string) Explanation {
		return explanationFor(t,
			[]byte(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/`+provider+`"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`),
			[]byte(`{"iss":"`+iss+`","aud":"sts.amazonaws.com","sub":"repo:acme/app:ref:refs/heads/main"}`))
	}
	for _, c := range []struct{ provider, iss string }{
		{host, "https://" + host}, {host + "/", "https://" + host}, {host, "https://" + host + "/"}, {host, "HTTPS://" + strings.ToUpper(host)}, {host, host},
		// two names that are the same are one issuer, plain or not
		{host + "//", "https://" + host + "//"}, {"idp.example.com/x://" + host, "https://idp.example.com/x://" + host}, {"idp.example.com/x://" + host, "idp.example.com/x://" + host},
	} {
		if e := explain(c.provider, c.iss); e.Result != admittedResult || results(e.Grants[0])["iss"] != satisfies {
			t.Errorf("a token of %q through %q: %q, %+v", c.iss, c.provider, e.Result, e.Grants[0].Claims)
		}
	}
	for _, name := range []string{host + "//", host + "///", "idp.example.com/x://" + host, "idp.example.com://" + host, "ai://" + host, "idp://" + host, "localhost://" + host, "ftp://" + host, "://" + host, "https://https://" + host} {
		written := name
		if !strings.Contains(name, "://") {
			written = "https://" + name
		}
		for _, c := range []struct{ provider, iss string }{{host, written}, {name, "https://" + host}, {host + "/", written}, {name, "https://" + host + "/"}} {
			if e := explain(c.provider, c.iss); e.Result == admittedResult || results(e.Grants[0])["iss"] == satisfies {
				t.Errorf("a token of %q is admitted through %q: %q, %+v", c.iss, c.provider, e.Result, e.Grants[0].Claims)
			}
		}
	}
}
