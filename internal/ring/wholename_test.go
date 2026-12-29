package ring

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestADeclaredIssuerIsTheOneItNames: a tenant declared by its issuer's URL
// is the user's where the URL names that issuer: in any case of its host and
// with one slash at its end or none, and not with a second slash, nor after
// another host or another scheme. Such a declaration names an issuer of its
// own, and so does a grant's issuer that is written so.
func TestADeclaredIssuerIsTheOneItNames(t *testing.T) {
	const tenant = "oidc.eks.us-east-1.amazonaws.com/id/ABC"
	owner := func(issuer trust.IssuerRef) Owner {
		return Owner{Issuer: issuer, Namespace: NamespaceIssuer, Scope: ScopeTenant, Kind: KindID, Value: "ABC"}
	}
	for text, want := range map[string]string{
		"https://" + tenant:                               "https://" + tenant,
		"https://" + tenant + "/":                         "https://" + tenant,
		"HTTPS://OIDC.eks.us-east-1.amazonaws.com/id/ABC": "https://" + tenant,
		"https://" + tenant + "//":                        "https://" + tenant + "//",
		"https://" + tenant + "///":                       "https://" + tenant + "///",
		"https://idp.example.com/x://" + tenant:           "https://idp.example.com/x://" + tenant,
		"https://https://" + tenant:                       "https://https://" + tenant,
		"https://" + tenant + "?a=b":                      "https://" + tenant + "?a=b",
	} {
		d := declare(t, "issuer:"+text)[0]
		if d.String() != "issuer:"+want {
			t.Errorf("%s declares %s, want issuer:%s", text, d, want)
		}
		if names := d.Names(owner("https://"+tenant), Facts{}); names != (want == "https://"+tenant) {
			t.Errorf("%s names the owner of %s: %v", text, tenant, names)
		}
	}
	d := declare(t, "issuer:https://"+tenant)[0]
	for issuer, want := range map[trust.IssuerRef]bool{
		"https://" + tenant:             true,
		"https://" + tenant + "//":      false,
		"idp.example.com/x://" + tenant: false,
		"https://https://" + tenant:     false,
	} {
		if got := d.Names(owner(issuer), Facts{}); got != want {
			t.Errorf("the declared tenant names the owner of %s: %v, want %v", issuer, got, want)
		}
	}
	for _, text := range []string{"https:////" + tenant, "https:///x://" + tenant, "idp.example.com/x://" + tenant, "//" + tenant} {
		if got := ReadDeclarations("issuer:" + text); len(got.Refused) != 1 || got.Refused[0].Reason != NotAnIssuerURL {
			t.Errorf("%s: read as %v, refused %v", text, got.Owners, got.Refused)
		}
	}
}
