package terraform

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAnIssuerIsItsHostWhateverItsPathHolds: a role, a Google Cloud provider
// and an Entra credential of a plan are each filed under the host their
// issuer begins with, the two last alike where what they admit is read and
// where it is not. A platform's name after a "://" in the path, or before two
// slashes, is no platform's.
func TestAnIssuerIsItsHostWhateverItsPathHolds(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	resources := map[string]func(name string) []byte{
		"a role": func(name string) []byte {
			policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + name + `"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`
			return planOf(created("aws_iam_role.a", "aws_iam_role", `{"assume_role_policy": `+quote(policy)+`}`, `{}`, `{}`))
		},
		"a provider": func(name string) []byte {
			return planOf(created("google_iam_workload_identity_pool_provider.p", "google_iam_workload_identity_pool_provider", `{"attribute_mapping": {"google.subject": "assertion.sub"}, "oidc": [{"issuer_uri": `+quote(name)+`, "allowed_audiences": ["x"]}]}`, `{}`, `{}`))
		},
		"a provider not read": func(name string) []byte {
			return planOf(created("google_iam_workload_identity_pool_provider.p", "google_iam_workload_identity_pool_provider", `{"disabled": "yes", "oidc": [{"issuer_uri": `+quote(name)+`}]}`, `{}`, `{}`))
		},
		"a credential": func(name string) []byte {
			return planOf(created("azuread_application_federated_identity_credential.c", "azuread_application_federated_identity_credential", `{"display_name": "c", "issuer": `+quote(name)+`, "subject": "s", "audiences": ["a"]}`, `{}`, `{}`))
		},
		"a credential not read": func(name string) []byte {
			return planOf(created("azuread_application_federated_identity_credential.c", "azuread_application_federated_identity_credential", `{"display_name": "c", "issuer": `+quote(name)+`, "audiences": ["a"]}`, `{"subject": true}`, `{}`))
		},
	}
	for name, want := range map[string]trust.IssuerRef{
		host:                                  github,
		host + "/":                            github,
		"https://" + host:                     github,
		"idp.example.com/x://" + host:         "https://idp.example.com/x://" + host,
		"https://idp.example.com/x://" + host: "https://idp.example.com/x://" + host,
		"idp.example.com://" + host:           "https://idp.example.com://" + host,
		"://" + host:                          "https://://" + host,
		"ai://" + host:                        "https://ai://" + host,
		"https://https://" + host:             "https://https://" + host,
		host + "//":                           "https://" + host + "//",
		"https://" + host + "///":             "https://" + host + "///",
		"//" + host:                           "",
	} {
		for kind, plan := range resources {
			gs := planGrants(t, plan(name))
			if len(gs) != 1 || gs[0].Issuer != want {
				t.Errorf("%s of %q: want one grant of %q:\n%s", kind, name, want, render(gs))
			}
		}
	}
}
