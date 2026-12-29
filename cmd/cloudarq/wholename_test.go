package main

import (
	"strings"
	"testing"
)

// wholeNames is what each dialect's document trusts through an issuer named
// name, held to github:acme's main branch, and whether its answer rules
// everyone outside out when that owner is declared.
var wholeNames = map[string]func(name string) string{
	"aws": func(name string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + name + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"` + name + `:sub":"repo:acme/app:ref:refs/heads/main"}}}]}`
	},
	"azure": func(name string) string {
		return `[{"name":"main","issuer":"` + name + `","subject":"repo:acme/app:ref:refs/heads/main","audiences":["api://AzureADTokenExchange"]}]`
	},
	"gcp": func(name string) string {
		return `[{"name":"projects/123456789012/locations/global/workloadIdentityPools/ci/providers/ci","state":"ACTIVE","attributeMapping":{"google.subject":"assertion.sub"},"attributeCondition":"assertion.sub == 'repo:acme/app:ref:refs/heads/main'","oidc":{"issuerUri":"` + name + `"}}]`
	},
}

// TestAPlatformsNameInAnothersIsNotRuledOut: a document that trusts GitHub's
// issuer, held to an owner declared, lets nobody outside in and passes every
// gate. One that trusts a name which only holds GitHub's, after another host
// or before two slashes, trusts whoever answers at the host the name begins
// with: that issuer may give any token the subject the document asks for, so
// anyone is not ruled out, and each of --fail-on anyone, platform and
// outsider fails, in every dialect.
func TestAPlatformsNameInAnothersIsNotRuledOut(t *testing.T) {
	const host = "token.actions.githubusercontent.com"
	for dialect, document := range wholeNames {
		for name, code := range map[string]int{
			host: 0, host + "/": 0, "https://" + host: 0, "https://" + host + "/": 0, "HTTPS://" + strings.ToUpper(host): 0, "http://" + host: 0,
			host + "//": 3, host + "///": 3, "https://" + host + "//": 3,
			"idp.example.com/x://" + host: 3, "https://idp.example.com/x://" + host: 3, "idp.example.com/x://" + host + "/": 3,
			"idp.example.com://" + host: 3, "idp.example.com?x://" + host: 3, "://" + host: 3,
			"ai://" + host: 3, "idp://" + host: 3, "localhost://" + host: 3, "https://ai://" + host: 3, "s3://" + host: 3, "FTP://" + host: 3,
			"https://https://" + host: 3, "http://https://" + host: 3, "//" + host: 3, "/x://" + host: 3,
			host + "?a=b": 3, host + "#f": 3, "me@" + host: 3, host + ":443": 3, host + "/a//b": 3,
		} {
			for _, ring := range []string{"anyone", "platform", "outsider"} {
				got := admitsGate(t, document(name), "--dialect", dialect, "--owner", "github:acme", "--fail-on", ring)
				if got.code != code || strings.Contains(got.stdout, "\nNothing outside your company can ") != (code == 0) {
					t.Errorf("%s, %s, --fail-on %s: exit %d, want %d:\n%s", dialect, name, ring, got.code, code, got.stdout)
				}
			}
		}
	}
}

// TestATenantsNameInAnothersIsNotTheTenant: a role that trusts a cluster's
// issuer is the user's where they declare the cluster, on the command line or
// in a file of owners, and one that trusts a name which only holds the
// issuer's is not, nor is the cluster's own role where the name declared only
// holds it.
func TestATenantsNameInAnothersIsNotTheTenant(t *testing.T) {
	const cluster = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
	for _, c := range []struct {
		provider, declared string
		code               int
	}{
		{cluster, "https://" + cluster, 0},
		{cluster + "/", "https://" + cluster, 0},
		{cluster, "https://" + cluster + "/", 0},
		{cluster + "//", "https://" + cluster, 3},
		{cluster, "https://" + cluster + "//", 3},
		{cluster + "//", "https://" + cluster + "//", 3},
		{"idp.example.com/x://" + cluster, "https://" + cluster, 3},
		{cluster, "https://idp.example.com/x://" + cluster, 3},
		{cluster, "https://https://" + cluster, 3},
		{"ai://" + cluster, "https://" + cluster, 3},
		{cluster, "https://ai://" + cluster, 3},
	} {
		policy := wholeNames["aws"](c.provider)
		for _, declared := range [][]string{{"--owner", "issuer:" + c.declared}, {"--owners", ownersFile(t, "issuer:"+c.declared+"\n")}} {
			if got := admitsGate(t, policy, append(declared, "--fail-on", "outsider")...); got.code != c.code {
				t.Errorf("a role trusting %s, %s declared by %s: exit %d, want %d:\n%s%s", c.provider, c.declared, declared[0], got.code, c.code, got.stdout, got.stderr)
			}
		}
	}
}
