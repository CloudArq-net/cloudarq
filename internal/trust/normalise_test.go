package trust

import "testing"

func TestClaimKeepsTheIssuersSpelling(t *testing.T) {
	for _, name := range []string{
		"sub", "aud", "repository_id", "repository_owner_id", "job_workflow_ref",
		"spaceId", "callerType", // Spacelift issues camelCase claims
		"oidc.circleci.com/project-id",
		"http://schemas.microsoft.com/identity/claims/tenantid",
	} {
		got, ok := Claim(name)
		if !ok || string(got) != name {
			t.Errorf("Claim(%q) = (%q, %v), want the name itself", name, got, ok)
		}
	}
	// A key that differs in case names a claim no token carries.
	a, _ := Claim("spaceId")
	b, _ := Claim("spaceid")
	if a == b {
		t.Errorf("Claim folded case: %q == %q", a, b)
	}
}

func TestClaimRefusesWhatIsNotAName(t *testing.T) {
	for _, name := range []string{"", " ", "sub ", " sub", "repository id", "a\tb", "a\nb"} {
		if got, ok := Claim(name); ok {
			t.Errorf("Claim(%q) = (%q, true), want refused", name, got)
		}
	}
}

func TestNormaliseIssuer(t *testing.T) {
	cases := []struct {
		raw  string
		want IssuerRef
		ok   bool
	}{
		{"https://token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com", true},
		{"https://token.actions.githubusercontent.com/", "https://token.actions.githubusercontent.com", true},
		{"token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com", true},
		{"HTTPS://Token.Actions.GitHubUserContent.com/", "https://token.actions.githubusercontent.com", true},
		{"http://gitlab.example.com:8443/", "https://gitlab.example.com:8443", true},
		// A letter outside ASCII keeps its case: no vendor documents a folding
		// for one, and the toolchain's tables would choose one per compiler.
		{"https://\u00dcnicode.example/Org", "https://\u00dcnicode.example/Org", true},
		{"HTTPS://TO\u212aEN.Example", "https://to\u212aen.example", true},
		// A path is part of the issuer's identity and keeps its case.
		{"https://oidc.circleci.com/org/2C3F7A0E/", "https://oidc.circleci.com/org/2C3F7A0E", true},
		{"https://app.harness.io/ng/api/oidc/account/AbC123", "https://app.harness.io/ng/api/oidc/account/AbC123", true},
		// No host, no issuer.
		{"", "", false},
		{"/", "", false},
		{"https://", "", false},
		{"https:///org/x", "", false},
		{"//token.actions.githubusercontent.com", "", false},
		{"https:////token.actions.githubusercontent.com", "", false},
		// A scheme is http or https at the very start, taken off once.
		{"http://token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com", true},
		{"HtTp://token.actions.githubusercontent.com", "https://token.actions.githubusercontent.com", true},
		{"https://https://token.actions.githubusercontent.com", "https://https://token.actions.githubusercontent.com", true},
		{"HTTP://HTTPS://Token.Actions.GitHubUserContent.com", "https://https://Token.Actions.GitHubUserContent.com", true},
		// Anywhere else "://" is a part of the name, and the host is first.
		{"IDP.example.com/X://token.actions.githubusercontent.com", "https://idp.example.com/X://token.actions.githubusercontent.com", true},
		{"idp.example.com/://token.actions.githubusercontent.com", "https://idp.example.com/://token.actions.githubusercontent.com", true},
		{"/x://token.actions.githubusercontent.com", "", false},
		{"idp.example.com://token.actions.githubusercontent.com", "https://idp.example.com://token.actions.githubusercontent.com", true},
		{"a+b://token.actions.githubusercontent.com", "https://a+b://token.actions.githubusercontent.com", true},
		{"a-b://token.actions.githubusercontent.com", "https://a-b://token.actions.githubusercontent.com", true},
		{"a_b://token.actions.githubusercontent.com", "https://a_b://token.actions.githubusercontent.com", true},
		// Any other word may be the host.
		{"ftp://token.actions.githubusercontent.com", "https://ftp://token.actions.githubusercontent.com", true},
		{"ai://token.actions.githubusercontent.com", "https://ai://token.actions.githubusercontent.com", true},
		{"AI://token.actions.githubusercontent.com", "https://ai://token.actions.githubusercontent.com", true},
		{"idp://token.actions.githubusercontent.com", "https://idp://token.actions.githubusercontent.com", true},
		{"localhost://token.actions.githubusercontent.com/", "https://localhost://token.actions.githubusercontent.com", true},
		{"https://ai://token.actions.githubusercontent.com", "https://ai://token.actions.githubusercontent.com", true},
		{"httpss://token.actions.githubusercontent.com", "https://httpss://token.actions.githubusercontent.com", true},
		{"ttp://token.actions.githubusercontent.com", "https://ttp://token.actions.githubusercontent.com", true},
		{"idp1://token.actions.githubusercontent.com", "https://idp1://token.actions.githubusercontent.com", true},
		{"@://token.actions.githubusercontent.com", "https://@://token.actions.githubusercontent.com", true},
		{"[://token.actions.githubusercontent.com", "https://[://token.actions.githubusercontent.com", true},
		{"idp.example.com?x://token.actions.githubusercontent.com", "https://idp.example.com?x://token.actions.githubusercontent.com", true},
		{"\u212a://token.actions.githubusercontent.com", "https://\u212a://token.actions.githubusercontent.com", true},
		{"://token.actions.githubusercontent.com", "https://://token.actions.githubusercontent.com", true},
		{"https://://token.actions.githubusercontent.com", "https://://token.actions.githubusercontent.com", true},
		// One slash at the end is taken off, and of two or more none.
		{"token.actions.githubusercontent.com/", "https://token.actions.githubusercontent.com", true},
		{"token.actions.githubusercontent.com//", "https://token.actions.githubusercontent.com//", true},
		{"https://token.actions.githubusercontent.com///", "https://token.actions.githubusercontent.com///", true},
		{"https://oidc.circleci.com/org/2C3F7A0E//", "https://oidc.circleci.com/org/2C3F7A0E//", true},
		{"https://oidc.circleci.com/org/2C3F7A0E///", "https://oidc.circleci.com/org/2C3F7A0E///", true},
		// Whatever else is no plain host and path is kept as written.
		{"https://token.actions.githubusercontent.com?a=b", "https://token.actions.githubusercontent.com?a=b", true},
		{"https://token.actions.githubusercontent.com#f", "https://token.actions.githubusercontent.com#f", true},
		{"https://me@token.actions.githubusercontent.com", "https://me@token.actions.githubusercontent.com", true},
		{"https://IDP.example.com?T=A", "https://IDP.example.com?T=A", true},
		{"https://IDP.example.com#F/a", "https://IDP.example.com#F/a", true},
		{"https://Me:Pass@IDP.example.com", "https://Me:Pass@IDP.example.com", true},
		{"https://IDP%2Eexample.com", "https://IDP%2Eexample.com", true},
		{"https://IDP.example.com:443/A?T=A", "https://idp.example.com:443/A?T=A", true},
		{"https://token.actions.githubusercontent.com:443", "https://token.actions.githubusercontent.com:443", true},
		{"https://oidc.circleci.com//org/2C3F7A0E", "https://oidc.circleci.com//org/2C3F7A0E", true},
	}
	for _, c := range cases {
		got, ok := NormaliseIssuer(c.raw)
		if ok != c.ok || got != c.want {
			t.Errorf("NormaliseIssuer(%q) = (%q, %v), want (%q, %v)", c.raw, got, ok, c.want, c.ok)
		}
		if again, ok := NormaliseIssuer(string(got)); c.ok && (!ok || again != got) {
			t.Errorf("NormaliseIssuer(%q) = (%q, %v), want the key it was given", got, again, ok)
		}
	}
}
