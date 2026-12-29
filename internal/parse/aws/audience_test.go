package aws

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestAnEmptyAudienceAdmitsNoToken: AWS writes that an OpenID Connect
// provider's client ID, the audience a token must name, is 1 to 255
// characters long, so no token AWS takes names "" as its audience. An aud
// that lists only "", under StringEquals or StringLike, alone or as a list
// of it, admits no token, read exactly; beside a client ID the empty value
// is left out. Only the audience: an empty subject is still a value a
// token may hold.
func TestAnEmptyAudienceAdmitsNoToken(t *testing.T) {
	sub := `"` + gh("sub") + `": "repo:acme/app:*"`
	for _, c := range []struct {
		name, condition string
		empty           bool
		want            string
	}{
		{"StringEquals \"\"", `{"StringEquals": {"` + gh("aud") + `": ""}, "StringLike": {` + sub + `}}`, true, ""},
		{"StringLike \"\"", `{"StringLike": {"` + gh("aud") + `": "", ` + sub + `}}`, true, ""},
		{"a list of \"\" alone", `{"StringEquals": {"` + gh("aud") + `": [""]}, "StringLike": {` + sub + `}}`, true, ""},
		{"\"\" twice", `{"StringEquals": {"` + gh("aud") + `": ["", ""]}, "StringLike": {` + sub + `}}`, true, ""},
		{"\"\" beside a client ID", `{"StringEquals": {"` + gh("aud") + `": ["", "sts.amazonaws.com"]}, "StringLike": {` + sub + `}}`, false, `{aud="sts.amazonaws.com", sub=like:"repo:acme/app:*"}`},
		{"an empty subject", `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com", "` + gh("sub") + `": ""}}`, false, `{aud="sts.amazonaws.com", sub=""}`},
	} {
		g := oneGrant(t, github(c.condition))
		if !g.Exact() {
			t.Errorf("%s: not exact: %s", c.name, g.Admits)
		}
		if g.Admits.IsEmpty() != c.empty {
			t.Errorf("%s: Admits = %s, empty %v; want empty %v", c.name, g.Admits, g.Admits.IsEmpty(), c.empty)
		}
		if c.empty {
			if g.Admits.Admits(token{"aud": "", "sub": "repo:acme/app:ref:refs/heads/main"}) || g.Admits.Admits(token{"aud": "sts.amazonaws.com", "sub": "repo:acme/app:ref:refs/heads/main"}) {
				t.Errorf("%s: a token is admitted: %s", c.name, g.Admits)
			}
			continue
		}
		if got := g.Admits.String(); got != c.want {
			t.Errorf("%s: Admits = %s, want %s", c.name, got, c.want)
		}
	}
}

// TestAnEmptyAudienceIsSaidInWords: a grant that leaves out an empty
// audience says so in a note on aud, with the AWS fact it rests on, alone
// or beside a client ID; a grant without one carries no such note.
func TestAnEmptyAudienceIsSaidInWords(t *testing.T) {
	const want = `the value "" on aud matches no token AWS accepts: a token's audience must match a client ID of the role's OpenID Connect provider, and AWS gives a client ID as 1 to 255 characters long, so the value matches nothing`
	sub := `"` + gh("sub") + `": "repo:acme/app:*"`
	for _, c := range []struct {
		name, condition, construct string
		noted                      bool
	}{
		{"StringEquals \"\"", `{"StringEquals": {"` + gh("aud") + `": ""}, "StringLike": {` + sub + `}}`, "StringEquals", true},
		{"StringLike \"\"", `{"StringLike": {"` + gh("aud") + `": "", ` + sub + `}}`, "StringLike", true},
		{"\"\" beside a client ID", `{"StringEquals": {"` + gh("aud") + `": ["", "sts.amazonaws.com"]}, "StringLike": {` + sub + `}}`, "StringEquals", true},
		{"a client ID alone", `{"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringLike": {` + sub + `}}`, "StringEquals", false},
	} {
		g := oneGrant(t, github(c.condition))
		a, ok := findAnomaly(g, EmptyAudience, c.construct)
		if ok != c.noted {
			t.Errorf("%s: noted %v, want %v: %v", c.name, ok, c.noted, g.Anomalies)
			continue
		}
		if ok && (a.Claim != "aud" || a.Message != want) {
			t.Errorf("%s: the note is on %s and reads %q; want aud and %q", c.name, a.Claim, a.Message, want)
		}
	}
}

// TestAnEmptyAudienceOfAnIdentityPool: an identity pool's token carries the
// pool's ID as its aud, which AWS gives as at least one character, so ""
// admits no token there either, and the note says why in the pool's words.
func TestAnEmptyAudienceOfAnIdentityPool(t *testing.T) {
	const want = `the value "" on aud matches no token AWS accepts: an identity pool's token carries the pool's ID as its audience, and AWS gives an IdentityPoolId as 1 to 55 characters matching [\w-]+:[0-9a-f-]+, so the value matches nothing`
	doc := statement(`"Effect": "Allow", "Principal": {"Federated": "` + cognitoHost + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + cognitoHost + `:aud": ""}}`)
	gs := mustParse(t, doc).Grants(role, cognitoVocabulary())
	if len(gs) != 1 || !gs[0].Exact() || !gs[0].Admits.IsEmpty() {
		t.Fatalf("an identity pool's aud \"\" reads %+v; want one exact grant admitting nobody", gs)
	}
	if a, ok := findAnomaly(gs[0], EmptyAudience, "StringEquals"); !ok || a.Message != want {
		t.Errorf("the note reads %q (found %v); want %q", a.Message, ok, want)
	}
}

// TestAnEmptyAudienceOfAProviderWithoutAClientIDList: Google, Amazon and
// Facebook are built-in providers AWS reads without an IAM OpenID Connect
// provider, so no client ID list of 1 to 255 characters stands behind
// their audience, and no AWS page read rules out an empty one. There ""
// stays a value, read exactly, as it was, and carries no note.
func TestAnEmptyAudienceOfAProviderWithoutAClientIDList(t *testing.T) {
	for _, provider := range []string{"accounts.google.com", "graph.facebook.com", "www.amazon.com"} {
		doc := statement(`"Effect": "Allow", "Principal": {"Federated": "` + provider + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + provider + `:aud": ""}}`)
		gs := mustParse(t, doc).Grants(role, LowercaseVocabulary(trust.IssuerRef("https://"+provider)))
		if len(gs) != 1 || gs[0].Admits.IsEmpty() || gs[0].Admits.String() != `{aud=""}` {
			t.Fatalf("%s: aud \"\" reads %+v; want {aud=\"\"}", provider, gs)
		}
		if _, ok := findAnomaly(gs[0], EmptyAudience, "StringEquals"); ok {
			t.Errorf("%s: aud \"\" carries an empty-audience note: %v", provider, gs[0].Anomalies)
		}
	}
}

// TestAnEmptyAudienceUnderAnotherOperator: only a plain StringEquals or
// StringLike on aud leaves "" out. Every other form reads as it did: not
// evaluated where the parser does not model the operator, a value where
// the key is not aud, and an empty list is still not one AWS documents.
func TestAnEmptyAudienceUnderAnotherOperator(t *testing.T) {
	for _, c := range []struct{ name, condition string }{
		{"StringEqualsIgnoreCase", `{"StringEqualsIgnoreCase": {"` + gh("aud") + `": ""}}`},
		{"StringEqualsIfExists", `{"StringEqualsIfExists": {"` + gh("aud") + `": ""}}`},
		{"ForAnyValue:StringEquals", `{"ForAnyValue:StringEquals": {"` + gh("aud") + `": ""}}`},
		{"ForAllValues:StringEquals", `{"ForAllValues:StringEquals": {"` + gh("aud") + `": ""}}`},
		{"StringNotEquals", `{"StringNotEquals": {"` + gh("aud") + `": ""}}`},
		{"StringEquals", `{"StringEquals": {"` + gh("aud") + `": []}}`},
	} {
		g := oneGrant(t, github(c.condition))
		if g.Admits.IsEmpty() || g.Exact() || !hasCaveatOn(g, "aud") {
			t.Errorf("%s: Admits = %s, exact %v; want aud not evaluated, so not exact", c.name, g.Admits, g.Exact())
		}
		if _, ok := findAnomaly(g, EmptyAudience, c.name); ok {
			t.Errorf("%s: an empty-audience note", c.name)
		}
	}
	oaud := oneGrant(t, github(`{"StringEquals": {"`+gh("oaud")+`": ""}}`))
	if oaud.Admits.IsEmpty() || !oaud.Exact() || oaud.Admits.String() != `{oaud=""}` {
		t.Errorf("oaud \"\": Admits = %s, exact %v; want {oaud=\"\"}, exact", oaud.Admits, oaud.Exact())
	}
}

// TestAnEmptyAudienceInADeny: a Deny on aud "" alone denies no token, read
// exactly, so it subtracts nothing from the Allow beside it.
func TestAnEmptyAudienceInADeny(t *testing.T) {
	doc := `{"Version": "2012-10-17", "Statement": [
	  {"Effect": "Allow", "Principal": {"Federated": "` + githubProvider + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + gh("aud") + `": "sts.amazonaws.com"}, "StringLike": {"` + gh("sub") + `": "repo:acme/*"}}},
	  {"Effect": "Deny", "Principal": {"Federated": "` + githubProvider + `"}, "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"` + gh("aud") + `": ""}}}]}`
	gs := grantsOf(t, doc)
	if len(gs) != 2 || gs[1].Effect != trust.Deny || !gs[1].Exact() || !gs[1].Admits.IsEmpty() {
		t.Fatalf("the Deny reads %+v; want an exact Deny admitting nobody", gs)
	}
}

// TestTheEmptyAudienceCase: testdata/policies case 28, as its rationale
// expects it: "" alone admits nobody, beside a client ID it is left out,
// and both grants say so in the same note.
func TestTheEmptyAudienceCase(t *testing.T) {
	const want = `the value "" on aud matches no token AWS accepts: a token's audience must match a client ID of the role's OpenID Connect provider, and AWS gives a client ID as 1 to 255 characters long, so the value matches nothing`
	gs := policyGrants(t, "28-an-empty-audience-admits-no-token")
	if len(gs) != 2 {
		t.Fatalf("%d grants, want 2", len(gs))
	}
	// Grants come in canonical order, not the document's; each is found by
	// what it admits.
	empty := 0
	for i, g := range gs {
		if g.Admits.IsEmpty() {
			empty++
		} else if s := g.Admits.String(); s != `{aud="sts.amazonaws.com", sub=like:"repo:acme/app:*"}` {
			t.Errorf("grant %d: %s; want nobody, or the client ID's way in", i+1, s)
		}
		if !g.Exact() {
			t.Errorf("grant %d: not exact: %s", i+1, g.Admits)
		}
		if a, ok := findAnomaly(g, EmptyAudience, "StringEquals"); !ok || a.Claim != "aud" || a.Message != want {
			t.Errorf("grant %d: the note is %+v, %v", i+1, a, ok)
		}
	}
	if empty != 1 {
		t.Errorf("%d grants admit nobody, want 1", empty)
	}
}
