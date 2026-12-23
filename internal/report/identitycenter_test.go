package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// identityCenterProvider is the SAML provider IAM Identity Center makes in
// an account, as its roles' trust policies name it.
const identityCenterProvider = "arn:aws:iam::" + bundleAccount + ":saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"

// samlTrust is a trust policy whose one grant is principal's sign-ins
// through sts:AssumeRoleWithSAML, as IAM Identity Center writes its roles'.
func samlTrust(principal string) string {
	return fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":%s,"Action":["sts:AssumeRoleWithSAML","sts:TagSession"],"Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`, principal)
}

// placesOf is each population's place and basis, and each owner's
// declaration with whether it is recognised, in the answer's order.
func placesOf(a Answer) []string {
	var out []string
	for _, g := range a.Grants {
		for _, p := range g.Populations {
			s := p.Place + " " + p.Basis
			for _, o := range p.Owners {
				s += fmt.Sprintf(" %s recognised=%t", o.Declaration, o.Recognised)
			}
			out = append(out, s)
		}
	}
	return out
}

// IAM refuses a role at a path under /aws-reserved/ to anyone but AWS, and
// IAM Identity Center makes its roles under /aws-reserved/sso.amazonaws.com/,
// with or without a Region, so a SAML provider such a role's trust names in
// the role's own account is one Identity Center's roles trust. The
// provider's name proves nothing: anyone who may create a
// SAML provider may call one AWSSSO_…_DO_NOT_DELETE. A role on an ordinary
// path naming such a provider, with no Identity Center role naming it, is
// placed as it is today, and so is "*" on sts:AssumeRoleWithSAML, which
// names no provider.
func TestTheProviderAnIdentityCenterRoleTrustsIsTheAccountsOwnSignIn(t *testing.T) {
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	anyProvider := samlTrust(`"*"`)
	own := "people saml-provider saml:" + identityCenterProvider + " recognised=true"
	nobodys := "saml saml-provider saml:" + identityCenterProvider + " recognised=false"
	for _, c := range []struct {
		name  string
		roles []testRole
		want  [][]string
	}{
		{"with a Region", []testRole{{"aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef", federated}}, [][]string{{own}}},
		{"without a Region", []testRole{{"aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", federated}}, [][]string{{own}}},
		{"named by an ordinary role too", []testRole{{"aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", federated}, {"break-glass", federated}}, [][]string{{own}, {own}}},
		{"named alone", []testRole{{"break-glass", federated}}, [][]string{{nobodys}}},
		{"on a path IAM does not reserve", []testRole{{"aws-reserved-not/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", federated}}, [][]string{{nobodys}}},
		{"any provider", []testRole{{"aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", anyProvider}}, [][]string{{"saml account-saml-providers"}}},
	} {
		f := findingsOf(t, bundleOf(t, nil, c.roles...), "")
		for i := range c.roles {
			if got := placesOf(roleAnswer(t, f, i)); fmt.Sprint(got) != fmt.Sprint(c.want[i]) {
				t.Errorf("%s: role %d is placed %q, want %q", c.name, i, got, c.want[i])
			}
		}
	}
}

// An Identity Center role recognises its provider only when every grant of
// its trust that may admit is a provider of the account's: a grant beside it
// that admits anyone else, a provider of another account or partition among
// them, recognises nothing, and so does a path deeper than one Region below
// Identity Center's. A Deny admits nobody, so one beside it moves nothing,
// and nor does a grant that admits nobody: the provider's own, on an action
// that is not its sign-in, recognises nothing alone, and another's keeps
// nothing from being recognised.
func TestAnIdentityCenterRoleTrustingAnyoneElseRecognisesNothing(t *testing.T) {
	trustOf := func(statements ...string) string {
		return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
	}
	saml := func(effect, principal, provider string) string {
		return `{"Effect":"` + effect + `","` + principal + `":{"Federated":"` + provider + `"},"Action":["sts:AssumeRoleWithSAML","sts:TagSession"],"Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`
	}
	own := saml("Allow", "Principal", identityCenterProvider)
	const name = ":saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	const path = "aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef"
	account := Recognition{Declaration: "aws:" + bundleAccount, Sentence: "recognised: the account this scan read"}
	provider := Recognition{Declaration: "saml:" + identityCenterProvider, Sentence: "recognised: the provider this account's IAM Identity Center roles trust"}
	for _, c := range []struct {
		name string
		role testRole
		want []Recognition
	}{
		{"alone", testRole{path, trustOf(own)}, []Recognition{account, provider}},
		{"the account's root beside it", testRole{path, trustOf(own, `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+bundleAccount+`:root"},"Action":"sts:AssumeRole"}`)}, []Recognition{account}},
		{"two levels below the path", testRole{"aws-reserved/sso.amazonaws.com/a/b/AWSReservedSSO_Admin_0123456789abcdef", trustOf(own)}, []Recognition{account}},
		{"a provider of another account beside it", testRole{path, trustOf(own, saml("Allow", "Principal", "arn:aws:iam::444455556666"+name))}, []Recognition{account}},
		{"a provider in aws-cn beside it", testRole{path, trustOf(own, saml("Allow", "Principal", "arn:aws-cn:iam::"+bundleAccount+name))}, []Recognition{account}},
		{"NotPrincipal beside it", testRole{path, trustOf(own, saml("Allow", "NotPrincipal", identityCenterProvider))}, []Recognition{account}},
		{"an OIDC provider beside it", testRole{path, trustOf(own, `{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::`+bundleAccount+`:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}`)}, []Recognition{account}},
		{"a service beside it", testRole{path, trustOf(own, `{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}`)}, []Recognition{account}},
		{`"*" beside it`, testRole{path, trustOf(own, `{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`)}, []Recognition{account}},
		{"a Deny beside it", testRole{path, trustOf(own, `{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::`+bundleAccount+`:root"},"Action":"sts:AssumeRole"}`)}, []Recognition{account, provider}},
		{"the provider's grant admitting nobody", testRole{path, trustOf(`{"Effect":"Allow","Principal":{"Federated":"` + identityCenterProvider + `"},"Action":"sts:AssumeRole"}`)}, []Recognition{account}},
		{"a grant admitting nobody beside it", testRole{path, trustOf(own, `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::`+bundleAccount+`:root"},"Action":"sts:AssumeRoleWithSAML"}`)}, []Recognition{account, provider}},
	} {
		if got := findingsOf(t, bundleOf(t, nil, c.role), "").Recognised; !slices.Equal(got, c.want) {
			t.Errorf("%s: the findings recognise %+v, want %+v", c.name, got, c.want)
		}
	}
}

// IAM names a SAML provider with letters, digits, "_", "." and "-", 1 to 128
// of them, so a provider an Identity Center role trusts by a name IAM could
// not have made, as a wildcard or one too long, is no provider of the
// account and recognises nothing.
func TestAProviderNameIAMCouldNotMakeIsNotRecognised(t *testing.T) {
	const path = "aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef"
	account := Recognition{Declaration: "aws:" + bundleAccount, Sentence: "recognised: the account this scan read"}
	for _, c := range []struct {
		name       string
		recognised bool
	}{
		{"AWSSSO_0123456789abcdef_DO_NOT_DELETE", true},
		{"a.b-c_D9", true},
		{strings.Repeat("a", 128), true},
		{strings.Repeat("a", 129), false},
		{"*", false},
		{"AWSSSO_?", false},
		{"AWSSSO_*_DO_NOT_DELETE", false},
	} {
		provider := "arn:aws:iam::" + bundleAccount + ":saml-provider/" + c.name
		want := []Recognition{account}
		if c.recognised {
			want = append(want, Recognition{Declaration: "saml:" + provider, Sentence: "recognised: the provider this account's IAM Identity Center roles trust"})
		}
		if got := findingsOf(t, bundleOf(t, nil, testRole{path, samlTrust(`{"Federated":"` + provider + `"}`)}), "").Recognised; !slices.Equal(got, want) {
			t.Errorf("%+q: the findings recognise %+v, want %+v", c.name, got, want)
		}
	}
}

// The provider is recognised for its own reason, beside the account's: the
// findings and every role's echo say it is the provider this account's IAM
// Identity Center roles trust, never the account the scan read,
// whether the reader declared it too or not, and the account a role is
// pinned to is still said to be the account the scan read: in the ring of
// anyone, since who can act as its principals is not read.
func TestTheProviderRecognisedSaysWhyItIsYours(t *testing.T) {
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	want := []Recognition{
		{Declaration: "aws:" + bundleAccount, Sentence: "recognised: the account this scan read"},
		{Declaration: "saml:" + identityCenterProvider, Sentence: "recognised: the provider this account's IAM Identity Center roles trust"},
	}
	bundle := bundleOf(t, nil, testRole{"aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef", federated},
		testRole{"break-glass", federated}, testRole{"admin", ownAccountTrust})
	for _, owners := range []string{"", "saml:" + identityCenterProvider} {
		f := findingsOf(t, bundle, owners)
		if !slices.Equal(f.Recognised, want) {
			t.Errorf("owners %+q: the findings recognise %+v, want %+v", owners, f.Recognised, want)
		}
		for i := range f.Roles {
			if got := roleAnswer(t, f, i).Declarations.Recognitions; !slices.Equal(got, want) {
				t.Errorf("owners %+q, %s: the answer recognises %+v, want %+v", owners, f.Roles[i].Name, got, want)
			}
		}
		if got := roleAnswer(t, f, 2).Rings[ring.Anyone].Sentence; got != "Anyone could assume this role: it trusts the principals of aws:"+bundleAccount+", recognised: the account this scan read; who can act as them is not followed." {
			t.Errorf("owners %+q: the ring of anyone reads %q", owners, got)
		}
	}
}

// An answer the findings gave a role with the provider recognised, re-read
// with the owners declared now, is the answer the findings give that role
// with them, in every form a caller keeps it in: the provider stays
// recognised beside the account, whatever is declared later.
func TestARereadKeepsTheProviderRecognised(t *testing.T) {
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	bundle := bundleOf(t, nil, testRole{"aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef", federated},
		testRole{"break-glass", federated}, testRole{"admin", ownAccountTrust})
	both := 0
	for _, upload := range []string{"", "saml:" + identityCenterProvider} {
		kept := findingsOf(t, bundle, upload)
		for _, now := range []string{"", "saml:" + identityCenterProvider, "aws:" + bundleAccount, "github:acme"} {
			want := findingsOf(t, bundle, now)
			for i := range kept.Roles {
				if len(roleAnswer(t, want, i).Declarations.Recognitions) == 2 {
					both++
				}
				for _, kf := range keptForms {
					if got := remarkNow(kf.form(t, kept.Roles[i].Answer), now); !bytes.Equal(unkeyed(got), asPlacedAgain(roleUnkeyed(t, want.Roles[i].Answer))) {
						t.Errorf("%s, kept with %+q, re-read %s with %+q:\n got %s\nwant %s", kept.Roles[i].Name, upload, kf.name, now, got, want.Roles[i].Answer)
					}
				}
			}
		}
	}
	if both == 0 {
		t.Fatal("no answer recognised both the account and the provider; the test examined nothing")
	}
}

// A re-read declines an answer that recognises a provider as this build
// never would: without the account, of another account, in the account's
// words, twice, out of the order the findings write, beside one in another
// partition, or by a name IAM could not give it; so a provider is never
// read as the reader's because an answer kept says so. An answer does not
// say which partition its bundle was read in, so a provider in aws-cn
// beside the account, as a bundle read there recognises it, is kept.
func TestARereadDeclinesAProviderItWouldNotRecognise(t *testing.T) {
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	// The answers of an Identity Center role and of a role pinned to the
	// account alone, whose places no provider moves, so a re-read of it is
	// declined only for what its echo recognises.
	roles := findingsOf(t, bundleOf(t, nil, testRole{"aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", federated}, testRole{"admin", ownAccountTrust}), "").Roles
	kept, pinned := roles[0].Answer, roles[1].Answer
	echoOn := func(answer []byte, recognitions ...[2]string) []byte {
		var v map[string]any
		if err := json.Unmarshal(answer, &v); err != nil {
			t.Fatal(err)
		}
		var rs []any
		for _, r := range recognitions {
			rs = append(rs, map[string]any{"declaration": r[0], "sentence": r[1]})
		}
		v["declarations"].(map[string]any)["recognitions"] = rs
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	echo := func(recognitions ...[2]string) []byte { return echoOn(kept, recognitions...) }
	const accountWhy, providerWhy = "recognised: the account this scan read", "recognised: the provider this account's IAM Identity Center roles trust"
	account := [2]string{"aws:" + bundleAccount, accountWhy}
	provider := [2]string{"saml:" + identityCenterProvider, providerWhy}
	another := [2]string{"saml:arn:aws:iam::" + bundleAccount + ":saml-provider/AWSSSO_fedcba9876543210_DO_NOT_DELETE", providerWhy}
	if got := remarkNow(echo(account, provider), ""); hasDeclined(got) {
		t.Fatalf("the answer as the findings wrote it is declined: %s", got)
	}
	inChina := [2]string{"saml:arn:aws-cn:iam::" + bundleAccount + ":saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE", providerWhy}
	if got := remarkNow(echoOn(pinned, account, inChina), ""); hasDeclined(got) {
		t.Errorf("a provider in aws-cn beside the account is declined: %s", got)
	}
	for _, c := range []struct {
		name   string
		answer []byte
	}{
		{"the provider alone", echo(provider)},
		{"the provider first", echo(provider, account)},
		{"a provider of another account beside it", echo(account, provider, [2]string{"saml:arn:aws:iam::444455556666:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE", providerWhy})},
		{"the provider in the account's words", echo(account, [2]string{provider[0], accountWhy})},
		{"the account in the provider's words", echo([2]string{account[0], providerWhy}, provider)},
		{"the provider twice", echo(account, provider, provider)},
		{"two providers out of order", echo(account, another, provider)},
		{"an OIDC issuer recognised", echo(account, [2]string{"issuer:https://token.actions.githubusercontent.com", providerWhy})},
		{"providers in two partitions", echoOn(pinned, account, inChina, provider)},
		{"a provider by a name IAM could not give it", echoOn(pinned, account, [2]string{"saml:arn:aws:iam::" + bundleAccount + ":saml-provider/*", providerWhy})},
	} {
		for _, now := range []string{"", "saml:" + identityCenterProvider} {
			if got := remarkNow(c.answer, now); !hasDeclined(got) {
				t.Errorf("%s, re-read with %+q: %s", c.name, now, got)
			}
		}
	}
}

// hasDeclined reports whether a re-read declined the answer it was given.
func hasDeclined(b []byte) bool {
	d, ok := declinedOf(b)
	return ok && d.Declined == "answer"
}

// The ring of the reader's people says what the bundle shows of a provider
// recognised, that this account's IAM Identity Center roles trust it, and
// no more: who sits behind it is set in that provider, which the bundle does
// not read. Where the provider is named on its own, as in the headline, it
// is named by its name, which is a fact; its ARN stays in the evidence. A
// provider of the same name that nothing recognises is named as its
// administrator named it, as before.
func TestTheProviderRecognisedIsNamedInWords(t *testing.T) {
	federated := samlTrust(`{"Federated":"` + identityCenterProvider + `"}`)
	const name = "AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	recognised := []string{
		"headline: Your people can assume this role; who they are is set in " + name + ".",
		"people: People who sign in through the provider this account's IAM Identity Center roles trust can assume this role; who they are is set in that provider.",
	}
	unrecognised := []string{
		"headline: People " + name + " signs in can assume this role.",
		"people: No grant trusts a SAML provider declared as yours.",
		"saml: People " + name + " signs in can assume this role; who they are is set in " + name + ".",
	}
	for _, c := range []struct {
		name  string
		roles []testRole
		want  [][]string
	}{
		{"recognised", []testRole{{"aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef", federated}, {"break-glass", federated}}, [][]string{recognised, recognised}},
		{"not recognised", []testRole{{"break-glass", federated}}, [][]string{unrecognised}},
	} {
		f := findingsOf(t, bundleOf(t, nil, c.roles...), "")
		for i := range c.roles {
			a := roleAnswer(t, f, i)
			got := []string{"headline: " + a.Headline.Sentence}
			for _, r := range slices.Concat(a.Rings, a.Beside) {
				if r.Place == ring.People.String() || r.Place == ring.SAML.String() {
					got = append(got, r.Place+": "+r.Sentence)
				}
			}
			if !slices.Equal(got, c.want[i]) {
				t.Errorf("%s, role %d reads %q, want %q", c.name, i, got, c.want[i])
			}
			if evidence, _ := json.Marshal(a.Grants); !bytes.Contains(evidence, []byte(identityCenterProvider)) {
				t.Errorf("%s, role %d: the grants no longer carry the provider's ARN", c.name, i)
			}
		}
	}
}

// The ring of the reader's people counts its providers as declared only when
// every one is: of two recognised, or one recognised and one declared, it
// says how many and no more.
func TestThePeopleOfSeveralProvidersAreDeclaredOnlyWhenEachIs(t *testing.T) {
	provider := func(name string) string { return "arn:aws:iam::" + bundleAccount + ":saml-provider/" + name }
	second, okta, entra := provider("AWSSSO_fedcba9876543210_DO_NOT_DELETE"), provider("Okta"), provider("Entra")
	trusting := func(providers ...string) string {
		return samlTrust(`{"Federated":["` + strings.Join(providers, `","`) + `"]}`)
	}
	const counted, declared = "People 2 SAML providers sign in can assume this role; each sets who they are.", "People 2 declared SAML providers sign in can assume this role; each sets who they are."
	f := findingsOf(t, bundleOf(t, nil,
		testRole{"aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_0123456789abcdef", trusting(identityCenterProvider, second)},
		testRole{"break-glass", trusting(identityCenterProvider, okta)},
		testRole{"partners", trusting(okta, entra)},
	), "saml:"+okta+"\nsaml:"+entra)
	for i, want := range []string{counted, counted, declared} {
		a := roleAnswer(t, f, i)
		var got []string
		for _, r := range slices.Concat(a.Rings, a.Beside) {
			if r.Place == ring.People.String() {
				got = append(got, r.Sentence)
			}
		}
		if !slices.Equal(got, []string{want}) {
			t.Errorf("%s: the ring of your people reads %q, want %q", f.Roles[i].Name, got, want)
		}
	}
}
