package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// The trust policies the gate's tests read, each from standard input, with
// where the engine places them.
const (
	// everyAWSAccount is Principal {"AWS": "*"}: anyone with an AWS account,
	// exact, and every cloud service, some of which hand the session on to
	// identities outside IAM, so it meets the ring of anyone.
	everyAWSAccount = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`
	// namedAccount is one named account: an outsider, exact, or the user's
	// own once declared.
	namedAccount = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`
	// oneService is one AWS service, on the line beside the rings.
	oneService = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`
	// unevaluatedSub pins GitHub's subject under an operator the engine does
	// not evaluate, so the grant is placed at the widest ring it could
	// reach, anyone with a GitHub account, as unknown.
	unevaluatedSub = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLikeNotAnOperator":{"token.actions.githubusercontent.com:sub":"repo:acme/*"}}}]}`
	// denyOnly admits nobody.
	denyOnly = `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`
)

func admitsGate(t *testing.T, policy string, flags ...string) result {
	t.Helper()
	return invocation{args: append([]string{"admits", "-"}, flags...), stdin: policy}.run(t)
}

// TestFailOnIsAThresholdAtOrBeyondARing: --fail-on exits 3 when an
// admitted grant is at the ring named or further out, and 0 when every
// one is nearer; the answer is written either way, the same bytes as
// without the flag.
func TestFailOnIsAThresholdAtOrBeyondARing(t *testing.T) {
	cases := []struct {
		name, policy string
		owners       []string
		ring         string
		want         int
	}{
		{"any AWS account fails on anyone, its service line admitting every service", everyAWSAccount, nil, "anyone", 3},
		{"any AWS account fails on platform", everyAWSAccount, nil, "platform", 3},
		{"an outsider fails on outsider", namedAccount, nil, "outsider", 3},
		{"an outsider fails on yours", namedAccount, nil, "yours", 3},
		{"an outsider fails on people", namedAccount, nil, "people", 3},
		{"an outsider passes platform", namedAccount, nil, "platform", 0},
		{"an outsider passes anyone", namedAccount, nil, "anyone", 0},
		// who can act as the principals of an account of yours is not
		// read, so anyone is not ruled out through it
		{"your own account fails on outsider", namedAccount, []string{"aws:111122223333"}, "outsider", 3},
		{"your own account fails on anyone", namedAccount, []string{"aws:111122223333"}, "anyone", 3},
		{"your own account fails on yours", namedAccount, []string{"aws:111122223333"}, "yours", 3},
		{"a grant nobody gets in through passes every ring", denyOnly, nil, "people", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var owners []string
			for _, o := range c.owners {
				owners = append(owners, "--owner", o)
			}
			plain := admitsGate(t, c.policy, owners...)
			got := admitsGate(t, c.policy, append(owners, "--fail-on", c.ring)...)
			if got.code != c.want {
				t.Fatalf("--fail-on %s: exit %d, want %d\nstderr: %s", c.ring, got.code, c.want, got.stderr)
			}
			if plain.code != 0 {
				t.Fatalf("without --fail-on: exit %d, want 0", plain.code)
			}
			if got.stdout != plain.stdout {
				t.Errorf("--fail-on changed the answer written:\n%s\nwant:\n%s", got.stdout, plain.stdout)
			}
		})
	}
}

// TestAnUnevaluatedConditionIsNeverAPass: a condition the engine does not
// evaluate leaves the grant at the widest ring it could reach, which a
// threshold there or nearer meets, and not exact.
func TestAnUnevaluatedConditionIsNeverAPass(t *testing.T) {
	for ring, want := range map[string]int{"platform": 3, "outsider": 3, "people": 3, "anyone": 0} {
		if got := admitsGate(t, unevaluatedSub, "--fail-on", ring); got.code != want {
			t.Errorf("--fail-on %s: exit %d, want %d", ring, got.code, want)
		}
	}
	if got := admitsGate(t, unevaluatedSub, "--fail-on-unknown"); got.code != 3 {
		t.Errorf("--fail-on-unknown: exit %d, want 3", got.code)
	}
}

// TestFailOnUnknownIsCertaintyNotDistance: --fail-on-unknown exits 3 when
// any admitted grant's place is not exact, whatever its ring, and 0 when
// every one is exact, however far out.
func TestFailOnUnknownIsCertaintyNotDistance(t *testing.T) {
	cases := []struct {
		name, policy string
		want         int
	}{
		{"an exact outsider passes", namedAccount, 0},
		{"a grant nobody gets in through passes", denyOnly, 0},
		{"a cloud service is not exact", oneService, 3},
		{"any AWS account leaves anyone not ruled out", everyAWSAccount, 3},
		{"an unevaluatedSub condition is not exact", unevaluatedSub, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := admitsGate(t, c.policy, "--fail-on-unknown"); got.code != c.want {
				t.Errorf("exit %d, want %d\nstderr: %s", got.code, c.want, got.stderr)
			}
		})
	}
}

// TestWhoOnlyANameKeepsOutIsNotRuledOut: a user that a rename may let in, and
// a role that may be made again, are not known to be kept out, which meets
// --fail-on outsider, and --fail-on-unknown whosever they are. With their
// account declared the user meets no ring beyond it, and who may act as the
// role is not known, as where no Deny names it, so it meets --fail-on anyone.
func TestWhoOnlyANameKeepsOutIsNotRuledOut(t *testing.T) {
	const (
		allow = `{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"AWS":"arn:aws:iam::444455556666:`
		is    = `"Condition":{"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::444455556666:`
	)
	user := `{"Version":"2012-10-17","Statement":[` + allow + `user/x"}},{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole",` + is + `user/x"}}}]}`
	made := `{"Version":"2012-10-17","Statement":[` + allow + `root"},` + is + `role/r"}}},` + strings.Replace(allow, "Allow", "Deny", 1) + `role/r"}}]}`
	for _, c := range []struct {
		flags      []string
		user, made int
	}{
		{[]string{"--fail-on", "outsider"}, 3, 3},
		{[]string{"--fail-on", "anyone"}, 0, 0},
		{[]string{"--fail-on-unknown"}, 3, 3},
		{[]string{"--fail-on", "outsider", "--owner", "aws:444455556666"}, 0, 3},
		{[]string{"--fail-on", "anyone", "--owner", "aws:444455556666"}, 0, 3},
		{[]string{"--fail-on-unknown", "--owner", "aws:444455556666"}, 3, 3},
	} {
		for _, p := range []struct {
			who, policy string
			code        int
		}{{"a user a rename may let in", user, c.user}, {"a role that may be made again", made, c.made}} {
			if got := (invocation{args: append([]string{"admits", "-"}, c.flags...), stdin: p.policy}).run(t); got.code != p.code {
				t.Errorf("%s under %v: exit %d, want %d", p.who, c.flags, got.code, p.code)
			}
		}
	}
}

// TestAUserADenyHoldsToYourOrganizationMayBeRenamedOutOfIt: a Deny that spares
// another name or the reader's AWS Organization holds the user to the
// Organization by the name it has now. Renamed, a user of an account outside it
// gets in, so the gate does not pass, whoever else the policy lets in. And a
// user of the reader's own account is theirs by whatever names its Allow asks
// for: nobody else can act as one.
func TestAUserADenyHoldsToYourOrganizationMayBeRenamedOutOfIt(t *testing.T) {
	policy := func(users, condition, deny string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":[` + users + `]},"Action":"sts:AssumeRole"` + condition + `}` + deny + `]}`
	}
	const (
		x     = `"arn:aws:iam::444455556666:user/x"`
		other = `"arn:aws:iam::999988887777:user/x"`
		deny  = `,{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringNotEquals":{"aws:PrincipalArn":"arn:aws:iam::444455556666:user/y","aws:PrincipalOrgID":"o-aaaaaaaaaa"}}}`
		names = `,"Condition":{"StringLike":{"aws:PrincipalArn":["arn:aws:iam::444455556666:user/team/*","arn:aws:iam::444455556666:user/z"]}}`
	)
	org, account := []string{"--owner", "aws:o-aaaaaaaaaa"}, []string{"--owner", "aws:444455556666"}
	for _, c := range []struct {
		name, policy              string
		owners                    []string
		outsider, anyone, unknown int
	}{
		{"with the Organization declared", policy(x, "", deny), org, 3, 0, 3},
		{"and another user's account", policy(x+","+other, "", deny), append([]string{"--owner", "aws:999988887777"}, org...), 3, 0, 3},
		{"with its own account declared", policy(x, "", deny), account, 0, 0, 3},
		{"a declared user asked for by other names", policy(x, names, ""), account, 0, 0, 3},
	} {
		for _, gate := range []struct {
			flags []string
			code  int
		}{{[]string{"--fail-on", "outsider"}, c.outsider}, {[]string{"--fail-on", "anyone"}, c.anyone}, {[]string{"--fail-on-unknown"}, c.unknown}} {
			if got := (invocation{args: append(append([]string{"admits", "-"}, gate.flags...), c.owners...), stdin: c.policy}).run(t); got.code != gate.code {
				t.Errorf("%s, %v: exit %d, want %d", c.name, gate.flags, got.code, gate.code)
			}
		}
	}
}

// TestADenyOfTheUsersAnAccountIsHeldToPassesNoGate: an Allow of the reader's own
// account that a condition holds to two of its users' names is read as the
// account's, whom the answer does not follow, so it meets every gate. A Deny of
// those two leaves whoever is given either name next, and nobody is surer to be
// kept out for it.
func TestADenyOfTheUsersAnAccountIsHeldToPassesNoGate(t *testing.T) {
	const (
		users = `["arn:aws:iam::444455556666:user/a","arn:aws:iam::444455556666:user/b"]`
		allow = `{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalArn":` + users + `}}}`
		deny  = `,{"Effect":"Deny","Principal":{"AWS":` + users + `},"Action":"sts:AssumeRole"}`
	)
	for name, statements := range map[string]string{"the Allow alone": allow, "beside a Deny of both": allow + deny} {
		for _, flags := range [][]string{{"--fail-on", "outsider"}, {"--fail-on", "anyone"}, {"--fail-on-unknown"}} {
			got := invocation{args: append([]string{"admits", "-", "--owner", "aws:444455556666"}, flags...), stdin: `{"Version":"2012-10-17","Statement":[` + statements + `]}`}.run(t)
			if got.code != 3 {
				t.Errorf("%s, %v: exit %d, want 3", name, flags, got.code)
			}
		}
	}
}

// TestAProviderNotNamedPlainlyMeetsTheGatesAsCould: a condition on a key
// that may be of the principal's provider or of another, since one of the
// two names is not a plain host and path, leaves GitHub's users not ruled
// out: every such role meets --fail-on-unknown and each ring up to the
// platform, for one condition as for two that no token meets, and not the
// ring of anyone, which is further out. A provider nobody surveyed meets
// that one too, and so does a principal that writes GitHub's name with a
// dot or a port, which the census does not know by it. The same two
// conditions on the provider's own key, or on another provider's, both
// named plainly, keep everyone out and meet no gate.
func TestAProviderNotNamedPlainlyMeetsTheGatesAsCould(t *testing.T) {
	const host, notGitHub = "token.actions.githubusercontent.com", "idp.example.com/a/b"
	one := func(key string) string { return `{"StringEquals":{"` + key + `:aud":"one"}}` }
	two := func(key string) string {
		return `{"StringEquals":{"` + key + `:aud":"one"},"StringLike":{"` + key + `:aud":"two*"}}`
	}
	const onGitHub, anyone, nobody = "Not ruled out: anyone on GitHub.", "Not ruled out: anyone.", "Nothing outside your company can assume this role."
	// nobody outside gets into a role held to its declared owner by the
	// provider's own key, whatever a key beside it names
	held := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + host + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"` + host + `:sub":"repo:acme/*"},"StringEquals":{"` + host + `/:aud":"one"}}}]}`
	if got := admitsGate(t, held, "--owner", "github:acme", "--fail-on-unknown"); got.code != 0 || !strings.Contains(got.stdout, "\n"+nobody+"\n") {
		t.Errorf("held to its declared owner: exit %d, want 0 and the headline %q:\n%s", got.code, nobody, got.stdout)
	}
	for _, c := range []struct{ name, provider, condition, headline string }{
		{"a slash on the principal", host + "/", one(host), onGitHub},
		{"a slash on the principal, twice", host + "/", two(host), onGitHub},
		{"a slash on the key, twice", host, two(host + "/"), onGitHub},
		{"a dot on the principal", host + ".", one(host), anyone},
		{"a dot on the principal, twice", host + ".", two(host), anyone},
		{"a port on the principal", host + ":443", one(host), anyone},
		{"a port on the principal, twice", host + ":443", two(host), anyone},
		{"a port on the key, twice", host, two(host + ":443"), onGitHub},
		{"a port on the principal nobody surveyed, twice", "idp.example.com:8443", two("idp.example.com"), anyone},
		{"a port on the key nobody surveyed, twice", "idp.example.com", two("idp.example.com:8443"), anyone},
		{"a dot on the key", host, one(host + "."), onGitHub},
		{"a dot on the key, twice", host, two(host + "."), onGitHub},
		{"a dot against a slash, twice", host + ".", two(host + "/"), anyone},
		{"a slash doubled on the principal, twice", "idp.example.com/a//b", two(notGitHub), anyone},
		{"a slash doubled on the key, twice", notGitHub, two("idp.example.com/a//b"), anyone},
		{"the own key, twice", host + "/", two(host + "/"), nobody},
		{"another path beside a slash doubled, twice", "idp.example.com/a//b", two("idp.example.com/a/c"), anyone},
		{"another path, twice", notGitHub, two("idp.example.com/a/c"), nobody},
		{"a query on the key, twice", host, two(host + "?q"), onGitHub},
		{"a fragment on the key, twice", host, two(host + "#f"), onGitHub},
		{"a user's name on the key, twice", host, two("me@" + host), onGitHub},
		{"a space on the key, twice", host, two(host + " "), onGitHub},
		{"an escape escaped on the key, twice", host, two("%2574" + host[1:]), onGitHub},
		{"a dot after a middle segment, twice", notGitHub, two("idp.example.com/a./b"), anyone},
	} {
		policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + c.provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":` + c.condition + `}]}`
		if got := admitsGate(t, policy); got.code != 0 || !strings.Contains(got.stdout, "\n"+c.headline+"\n") {
			t.Errorf("%s: exit %d, want 0 and the headline %q:\n%s", c.name, got.code, c.headline, got.stdout)
		}
		could := map[bool]int{true: 3}
		for _, gate := range []struct {
			flags []string
			code  int
		}{
			{[]string{"--fail-on-unknown"}, could[c.headline != nobody]},
			{[]string{"--fail-on", "outsider"}, could[c.headline != nobody]},
			{[]string{"--fail-on", "platform"}, could[c.headline != nobody]},
			{[]string{"--fail-on", "anyone"}, could[c.headline == anyone]},
		} {
			if got := admitsGate(t, policy, gate.flags...); got.code != gate.code {
				t.Errorf("%s, %v: exit %d, want %d", c.name, gate.flags, got.code, gate.code)
			}
		}
	}
}

// TestADenySparesARoleWhateverNameStandsBesideIt: under StringNotEquals a *
// and a ? are letters, so a name that holds one before its account's number is
// nobody's and spares nobody, and takes nothing from the role beside it.
func TestADenySparesARoleWhateverNameStandsBesideIt(t *testing.T) {
	const (
		held  = "arn:aws:iam::444455556666:role/"
		b, c  = held + "b", held + "c"
		odd   = "arn:*:iam::999988887777:role/x"
		can   = "A named outsider can assume this role."
		both  = "A named outsider can assume this role; so can cloud services."
		no    = "Nothing outside your company can assume this role."
		root  = `{"AWS":"arn:aws:iam::444455556666:root"}`
		roles = held + "*"
	)
	under := func(operator string, arns ...string) string {
		return `"Condition":{"` + operator + `":{"aws:PrincipalArn":["` + strings.Join(arns, `","`) + `"]}}`
	}
	allow := func(principal, operator string, arns ...string) string {
		return `{"Effect":"Allow","Principal":` + principal + `,"Action":"sts:AssumeRole",` + under(operator, arns...) + `}`
	}
	sparing := func(operator string, arns ...string) string {
		return `{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole",` + under(operator, arns...) + `}`
	}
	account := allow(root, "StringLike", roles)
	type policy struct {
		name, headline string
		statements     []string
	}
	cases := []policy{
		{"the role alone", can, []string{account, sparing("StringNotEquals", b)}},
		{"the odd name first of three", can, []string{account, sparing("StringNotEquals", odd, b, c)}},
		{"the odd name in the middle", can, []string{account, sparing("StringNotEquals", b, odd, c)}},
		{"the odd name last", can, []string{account, sparing("StringNotEquals", b, c, odd)}},
		{"the odd name twice", can, []string{account, sparing("StringNotEquals", odd, b, odd)}},
		{"the odd name of the same account, beside another role", can, []string{account, sparing("StringNotEquals", c, "arn:*:iam::444455556666:role/b")}},
		{"the odd name alone", no, []string{account, sparing("StringNotEquals", odd)}},
		{"another account's role alone", no, []string{account, sparing("StringNotEquals", "arn:aws:iam::999988887777:role/x")}},
		{"a narrower pattern", can, []string{allow(root, "StringLike", held+"app-*"), sparing("StringNotEquals", held+"app-1", odd)}},
		{"a narrower pattern the role does not fit", no, []string{allow(root, "StringLike", held+"app-*"), sparing("StringNotEquals", b, odd)}},
		{"a pattern with an end", can, []string{allow(root, "StringLike", held+"*-prod"), sparing("StringNotEquals", held+"b-prod", odd)}},
		{"a pattern under IfExists", can, []string{allow(root, "StringLikeIfExists", roles), sparing("StringNotEquals", b, odd)}},
		{"anyone, held to the account's roles", both, []string{allow(`"*"`, "StringLike", roles), sparing("StringNotEquals", b, odd)}},
		{"two Denies that spare the role", can, []string{account, sparing("StringNotEquals", b, odd), sparing("StringNotEquals", b, c)}},
		{"a second statement for the other account", can, []string{account, allow(`{"AWS":"arn:aws:iam::999988887777:root"}`, "StringLike", "arn:aws:iam::999988887777:role/*"), sparing("StringNotEquals", b, odd)}},
		{"a Deny of the odd name", can, []string{account, sparing("StringEquals", odd)}},
	}
	for _, name := range []string{
		odd, "arn:aw?:iam::999988887777:role/x", "arn:aws:*::999988887777:role/x", "arn:aws:iam:*:999988887777:role/x", "arn:aws:iam::*:role/x", "arn:aws:iam::999988887777:role/*",
		"arn:*:iam::999988887777:user/x", "arn:*:iam::999988887777:root",
	} {
		for _, operator := range []string{"StringNotEquals", "StringNotEqualsIfExists", "StringNotEqualsIgnoreCase", "ForAnyValue:StringNotEquals", "ForAllValues:StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike"} {
			cases = append(cases, policy{operator + " of " + name, can, []string{account, sparing(operator, b, name)}})
		}
	}
	for _, c := range cases {
		text := `{"Version":"2012-10-17","Statement":[` + strings.Join(c.statements, ",") + `]}`
		if got := admitsGate(t, text); got.code != 0 || !strings.Contains(got.stdout, "\n"+c.headline+"\n") {
			t.Errorf("%s: exit %d, want 0 and the headline %q:\n%s", c.name, got.code, c.headline, got.stdout)
		}
		if got, want := admitsGate(t, text, "--fail-on", "outsider").code, map[bool]int{true: 3}[c.headline != no]; got != want {
			t.Errorf("%s, --fail-on outsider: exit %d, want %d", c.name, got, want)
		}
	}
}

// TestADenyPassesTheGateOnlyWhereItSurelyRefusesTheAllow: a Deny on a
// provider that is not named plainly keeps its users out, and passes the
// gates, where it names the provider in the bytes the Allow does, denies the
// action the Allow lets in by, and surely covers every token the Allow
// admits. Where any one of the three is not so, or not known, the Deny is not
// applied to that Allow, and the run still fails.
func TestADenyPassesTheGateOnlyWhereItSurelyRefusesTheAllow(t *testing.T) {
	const (
		github = "token.actions.githubusercontent.com"
		dotted = github + "."
		here   = "arn:aws:iam::111122223333:oidc-provider/"
		web    = `"Action":"sts:AssumeRoleWithWebIdentity"`
	)
	allow := func(provider string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"` + here + provider + `"},` + web + `}`
	}
	deny := func(principal, rest string) string {
		return `{"Effect":"Deny","Principal":{"Federated":"` + principal + `"},` + rest + `}`
	}
	for _, c := range []struct {
		name, statements string
		anyone, platform int
	}{
		{"all three", allow(dotted) + "," + deny(here+dotted, web), 0, 0},
		{"all three, by a pattern of actions", allow(dotted) + "," + deny(here+dotted, `"Action":"sts:AssumeRoleWith*"`), 0, 0},

		{"the name without the dot", allow(dotted) + "," + deny(here+github, web), 3, 3},
		{"the name with a slash", allow(dotted) + "," + deny(here+dotted+"/", web), 3, 3},
		{"the name in capitals", allow(dotted) + "," + deny(here+strings.ToUpper(dotted), web), 3, 3},
		{"the name in another account", allow(dotted) + "," + deny("arn:aws:iam::444455556666:oidc-provider/"+dotted, web), 3, 3},

		{"another action", allow(dotted) + "," + deny(here+dotted, `"Action":"sts:AssumeRole"`), 3, 3},
		{"every action but one", allow(dotted) + "," + deny(here+dotted, `"NotAction":"sts:AssumeRole"`), 3, 3},

		{"a condition on the request", allow(dotted) + "," + deny(here+dotted, web+`,"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}`), 3, 3},
		{"a condition on a key that may be another's", allow(dotted) + "," + deny(here+dotted, web+`,"Condition":{"StringLike":{"`+github+`:aud":"*"}}`), 3, 3},
		{"a condition on a claim nobody surveyed", allow(dotted) + "," + deny(here+dotted, web+`,"Condition":{"StringLike":{"`+dotted+`:aud":"*"}}`), 3, 3},
		{"a condition some tokens do not meet", allow(github) + "," + deny(here+github, web+`,"Condition":{"StringEquals":{"`+github+`:aud":"one"}}`), 0, 3},

		// the Deny is surely of the first Allow and may be of the second,
		// which stays open as it is beside no Deny
		{"a second Allow that may be the one denied", allow(dotted) + "," + deny(here+dotted, web) + "," + allow(github), 0, 3},
		{"a second Allow that may be the one denied, not plain", allow(github) + "," + deny(here+github, web) + "," + allow(dotted), 3, 3},
	} {
		policy := `{"Version":"2012-10-17","Statement":[` + c.statements + `]}`
		for _, gate := range []struct {
			place string
			code  int
		}{{"anyone", c.anyone}, {"platform", c.platform}} {
			if got := admitsGate(t, policy, "--fail-on", gate.place); got.code != gate.code {
				t.Errorf("%s, --fail-on %s: exit %d, want %d:\n%s", c.name, gate.place, got.code, gate.code, got.stdout)
			}
		}
	}
}

// TestASAMLLineCountsAsTheWidestRing: a SAML provider nobody declared
// holds no ring the document writes, and who it signs in is not read, so
// it meets even --fail-on anyone.
func TestASAMLLineCountsAsTheWidestRing(t *testing.T) {
	saml := filepath.Join(testdata, "policies", "27-saml-aud-from-the-recipient-field.json")
	for _, flags := range [][]string{{"--fail-on", "anyone"}, {"--fail-on", "anyone", "--fail-on-unknown"}, {"--fail-on-unknown"}} {
		if got := (invocation{args: append([]string{"admits", saml}, flags...)}).run(t); got.code != 3 {
			t.Errorf("a SAML provider nobody declared under %v: exit %d, want 3", flags, got.code)
		}
	}
}

// TestACloudServiceIsNotExactOnly: a role a cloud service assumes names
// the service in full, and who may make the service act is not in the
// document, so it meets no ring, however near the threshold, and is not
// exact. The service-linked roles every AWS account holds, and a Lambda
// function's role, pass --fail-on and fail --fail-on-unknown, or the CI
// example could never go green on a real account.
func TestACloudServiceIsNotExactOnly(t *testing.T) {
	bundle := filepath.Join(testdata, "bundles", "01-aws-service-linked-roles", "bundle.json")
	for flag, want := range map[string]int{"anyone": 0, "outsider": 0, "people": 0} {
		if got := admitsGate(t, oneService, "--fail-on", flag); got.code != want {
			t.Errorf("a Lambda role under --fail-on %s: exit %d, want %d\nstderr: %s", flag, got.code, want, got.stderr)
		}
		if got := (invocation{args: []string{"admits", "--bundle", bundle, "--fail-on", flag}}).run(t); got.code != want {
			t.Errorf("bundle 01 under --fail-on %s: exit %d, want %d\nstderr: %s", flag, got.code, want, got.stderr)
		}
	}
	if got := admitsGate(t, oneService, "--fail-on-unknown"); got.code != 3 {
		t.Errorf("a Lambda role under --fail-on-unknown: exit %d, want 3", got.code)
	}
	if got := (invocation{args: []string{"admits", "--bundle", bundle, "--fail-on-unknown"}}).run(t); got.code != 3 {
		t.Errorf("bundle 01 under --fail-on-unknown: exit %d, want 3", got.code)
	}
	// Beside the service, a grant that does meet the ring still trips it:
	// the service lends the role no pass.
	both := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"sts:AssumeRole"}]}`
	if got := admitsGate(t, both, "--fail-on", "outsider"); got.code != 3 {
		t.Errorf("a service beside a named outsider under --fail-on outsider: exit %d, want 3", got.code)
	}
}

// TestAnEmptyRingOfAnyoneNotExactIsNotExact pins the case of an empty,
// not exact ring that an AWS trust policy can produce: the ring of anyone holds no grant and is not exact when a
// cloud service is beside it, and --fail-on-unknown reads that row's state
// as well as the service line's. A ring other than anyone that holds no
// grant is always exact (internal/report/rings.go rowOf), so no answer
// was found where a row's state alone, with no grant admitted, trips it.
func TestAnEmptyRingOfAnyoneNotExactIsNotExact(t *testing.T) {
	got := admitsGate(t, oneService, "--json")
	if !strings.Contains(got.stdout, `"rings":[{"place":"anyone","label":"Anyone","state":"unknown","grantNumbers":[]`) {
		t.Fatalf("a Lambda role's ring of anyone is no longer empty and not exact; this test pins nothing:\n%s", got.stdout)
	}
	if got := admitsGate(t, oneService, "--fail-on-unknown", "--fail-on", "anyone"); got.code != 3 {
		t.Errorf("--fail-on-unknown beside --fail-on anyone: exit %d, want 3", got.code)
	}
}

// TestTheGateKeepsExit1And2: a document not read is still exit 1 with the
// gate set, a ring the gate does not name is exit 2 and so is a token
// beside it, since a token is admitted or not and has no ring.
func TestTheGateKeepsExit1And2(t *testing.T) {
	if got := admitsGate(t, "{", "--fail-on", "anyone"); got.code != 1 {
		t.Errorf("a document not read: exit %d, want 1", got.code)
	}
	for _, ring := range []string{"unknown", "saml", "service", "Anyone", ""} {
		got := admitsGate(t, namedAccount, "--fail-on", ring)
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "-fail-on") {
			t.Errorf("--fail-on %q: exit %d, stdout %q, stderr %q; want exit 2, nothing written, the flag named", ring, got.code, got.stdout, got.stderr)
		}
	}
	for _, flags := range [][]string{{"--fail-on", "anyone"}, {"--fail-on-unknown"}} {
		got := admitsGate(t, namedAccount, append(flags, "--token", `{"sub":"x"}`)...)
		if got.code != 2 || got.stdout != "" {
			t.Errorf("%v with --token: exit %d, stdout %q; want exit 2 and nothing written", flags, got.code, got.stdout)
		}
	}
}

// TestABundleFailsWhenAnyDoorMeetsTheGate: with --bundle, the command
// exits 3 when any role or door meets the gate, and writes every one.
func TestABundleFailsWhenAnyDoorMeetsTheGate(t *testing.T) {
	bundle := filepath.Join(testdata, "bundles", "02-near-misses", "bundle.json")
	plain := invocation{args: []string{"admits", "--bundle", bundle}}.run(t)
	if plain.code != 0 {
		t.Fatalf("without the gate: exit %d, want 0\nstderr: %s", plain.code, plain.stderr)
	}
	got := invocation{args: []string{"admits", "--bundle", bundle, "--fail-on", "people"}}.run(t)
	if got.code != 3 {
		t.Errorf("--fail-on people: exit %d, want 3", got.code)
	}
	if got.stdout != plain.stdout {
		t.Errorf("--fail-on changed the bundle's answers")
	}
}

// TestTheHelpShowsTheGate: the usage names both flags on a line of their
// own, for every form of admits, exit 3, and a CI example whose collect
// line does not end the job on a partial read.
func TestTheHelpShowsTheGate(t *testing.T) {
	got := invocation{args: []string{"admits", "-h"}}.run(t)
	for _, want := range []string{"cloudarq admits <any form above> [--fail-on <ring>] [--fail-on-unknown]\n", "  3  ", "cloudarq-collect aws > account.json || [ $? -eq 3 ]\n", "cloudarq admits --bundle account.json --fail-on outsider", "or doors was refused or capped fails every --fail-on", "and so does a SAML provider answered as not"} {
		if !strings.Contains(got.stderr, want) {
			t.Errorf("the usage does not say %q", want)
		}
	}
}

// rewritten writes the bundle at path, as edit changes it, to a file of
// its own, and gives back that file's path.
func rewritten(t *testing.T, path string, edit func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	edit(b)
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(to, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return to
}

// jsonAt is the JSON object a fixture holds.
func jsonAt(t *testing.T, path string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// gateCodes runs admits on args under each gate, and gives back the exit
// codes in the order of gates.
func gateCodes(t *testing.T, stdin string, args []string, gates ...[]string) []int {
	t.Helper()
	var codes []int
	for _, g := range gates {
		codes = append(codes, invocation{args: append(append([]string{"admits"}, args...), g...), stdin: stdin}.run(t).code)
	}
	return codes
}

var (
	onAnyone   = []string{"--fail-on", "anyone"}
	onOutsider = []string{"--fail-on", "outsider"}
	onYours    = []string{"--fail-on", "yours"}
	onPeople   = []string{"--fail-on", "people"}
	onUnknown  = []string{"--fail-on-unknown"}
)

// TestABundleWhoseListOfDoorsWasNotReadWholeMeetsEveryRing: a bundle whose
// list of roles, applications, managed identities or service accounts was
// refused or capped may lack any door at all, so nothing in it rules out
// anyone: it meets every ring, however few doors it holds, and is not
// exact. A refusal of some other list, which every Entra bundle's note on
// subscriptions is, meets no ring of itself.
func TestABundleWhoseListOfDoorsWasNotReadWholeMeetsEveryRing(t *testing.T) {
	refusal := func(call string) map[string]any {
		return map[string]any{"call": call, "on": "", "code": "AccessDenied", "message": "denied"}
	}
	aws := filepath.Join(testdata, "bundles", "07-refused", "bundle.json")
	azure := filepath.Join(testdata, "azure-bundles", "11-empty-tenant", "bundle.json")
	gcp := filepath.Join(testdata, "gcp-bundles", "11-empty-project", "bundle.json")
	gcpResource := filepath.Join(testdata, "gcp-bundles", "13-binding-on-a-resource", "bundle.json")
	gcpAssetsRefused := filepath.Join(testdata, "gcp-bundles", "09-cloud-asset-disabled", "bundle.json")
	azureVendors := filepath.Join(testdata, "azure-bundles", "33-vendors-not-placed", "bundle.json")
	azurePrincipalsRefused := filepath.Join(testdata, "azure-bundles", "24-principals-refused", "bundle.json")
	cases := []struct {
		name, bundle string
	}{
		{"an AWS account whose roles were refused", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = []any{}
			b["refused"] = append(b["refused"].([]any), map[string]any{"call": "iam:ListRoles", "code": "AccessDenied", "message": "denied"})
		})},
		{"an AWS account whose roles were capped", rewritten(t, aws, func(b map[string]any) {
			b["limits"] = []any{"iam:ListRoles was still truncated after 50 pages; IAM holds at most 5,000 roles in an account, so the collector stopped there"}
		})},
		{"an AWS account whose last page of roles says more follow", rewritten(t, aws, func(b map[string]any) {
			b["pages"].([]any)[0].(map[string]any)["IsTruncated"] = true
		})},
		{"an Entra tenant whose applications were refused", rewritten(t, azure, func(b map[string]any) {
			b["applications"] = map[string]any{"status": "refused", "items": []any{}}
			b["refused"] = []any{refusal("GET graph.microsoft.com/v1.0/applications")}
		})},
		{"an Entra tenant whose subscriptions were refused", rewritten(t, azure, func(b map[string]any) {
			b["subscriptions"] = map[string]any{"status": "refused", "items": []any{}}
			b["refused"] = []any{refusal("GET management.azure.com/subscriptions")}
		})},
		{"a Google Cloud project whose service accounts were refused", rewritten(t, gcp, func(b map[string]any) {
			b["serviceAccounts"] = map[string]any{"status": "refused", "items": []any{}}
			b["refused"] = []any{map[string]any{"call": "GET iam.googleapis.com/v1/projects/{project}/serviceAccounts", "on": "projects/acme-prod", "code": 403, "status": "PERMISSION_DENIED", "reason": "IAM_PERMISSION_DENIED", "domain": "googleapis.com", "service": "iam.googleapis.com", "permission": "iam.serviceAccounts.list", "why": ""}}
		})},
		// The search of the policies set on a project's resources lists
		// the resources that are doors; fixture 13's bucket is one, and
		// meets every ring, so a search refused, as fixture 09 writes it,
		// leaves anyone not ruled out.
		{"a Google Cloud project whose Cloud Asset search was refused", rewritten(t, gcpResource, func(b map[string]any) {
			refused := jsonAt(t, gcpAssetsRefused)
			b["assets"], b["refused"], b["limits"] = refused["assets"], refused["refused"], refused["limits"]
		})},
		// The list of service principals holds the vendors' applications,
		// which fixture 33 places with an outsider or anyone, so a list
		// refused, as fixture 24 writes it, or a bundle that holds none,
		// leaves anyone not ruled out.
		{"an Entra tenant whose service principals were refused", rewritten(t, azureVendors, func(b map[string]any) {
			refused := jsonAt(t, azurePrincipalsRefused)
			b["service_principals"], b["refused"] = refused["service_principals"], refused["refused"]
		})},
		{"an empty Entra tenant whose service principals were refused", rewritten(t, azure, func(b map[string]any) {
			refused := jsonAt(t, azurePrincipalsRefused)
			b["service_principals"], b["refused"] = refused["service_principals"], refused["refused"]
		})},
		{"an empty Entra tenant with no list of service principals", rewritten(t, azure, func(b map[string]any) {
			delete(b, "service_principals")
		})},
		{"an Entra tenant whose service principals were refused, fixture 24", azurePrincipalsRefused},
		{"an Entra tenant whose service principals were capped, fixture 25", filepath.Join(testdata, "azure-bundles", "25-principals-partial-at-cap", "bundle.json")},
		// An AWS bundle with no page of roles, and no refusal of the list,
		// holds no record of the account's roles at all, which the
		// collector never writes: it is read as a list not read whole.
		{"an AWS account with no pages", rewritten(t, aws, func(b map[string]any) {
			delete(b, "pages")
		})},
		{"an AWS account whose pages are null", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = nil
		})},
		{"an AWS account whose pages are empty", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = []any{}
		})},
		// A page with no list of roles, or a last page that does not say
		// whether more follow, records no more of the account's roles than
		// no page at all; the collector writes both on every page.
		{"an AWS account whose one page is empty", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = []any{map[string]any{}}
		})},
		{"an AWS account whose one page's roles are null", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = []any{map[string]any{"Roles": nil, "IsTruncated": false}}
		})},
		{"an AWS account whose one page is null", rewritten(t, aws, func(b map[string]any) {
			b["pages"] = []any{nil}
		})},
		{"an AWS account whose last page does not say whether more follow", rewritten(t, aws, func(b map[string]any) {
			delete(b["pages"].([]any)[0].(map[string]any), "IsTruncated")
		})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if plain := (invocation{args: []string{"admits", "--bundle", c.bundle}}).run(t); plain.code != 0 {
				t.Fatalf("without the gate: exit %d, want 0\nstderr: %s", plain.code, plain.stderr)
			}
			got := gateCodes(t, "", []string{"--bundle", c.bundle}, onAnyone, onOutsider, onPeople, onUnknown)
			if !slices.Equal(got, []int{3, 3, 3, 3}) {
				t.Errorf("--fail-on anyone, outsider, people, --fail-on-unknown: exits %v, want [3 3 3 3]", got)
			}
		})
	}
	// The refusal bundle 07 holds is of the AWS Organization, and the
	// empty tenant's note says its subscriptions may not all be listed:
	// neither is a list of doors. Bundle 07's break-glass trusts the
	// account read, whose principals' callers are not read, so it leaves
	// anyone not ruled out itself: it is taken out, so that the
	// refusal alone is gated.
	refusedOnly := rewritten(t, aws, func(b map[string]any) {
		page := b["pages"].([]any)[0].(map[string]any)
		page["Roles"] = slices.DeleteFunc(page["Roles"].([]any), func(r any) bool { return r.(map[string]any)["RoleName"] == "break-glass" })
	})
	if got := gateCodes(t, "", []string{"--bundle", aws}, onAnyone); got[0] != 3 {
		t.Errorf("%s under --fail-on anyone: exit %d, want 3, its break-glass not ruled out", aws, got[0])
	}
	for _, bundle := range []string{refusedOnly, azure, gcp} {
		if got := gateCodes(t, "", []string{"--bundle", bundle}, onAnyone); got[0] != 0 {
			t.Errorf("%s under --fail-on anyone: exit %d, want 0", bundle, got[0])
		}
	}
}

// TestACloudServiceThatHandsTheSessionOnIsAnyone: IAM Roles Anywhere hands
// the role's session to whoever holds a certificate its trust anchor
// accepts, and "*" on sts:AssumeRole alone admits every service, some of
// which do the same, so nothing read rules out anyone at all: each meets
// every ring and is not exact. A service that acts for itself alone still
// meets none.
func TestACloudServiceThatHandsTheSessionOnIsAnyone(t *testing.T) {
	rolesAnywhere := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"rolesanywhere.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession","sts:SetSourceIdentity"]}]}`
	anyService := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalAccount":"111122223333"}}}]}`
	everyService := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"*"},"Action":"sts:AssumeRole"}]}`
	for name, policy := range map[string]string{"IAM Roles Anywhere": rolesAnywhere, `"*" for one account`: anyService, `{"Service":"*"}`: everyService} {
		t.Run(name, func(t *testing.T) {
			got := gateCodes(t, policy, []string{"-"}, onAnyone, onOutsider, onYours, onPeople, onUnknown)
			if !slices.Equal(got, []int{3, 3, 3, 3, 3}) {
				t.Errorf("--fail-on anyone, outsider, yours, people, --fail-on-unknown: exits %v, want [3 3 3 3 3]", got)
			}
		})
	}
	if got := gateCodes(t, oneService, []string{"-"}, onAnyone, onPeople, onUnknown); !slices.Equal(got, []int{0, 0, 3}) {
		t.Errorf("a Lambda role under --fail-on anyone, people, --fail-on-unknown: exits %v, want [0 0 3]", got)
	}
}

// TestAnAnswerThatPlacesNothingNotKnownIsNotExact: a document with no
// statement, credential or provider places nobody, and the engine says who
// gets in is not known, so --fail-on-unknown fails on it in every dialect.
// It admits no grant, so it meets no ring. A door a bundle lists whole with
// no credential places nobody too, and that nobody signs in is known.
func TestAnAnswerThatPlacesNothingNotKnownIsNotExact(t *testing.T) {
	for _, c := range []struct{ dialect, document string }{
		{"aws", `{"Version":"2012-10-17","Statement":[]}`},
		{"azure", `[]`},
		{"azure", `{"value":[]}`},
		{"gcp", `[]`},
		{"gcp", `{}`},
	} {
		got := gateCodes(t, c.document, []string{"--dialect", c.dialect, "-"}, nil, onUnknown, onAnyone)
		if !slices.Equal(got, []int{0, 3, 0}) {
			t.Errorf("%s %s with no gate, --fail-on-unknown, --fail-on anyone: exits %v, want [0 3 0]", c.dialect, c.document, got)
		}
	}
	// Bundle 09 holds an application Microsoft listed no credential on,
	// beside one exact outsider. Read whole, with no refusal and no note,
	// which --fail-on-unknown reads apart, nothing in it is not exact.
	doorless := filepath.Join(testdata, "azure-bundles", "09-applications-partial", "bundle.json")
	if !strings.Contains((invocation{args: []string{"admits", "--bundle", doorless}}).run(t).stdout, "Nobody can sign in as this application") {
		t.Fatalf("bundle 09 no longer holds a door with no credential; this case pins nothing")
	}
	whole := rewritten(t, doorless, func(b map[string]any) {
		b["applications"].(map[string]any)["status"] = "read"
		b["refused"], b["limits"] = []any{}, []any{}
	})
	if got := gateCodes(t, "", []string{"--bundle", whole}, onUnknown); got[0] != 0 {
		t.Errorf("a tenant whose door with no credential places nobody, under --fail-on-unknown: exit %d, want 0", got[0])
	}
}

// identityCenterBundle is bundle 09 with one role IAM Identity Center made,
// trusting the account's own Identity Center provider, which the engine
// recognises as the account's own sign-in.
func identityCenterBundle(t *testing.T) string {
	const provider = "arn:aws:iam::123456789012:saml-provider/AWSSSO_0123456789abcdef_DO_NOT_DELETE"
	return rewritten(t, filepath.Join(testdata, "bundles", "09-no-organization", "bundle.json"), func(b map[string]any) {
		page := b["pages"].([]any)[0].(map[string]any)
		page["Roles"] = []any{map[string]any{
			"Path":                     "/aws-reserved/sso.amazonaws.com/",
			"RoleName":                 "AWSReservedSSO_AdministratorAccess_0123456789abcdef",
			"RoleId":                   "AROAEXAMPLESSOADMIN",
			"Arn":                      "arn:aws:iam::123456789012:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0123456789abcdef",
			"CreateDate":               "2024-01-02T03:04:05Z",
			"AssumeRolePolicyDocument": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":["sts:AssumeRoleWithSAML","sts:TagSession"],"Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`,
			"MaxSessionDuration":       3600,
		}}
	})
}

// TestYourOwnSignInIsYourPeopleNotAnyone: a role IAM Identity Center made
// lets in the account's own people, whom the engine places in the ring of
// your people; who the provider signs in is not read, so the place is not
// exact, and the ring of anyone is left not ruled out for that reason
// alone. It meets the ring of your people and no ring beyond it, and is
// not exact, so the CI example passes an account that uses Identity
// Center. A provider declared as yours on one policy reads the same.
func TestYourOwnSignInIsYourPeopleNotAnyone(t *testing.T) {
	bundle := identityCenterBundle(t)
	if out := (invocation{args: []string{"admits", "--bundle", bundle}}).run(t).stdout; !strings.Contains(out, "Your people can assume this role") {
		t.Fatalf("the Identity Center role is no longer placed with your people; this test pins nothing:\n%s", out)
	}
	want := []int{0, 0, 0, 3, 3}
	if got := gateCodes(t, "", []string{"--bundle", bundle}, onAnyone, onOutsider, onYours, onPeople, onUnknown); !slices.Equal(got, want) {
		t.Errorf("the Identity Center bundle under --fail-on anyone, outsider, yours, people, --fail-on-unknown: exits %v, want %v", got, want)
	}
	const provider = "arn:aws:iam::111122223333:saml-provider/corp"
	declared := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}]}`
	if got := gateCodes(t, declared, []string{"-", "--owner", "saml:" + provider}, onAnyone, onOutsider, onYours, onPeople, onUnknown); !slices.Equal(got, want) {
		t.Errorf("a SAML provider declared as yours under --fail-on anyone, outsider, yours, people, --fail-on-unknown: exits %v, want %v", got, want)
	}
	// Undeclared, the same provider is SAML sign-ins nobody declared, which
	// count as anyone.
	if got := gateCodes(t, declared, []string{"-"}, onAnyone); got[0] != 3 {
		t.Errorf("the provider undeclared under --fail-on anyone: exit %d, want 3", got[0])
	}
}

// TestASAMLProviderAnsweredNoStillCountsAsAnyone: answering that a SAML
// provider is not yours says whose it is, not whom it signs in, which is
// set in its metadata. Its sign-ins are placed with a named outsider, not
// known, and the ring of anyone stays not ruled out, so the gate reads
// them as it read the provider nobody answered: they meet even --fail-on
// anyone. Beside a provider declared as yours, whose people meet the ring
// of people alone, the one answered no still meets anyone.
func TestASAMLProviderAnsweredNoStillCountsAsAnyone(t *testing.T) {
	const theirs, ours = "arn:aws:iam::111122223333:saml-provider/vendor", "arn:aws:iam::111122223333:saml-provider/corp"
	statement := func(provider string) string {
		return `{"Effect":"Allow","Principal":{"Federated":"` + provider + `"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`
	}
	alone := `{"Version":"2012-10-17","Statement":[` + statement(theirs) + `]}`
	both := `{"Version":"2012-10-17","Statement":[` + statement(theirs) + `,` + statement(ours) + `]}`
	answered := []string{"-", "--owner", "not:saml:" + theirs}
	out := admitsGate(t, alone, append(answered[1:], "--json")...).stdout
	if !strings.Contains(out, `"place":"outsider","state":"unknown","basis":"saml-provider"`) {
		t.Fatalf("the provider answered no is no longer placed with a named outsider; this test pins nothing:\n%s", out)
	}
	if !strings.Contains(out, `"rings":[{"place":"anyone","label":"Anyone","state":"unknown","grantNumbers":[]`) {
		t.Errorf("answered no, the ring of anyone is ruled out:\n%s", out)
	}
	want := []int{3, 3, 3, 3, 3}
	if got := gateCodes(t, alone, answered, onAnyone, onOutsider, onYours, onPeople, onUnknown); !slices.Equal(got, want) {
		t.Errorf("a SAML provider answered no under --fail-on anyone, outsider, yours, people, --fail-on-unknown: exits %v, want %v", got, want)
	}
	if got := gateCodes(t, both, append(answered, "--owner", "saml:"+ours), onAnyone, onUnknown); !slices.Equal(got, []int{3, 3}) {
		t.Errorf("a SAML provider answered no beside one declared as yours under --fail-on anyone, --fail-on-unknown: exits %v, want [3 3]", got)
	}
}

// TestANoAboutTheOrganizationOfTheAccountReadMovesNoGate: bundle 04's
// account sits in o-exampleorgid, which may be a reseller's, so a No about
// that Organization is read. It says the Organization is another
// company's and answers for none of its accounts: each door alone meets
// every gate with the No as it does without, the door of anyone in the
// Organization meeting --fail-on outsider and never --fail-on anyone, since
// no cloud service meets its condition, and the account's own door pinned to the Organization still
// the reader's, meeting no ring past yours.
func TestANoAboutTheOrganizationOfTheAccountReadMovesNoGate(t *testing.T) {
	path, _ := bundleCase(t, "04-member-account")
	for _, principal := range []string{"*", "arn:aws:iam::123456789012:root", "arn:aws:iam::444455556666:root"} {
		trust := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-exampleorgid"}}}]}`
		bundle := rewritten(t, path, func(b map[string]any) {
			b["pages"] = []any{map[string]any{"Roles": []any{map[string]any{
				"Path": "/", "RoleName": "in-organization", "RoleId": "AROAEXAMPLEINORG", "Arn": "arn:aws:iam::123456789012:role/in-organization",
				"CreateDate": "2024-01-02T03:04:05Z", "AssumeRolePolicyDocument": trust, "MaxSessionDuration": 3600,
			}}, "IsTruncated": false}}
		})
		gates := [][]string{onAnyone, onOutsider, onYours, onPeople, onUnknown}
		want := gateCodes(t, "", []string{"--bundle", bundle}, gates...)
		if got := gateCodes(t, "", []string{"--bundle", bundle, "--owner", "not:aws:o-exampleorgid"}, gates...); !slices.Equal(got, want) {
			t.Errorf("%s in o-exampleorgid, the Organization answered no, under --fail-on anyone, outsider, yours, people, --fail-on-unknown: exits %v, want %v, as unanswered", principal, got, want)
		}
		if principal == "*" && (want[0] != 0 || want[1] != 3) {
			t.Errorf("anyone in o-exampleorgid under --fail-on anyone, outsider: exits %d, want 0 and 3", want[:2])
		}
	}
}

// TestFailOnIsGivenOnce: a second --fail-on would loosen or tighten the
// gate silently, whichever came last, so it is refused as a command line
// not understood, whatever the two rings, and nothing is written.
func TestFailOnIsGivenOnce(t *testing.T) {
	for _, rings := range [][2]string{{"people", "anyone"}, {"anyone", "people"}, {"outsider", "outsider"}} {
		got := admitsGate(t, namedAccount, "--fail-on", rings[0], "--fail-on", rings[1])
		if got.code != 2 || got.stdout != "" || !strings.Contains(got.stderr, "-fail-on") {
			t.Errorf("--fail-on %s --fail-on %s: exit %d, stdout %q, stderr %q; want exit 2, nothing written, the flag named", rings[0], rings[1], got.code, got.stdout, got.stderr)
		}
	}
}

// TestTheGateReadsTheEnginesRings: the rings --fail-on takes are the
// engine's, every one of them by its name, and the words that refuse
// another name list them in the engine's order from the outermost.
func TestTheGateReadsTheEnginesRings(t *testing.T) {
	var names []string
	for p := ring.Anyone; p.Ring(); p++ {
		names = append(names, p.String())
		if got := admitsGate(t, namedAccount, "--fail-on", p.String()); got.code == 2 {
			t.Errorf("--fail-on %s is refused: %s", p, got.stderr)
		}
	}
	got := admitsGate(t, namedAccount, "--fail-on", "nobody")
	want := "the rings are " + strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	if !strings.Contains(got.stderr, want) {
		t.Errorf("the refusal does not say %q: %s", want, got.stderr)
	}
}

// TestAnAWSBundleWhosePagesDoNotHoldItsRolesSaysSo: pages that do not
// hold the account's list of roles whole, which no refusal or limit of the
// collector says, are said on standard error, so a gate they trip gives
// its reason; a bundle the collector wrote whole says nothing of it.
func TestAnAWSBundleWhosePagesDoNotHoldItsRolesSaysSo(t *testing.T) {
	const said = "does not hold the account's whole list of roles"
	aws := filepath.Join(testdata, "bundles", "07-refused", "bundle.json")
	for name, edit := range map[string]func(map[string]any){
		"no pages":    func(b map[string]any) { delete(b, "pages") },
		"empty pages": func(b map[string]any) { b["pages"] = []any{} },
		"a null page": func(b map[string]any) { b["pages"] = []any{nil} },
	} {
		t.Run(name, func(t *testing.T) {
			got := (invocation{args: []string{"admits", "--bundle", rewritten(t, aws, edit), "--fail-on", "anyone"}}).run(t)
			if got.code != 3 || strings.Count(got.stderr, said) != 1 {
				t.Errorf("exit %d, stderr %q: want 3 and %q said once", got.code, got.stderr, said)
			}
		})
	}
	if got := (invocation{args: []string{"admits", "--bundle", aws}}).run(t); strings.Contains(got.stderr, said) {
		t.Errorf("bundle 07, its roles read whole: stderr %q says %q", got.stderr, said)
	}
}
