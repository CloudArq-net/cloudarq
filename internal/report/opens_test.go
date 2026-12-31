package report

import (
	"strings"
	"testing"

	plans "github.com/CloudArq-net/cloudarq/internal/parse/terraform"
	"github.com/CloudArq-net/cloudarq/internal/ring"
)

// A policy marked as sensitive on either side is printed of neither, the
// caller that no longer gets in among what isn't.
func TestAPlansSensitivePolicyIsPrintedOfNeitherSide(t *testing.T) {
	trusts := func(owner string) string {
		return `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity",` +
			`"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:` + owner + `/*"}}}]}`
	}
	role := func(before, after bool) plans.Changes {
		return plans.Changes{Resources: 1, Roles: []plans.RoleChange{{Address: "aws_iam_role.deploy",
			Before: plans.TrustPolicy{Policy: trusts("quietowner"), Sensitive: before}, After: plans.TrustPolicy{Policy: trusts("otherowner"), Sensitive: after}}}}
	}
	for _, sides := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		check, err := CheckPlan(role(sides[0], sides[1]), nil, ring.Yours)
		if text := check.Text(); err != nil || !check.Opens || strings.Contains(text, "quietowner") || strings.Contains(text, "otherowner") {
			t.Errorf("sensitive before and after %v: %v\n%s", sides, err, text)
		}
	}
	check, _ := CheckPlan(role(false, false), nil, ring.Yours)
	if text := check.Text(); !strings.Contains(text, "quietowner") || !strings.Contains(text, "otherowner") {
		t.Errorf("with nothing sensitive both callers are printed:\n%s", text)
	}
}

// What the plan writes can't move the terminal it is printed on.
func TestAPlanPrintsNoControlCharacter(t *testing.T) {
	check, err := CheckPlan(plans.Changes{Others: []plans.Resource{{Address: "a\x1b[2Jb", Type: "awscc_iam_role"}}}, nil, ring.Yours)
	if text := check.Text(); err != nil || strings.Contains(text, "\x1b") {
		t.Errorf("%v\n%q", err, text)
	}
}

// What row 40 names, of the roles no plan holds: a role that lets in anyone,
// or a whole platform, before the change and after it.
func TestARoleOpenBeforeAndAfterIsNamed(t *testing.T) {
	of := func(statements ...string) plans.TrustPolicy {
		return plans.TrustPolicy{Policy: `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`}
	}
	github := func(effect, condition string) string {
		return `{"Effect":"` + effect + `","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{` +
			strings.ReplaceAll(condition, "@", "token.actions.githubusercontent.com:") + `}}`
	}
	aws := func(effect, principal, more string) string {
		return `{"Effect":"` + effect + `","Principal":` + principal + `,"Action":"sts:AssumeRole"` + more + `}`
	}
	const aud = `"StringEquals":{"@aud":"sts.amazonaws.com"}`
	const dated = `"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}`
	const other, third = `{"AWS":"444455556666"}`, `{"AWS":"777788889999"}`
	anyone, whole := aws("Allow", `"*"`, ""), github("Allow", aud)
	elsewhere := strings.ReplaceAll(github("Deny", dated), "token.actions.githubusercontent.com", "app.terraform.io")
	named := func(statement string) string { return strings.Replace(statement, "{", `{"Sid":"B",`, 1) }
	google := aws("Allow", `{"Federated":"accounts.google.com"}`, "")
	google = strings.Replace(google, "sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", 1)
	sensitive := of(whole)
	sensitive.Sensitive = true
	for _, c := range []struct {
		name          string
		before, after plans.TrustPolicy
		forgotten     bool
		// named are the answers the role is named with, in order.
		named, says string
	}{
		{name: "anyone, unchanged", before: of(anyone), after: of(anyone), named: "still open", says: "Anyone on AWS can assume this role;"},
		{name: "anyone becomes a whole platform", before: of(whole, anyone), after: of(whole), named: "still open", says: "Anyone on GitHub can assume this role;"},
		{name: "it stays open and a company comes in beside", before: of(whole), after: of(whole, aws("Allow", other, "")), named: "opens, still open", says: "Anyone on GitHub can assume this role;"},
		{name: "it stays open and it can't be told of the rest", before: of(whole, aws("Allow", other, `,"Condition":{`+dated+`}`)), after: of(whole, aws("Allow", other, "")), named: "can't tell, still open"},
		{name: "one platform goes and another comes", before: of(anyone), after: of(whole), named: "opens"},
		{name: "open twice over", before: of(whole, named(whole)), after: of(whole, named(whole)), named: "still open", says: "still open  aws_iam_role.deploy\n  Anyone on GitHub can assume this role; no condition confines its tokens to one owner.\n\n"},
		{name: "it stays open and a service comes in", before: of(whole), after: of(whole, aws("Allow", `{"Service":"lambda.amazonaws.com"}`, "")), named: "passes, still open"},
		{name: "it may be open, and it isn't shown", before: of(google), after: of(google)},
		{name: "forgotten, it stays as it is", before: of(whole), after: of(whole), forgotten: true, named: "passes, still open"},
		{name: "marked as sensitive", before: sensitive, after: sensitive, named: "still open", says: itsHidden},
		{name: "a new role", before: plans.TrustPolicy{None: true}, after: of(whole), named: "opens"},
		{name: "deleted", before: of(whole), after: plans.TrustPolicy{None: true}},
		{name: "what it trusts now isn't read", before: plans.TrustPolicy{Policy: "{"}, after: of(whole), named: "can't tell"},
		{name: "not read, and unchanged", before: plans.TrustPolicy{Policy: "{"}, after: plans.TrustPolicy{Policy: "{"}},
		{name: "a company by its name", before: of(aws("Allow", other, "")), after: of(aws("Allow", other, ""))},
		{name: "a company fewer", before: of(aws("Allow", other, ""), aws("Allow", third, "")), after: of(aws("Allow", other, ""))},
		{name: "open under a condition not read", before: of(github("Allow", aud+","+dated)), after: of(github("Allow", aud+","+dated))},
		{name: "open past a Deny not read", before: of(whole, github("Deny", dated)), after: of(whole, github("Deny", dated))},
		{name: "open past a Deny on another platform", before: of(whole, elsewhere), after: of(whole, elsewhere), named: "still open"},
		{name: "open past a Deny on one owner", before: of(whole, github("Deny", `"StringLike":{"@sub":"repo:acme/*"}`)), after: of(whole, github("Deny", `"StringLike":{"@sub":"repo:acme/*"}`)), named: "still open"},
		{name: "open and all refused", before: of(whole, github("Deny", aud)), after: of(whole, github("Deny", aud))},
	} {
		t.Run(c.name, func(t *testing.T) {
			check, err := CheckPlan(plans.Changes{Resources: 1, Roles: []plans.RoleChange{{Address: "aws_iam_role.deploy", Account: "111122223333", Forgotten: c.forgotten, Before: c.before, After: c.after}}}, nil, ring.Yours)
			if err != nil {
				t.Fatal(err)
			}
			var answers []string
			for _, d := range check.doors {
				answers = append(answers, d.answer)
			}
			text := check.Text()
			if got := strings.Join(answers, ", "); got != c.named || !strings.Contains(text, c.says) {
				t.Errorf("named %q, want %q and %q in\n%s", got, c.named, c.says, text)
			}
			if still := strings.Contains(c.named, "still open"); still != strings.Contains(text, " 1 role was open before it and stays open.\n") {
				t.Errorf("the first line and the door don't agree\n%s", text)
			}
			if c.says == itsHidden && strings.Contains(text, "GitHub") {
				t.Errorf("who gets in is printed\n%s", text)
			}
		})
	}
}

// A caller that gets in, and whose ring isn't shown to be the one asked
// about, is printed and is no door to that ring: the first line would say of
// anyone what is known of a platform.
func TestADoorWhoseRingIsNotKnownIsNotCountedForOne(t *testing.T) {
	const google = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"accounts.google.com"},"Action":"sts:AssumeRoleWithWebIdentity"}]}`
	for at, first := range map[ring.Place]string{
		ring.Anyone:   "No new door to anyone at all was found, but not everything in this plan could be checked.\n",
		ring.Platform: "This change opens 1 door to a whole platform or beyond.\n",
		ring.Yours:    "This change opens 1 door.\n",
	} {
		check, err := CheckPlan(plans.Changes{Resources: 1, Roles: []plans.RoleChange{{Address: "aws_iam_role.new", Before: plans.TrustPolicy{None: true}, After: plans.TrustPolicy{Policy: google}}}}, nil, at)
		text := check.Text()
		if err != nil || !strings.HasPrefix(text, first) || check.Opens == check.CannotTell || !strings.Contains(text, "Anyone on Google could assume this role;") || !strings.Contains(text, getsInNow) || strings.Contains(text, "Nobody new was found") {
			t.Errorf("counting from %v: %v, want %q first in\n%s", at, err, first, text)
		}
	}
}

// Of a provider the plan makes, what row 41 says of a role that trusts it by
// now, where no plan in testdata holds the case.
func TestARoleThatTrustsAProviderThePlanMakes(t *testing.T) {
	through := func(effect, provider, condition string) string {
		return `{"Effect":"` + effect + `","Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/` + provider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"` + provider + `:sub":"` + condition + `"}}}`
	}
	of := func(statements ...string) plans.TrustPolicy {
		return plans.TrustPolicy{Policy: `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`}
	}
	const hub, account = "token.actions.githubusercontent.com", `{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}`
	const trusts, anyone = "It trusts aws_iam_openid_connect_provider.made, which this plan makes.", `{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`
	acme, all, app := through("Allow", hub, "repo:acme/*"), through("Allow", hub, "*"), through("Allow", hub, "repo:acme/app:*")
	for _, c := range []struct {
		name          string
		before, after plans.TrustPolicy
		forgotten     bool
		at            ring.Place
		makes         string // "" is GitHub's address
		named         string
		says, never   string
	}{
		{name: "unchanged", before: of(acme), after: of(acme), named: "can't tell", says: trusts},
		{name: "another address", before: of(acme), after: of(acme), makes: "oidc-provider/gitlab.com", never: trusts},
		{name: "the address in other letters", before: of(acme), after: of(acme), makes: "oidc-provider/Token.actions.githubusercontent.com", named: "can't tell", says: trusts},
		{name: "a door opens beside it", before: of(app), after: of(app, account), named: "opens", never: trusts},
		{name: "a door opens beside it, and it let in more by the provider", before: of(acme), after: of(app, account), named: "opens", never: getsInLess},
		{name: "a whole platform, by it alone", before: of(all), after: of(all), named: "can't tell", says: trusts, never: "stays open"},
		{name: "a whole platform by it, and another beside", before: of(all, anyone), after: of(all, anyone), named: "can't tell, still open", says: "Anyone on AWS can", never: "Anyone on GitHub"},
		{name: "forgotten", before: of(acme), after: of(acme), forgotten: true, named: "can't tell", says: trusts},
		{name: "whom it lets in doesn't count", before: of(acme), after: of(acme), at: ring.Platform, named: "passes", says: trusts},
		{name: "it can't be told of it already", before: of(app), after: of(app, strings.Replace(account, `"sts:AssumeRole"`, `"sts:AssumeRole","Condition":{"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`, 1)), named: "can't tell", says: trusts},
		{name: "it can't be told of it already, and whom it lets in doesn't count", before: of(acme), at: ring.Platform, after: of(acme, strings.Replace(anyone, `"sts:AssumeRole"`, `"sts:AssumeRole","Condition":{"DateLessThan":{"aws:CurrentTime":"2030-01-01T00:00:00Z"}}`, 1)), named: "can't tell", says: trusts},
		{name: "a role that isn't there yet", before: plans.TrustPolicy{None: true}, after: of(acme), at: ring.Platform, named: "passes", never: trusts},
		{name: "a role that is deleted", before: of(acme), after: plans.TrustPolicy{None: true}, never: trusts},
		{name: "a Deny on it", before: of(account, through("Deny", hub, "repo:acme/*")), after: of(account, through("Deny", hub, "repo:acme/*")), never: trusts},
		{name: "not read, and it names it", before: plans.TrustPolicy{Policy: `{"x":"oidc-provider/` + hub + `"}`}, after: plans.TrustPolicy{Policy: `{"x":"oidc-provider/` + hub + `"}`}, named: "can't tell",
			says: "Its trust policy can't be read here, and it names aws_iam_openid_connect_provider.made, which this plan makes."},
		{name: "not read, and it doesn't", before: plans.TrustPolicy{Policy: `{"x":1}`}, after: plans.TrustPolicy{Policy: `{"x":1}`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			at := ring.Yours
			if c.at != 0 {
				at = c.at
			}
			makes := "oidc-provider/" + hub
			if c.makes != "" {
				makes = c.makes
			}
			check, err := CheckPlan(plans.Changes{Resources: 2, Providers: []plans.ProviderChange{{Address: "aws_iam_openid_connect_provider.made", New: true, Makes: makes}},
				Roles: []plans.RoleChange{{Address: "aws_iam_role.deploy", Account: "111122223333", Forgotten: c.forgotten, Before: c.before, After: c.after}}}, nil, at)
			if err != nil {
				t.Fatal(err)
			}
			var answers []string
			for _, d := range check.doors {
				if d.address == "aws_iam_role.deploy" {
					answers = append(answers, d.answer)
				}
			}
			text := check.Text()
			if got := strings.Join(answers, ", "); got != c.named || !strings.Contains(text, c.says) || c.never != "" && strings.Contains(text, c.never) {
				t.Errorf("named %q, want %q, with %q and without %q in\n%s", got, c.named, c.says, c.never, text)
			}
			if !check.CannotTell { // of the roles outside the plan
				t.Errorf("all of it is told\n%s", text)
			}
		})
	}
}

// A provider that gets a name the plan doesn't say may get the one a role
// outside it or in it trusts.
func TestAProviderWhoseNewNameIsNotSaid(t *testing.T) {
	check, err := CheckPlan(plans.Changes{Resources: 1, Providers: []plans.ProviderChange{{Address: "aws_iam_saml_provider.people", Renamed: true, MakesUnread: "name"}}}, nil, ring.Yours)
	if text := check.Text(); err != nil || !check.CannotTell || !strings.Contains(text, "can't tell  aws_iam_saml_provider.people\n  The plan doesn't say its name, so which roles trust it isn't known.\n") {
		t.Errorf("%v\n%s", err, text)
	}
}
