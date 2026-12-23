package report

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A user IAM lets be renamed: a Principal element that names it follows it
// to its new name, and no page says that a condition on aws:PrincipalArn
// does (the parser cites them, internal/parse/aws/named.go). So who gets in
// is read against every name the user may have.
const (
	userX = "arn:aws:iam::" + three + ":user/x"
	userY = "arn:aws:iam::" + three + ":user/y"
	users = "arn:aws:iam::" + three + ":user/"
	roleX = "arn:aws:iam::" + three + ":role/x"
	roleY = "arn:aws:iam::" + three + ":role/y"
	owner = "arn:aws:iam::" + three + ":root"
	sessX = "arn:aws:sts::" + three + ":assumed-role/x/s"
	fedX  = "arn:aws:sts::" + three + ":federated-user/x"
)

// allowIf is an Allow of one AWS principal under condition, "" for none.
func allowIf(principal, condition string) string {
	if condition != "" {
		condition = `,"Condition":` + condition
	}
	return `{"Effect":"Allow","Principal":{"AWS":"` + principal + `"},"Action":"sts:AssumeRole"` + condition + `}`
}

// denyOf is a Deny of one AWS principal under condition, "" for none.
func denyOf(principal, condition string) string {
	return strings.Replace(allowIf(principal, condition), "Allow", "Deny", 1)
}

// arnIs is a condition on aws:PrincipalArn alone.
func arnIs(operator string, values ...string) string {
	return `{"` + operator + `":{"aws:PrincipalArn":["` + strings.Join(values, `","`) + `"]}}`
}

// What each policy says of a named outsider: that it can assume the role,
// that it could, which leaves it not ruled out, or that nobody does.
const (
	outsiderCan   = "A named outsider can assume this role."
	outsiderCould = "Not ruled out: a named outsider."
	outsiderNone  = "Nothing outside your company can assume this role."
	// beside the cloud services an Allow of any principal lets in
	withServices = "Not ruled out: a named outsider; cloud services can assume it."
)

// exceptOf is a Deny of every principal but the ones its NotPrincipal names.
func exceptOf(principal string) string {
	return strings.Replace(denyOf(principal, ""), "Principal", "NotPrincipal", 1)
}

// renamed are policies that name an IAM user by its Principal and by its
// ARN, with the headline of each.
var renamed = []struct {
	name       string
	statements []string
	headline   string
}{
	{"a Deny of the one name", []string{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX))}, outsiderCould},
	{"a Deny of the one name by a pattern without a wildcard", []string{allowIf(userX, ""), denyAll(arnIs("StringLike", userX))}, outsiderCould},
	{"an Allow that asks for another name", []string{allowIf(userX, arnIs("StringEquals", userY))}, outsiderCould},
	{"an Allow that asks for names under a path", []string{allowIf(userX, arnIs("StringLike", users+"team/*"))}, outsiderCould},
	{"an Allow that asks for either of two other names", []string{allowIf(userX, arnIs("StringEquals", userY, users+"z"))}, outsiderCould},
	{"an Allow that asks for its own name, beside a Deny of all but another", []string{allowIf(userX, arnIs("StringEquals", userX)), denyAll(arnIs("StringNotEquals", userY))}, outsiderNone},
	{"a Deny of all but another name or an organisation", []string{allowIf(userX, ""), sparesOnly(nil, []string{userY}, []string{"o-a1b2c3d4e5"})}, outsiderCould},
	{"an Allow that asks for its own name", []string{allowIf(userX, arnIs("StringEquals", userX))}, outsiderCan},
	{"an Allow alone", []string{allowIf(userX, "")}, outsiderCan},
	{"a Deny of every user", []string{allowIf(userX, ""), denyAll(arnIs("StringLike", users+"*"))}, outsiderNone},
	{"a Deny of the account", []string{allowIf(userX, ""), denyAll(`{"StringEquals":{"aws:PrincipalAccount":"` + three + `"}}`)}, outsiderNone},
	{"a Deny whose Principal is the user", []string{allowIf(userX, ""), denyOf(userX, "")}, outsiderNone},
	{"a Deny whose Principal is another user", []string{allowIf(userX, ""), denyOf(userY, "")}, outsiderCan},
	{"a Deny of all but its name", []string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userX))}, outsiderCan},
	{"a Deny of all but another name", []string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userY))}, outsiderCould},
	{"a role a Deny names", []string{allowIf(roleX, ""), denyAll(arnIs("StringEquals", roleX))}, outsiderNone},
	{"any principal beside a Deny whose Principal is the user", []string{allowIf("*", ""), denyOf(userX, "")}, "Anyone on AWS can assume this role; so can cloud services."},
	{"any principal of the name beside a Deny whose Principal is the user", []string{allowIf("*", arnIs("StringEquals", userX)), denyOf(userX, "")}, withServices},
	{"two users, one of whose names a Deny lists", []string{allowOf(`"` + userX + `","` + userY + `"`), denyAll(arnIs("StringEquals", userX))}, outsiderCan},
	{"an Allow that asks for a role", []string{allowIf(userX, arnIs("StringLike", "arn:aws:iam::"+three+":role/*"))}, outsiderNone},

	{"a name under a path", []string{allowIf(users+"team/x", ""), denyAll(arnIs("StringEquals", users+"team/x"))}, outsiderCould},
	{"every name under a path", []string{allowIf(users+"team/x", ""), denyAll(arnIs("StringLike", users+"team/*"))}, outsiderCould},
	{"another partition's user", []string{allowIf("arn:aws-cn:iam::"+three+":user/x", ""), denyAll(arnIs("StringEquals", "arn:aws-cn:iam::"+three+":user/x"))}, outsiderCould},
	{"an Allow that asks for another partition", []string{allowIf(userX, arnIs("StringLike", "arn:aws-cn:iam::"+three+":user/*"))}, outsiderNone},
	{"an Allow that asks for another account", []string{allowIf(userX, arnIs("StringEquals", "arn:aws:iam::"+one+":user/x"))}, outsiderNone},
	{"a user and a role a Deny lists", []string{allowOf(`"` + userX + `","` + roleX + `"`), denyAll(arnIs("StringEquals", userX, roleX))}, outsiderCould},
	{"two users a Deny lists", []string{allowOf(`"` + userX + `","` + userY + `"`), denyAll(arnIs("StringEquals", userX, userY))}, outsiderCould},
	{"StringEqualsIfExists", []string{allowIf(userX, ""), denyAll(arnIs("StringEqualsIfExists", userX))}, outsiderCan},
	{"ForAnyValue", []string{allowIf(userX, ""), denyAll(arnIs("ForAnyValue:StringEquals", userX))}, outsiderCan},
	{"ArnLike", []string{allowIf(userX, ""), denyAll(arnIs("ArnLike", userX))}, outsiderCan},
	{"ArnEquals", []string{allowIf(userX, ""), denyAll(arnIs("ArnEquals", userX))}, outsiderCan},
	{"StringEqualsIgnoreCase", []string{allowIf(userX, ""), denyAll(arnIs("StringEqualsIgnoreCase", userX))}, outsiderCan},
	{"ArnNotEquals of another name", []string{allowIf(userX, ""), denyAll(arnIs("ArnNotEquals", userY))}, outsiderCould},
	{"StringNotLike of other names", []string{allowIf(userX, ""), denyAll(arnIs("StringNotLike", users+"y*"))}, outsiderCould},
	{"a Deny of all but a role", []string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", roleX))}, outsiderNone},
	{"a Deny of all but another name or its account", []string{allowIf(userX, ""), sparesOnly([]string{three}, []string{userY}, nil)}, outsiderCan},
	{"a Deny of all but another name or another account", []string{allowIf(userX, ""), sparesOnly([]string{one}, []string{userY}, nil)}, outsiderCould},
	{"two Denies of a name each", []string{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX)), denyAll(arnIs("StringEquals", userY))}, outsiderCould},
	{"a Deny of the name and one of every user", []string{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX)), denyAll(arnIs("StringLike", users+"?*"))}, outsiderNone},
	{"a Deny of all but a name beside a Deny of that name, which is not proven", []string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userY)), denyAll(arnIs("StringEquals", userY))}, outsiderCould},
	{"Denies of all but a name each, which is not proven", []string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userX)), denyAll(arnIs("StringNotEquals", userY))}, outsiderCould},
	{"an Allow that asks for a name a Deny refuses", []string{allowIf(userX, arnIs("StringEquals", userY)), denyAll(arnIs("StringEquals", userY))}, outsiderNone},
	{"a Deny of the user while it has the name", []string{allowIf(userX, ""), denyOf(userX, arnIs("StringEquals", userX))}, outsiderCould},
	{"a Deny of another user while it has the name", []string{allowIf(userX, ""), denyOf(userY, arnIs("StringEquals", userX))}, outsiderCan},
	{"a Deny of the account's callers of the name", []string{allowIf(userX, ""), denyOf(three, arnIs("StringEquals", userX))}, outsiderCould},
	{"a Deny of the name in the account", []string{allowIf(userX, ""), denyAll(`{"StringEquals":{"aws:PrincipalArn":"` + userX + `","aws:PrincipalAccount":"` + three + `"}}`)}, outsiderCould},
	{"an Allow of the account's callers of the name", []string{allowIf(three, arnIs("StringEquals", userX)), denyAll(arnIs("StringEquals", userX))}, outsiderNone},
	{"a federated user a Deny names", []string{allowIf(fedX, ""), denyAll(arnIs("StringEquals", fedX))}, outsiderNone},

	// a Principal names one role or user by its id, a condition by its name
	{"the account's role of a name beside a Deny whose Principal is the role", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(roleX, "")}, outsiderCould},
	{"the account's user of a name beside a Deny whose Principal is the user", []string{allowIf(owner, arnIs("StringEquals", userX)), denyOf(userX, "")}, outsiderCould},
	{"any principal of a role's name beside a Deny whose Principal is the role", []string{allowIf("*", arnIs("StringEquals", roleX)), denyOf(roleX, "")}, withServices},
	{"a role beside a Deny whose Principal is the role", []string{allowIf(roleX, ""), denyOf(roleX, "")}, outsiderNone},
	{"a role beside a Deny of its name", []string{allowIf(roleX, ""), denyAll(arnIs("StringLike", roleX))}, outsiderNone},
	{"the account's role of a name beside a Deny of the name", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyAll(arnIs("StringEquals", roleX))}, outsiderNone},
	{"the account's role of a name beside a Deny of the account", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(owner, "")}, outsiderNone},
	{"a role that asks for its name beside a Deny whose Principal is the role", []string{allowIf(roleX, arnIs("StringEquals", roleX)), denyOf(roleX, "")}, outsiderNone},
	{"a session beside a Deny whose Principal is the session", []string{allowIf(sessX, ""), denyOf(sessX, "")}, outsiderCan},
	{"a role beside a Deny whose Principal is a session of it", []string{allowIf(roleX, ""), denyOf(sessX, "")}, outsiderCan},
	{"the account's role of a name beside a Deny whose Principal is a session of it", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(sessX, "")}, outsiderCan},
	{"a session beside a Deny whose Principal is its role", []string{allowIf(sessX, ""), denyOf(roleX, "")}, outsiderCan},

	{"a role beside a Deny whose Principal is another", []string{allowIf(roleX, ""), denyOf(roleY, "")}, outsiderCan},
	{"a role asked for by another name", []string{allowIf(roleX, arnIs("StringEquals", roleY))}, outsiderNone},
	{"a role and its account's role of the name beside a Deny whose Principal is the role", []string{allowIf(roleX, ""), allowIf(owner, arnIs("StringEquals", roleX)), denyOf(roleX, "")}, outsiderCould},
	{"the account's roles of two names beside a Deny whose Principals are both", []string{allowIf(owner, arnIs("StringEquals", roleX, roleY)), strings.Replace(allowOf(`"`+roleX+`","`+roleY+`"`), "Allow", "Deny", 1)}, outsiderCould},
	{"the account's roles of two names beside a Deny whose Principal is one", []string{allowIf(owner, arnIs("StringEquals", roleX, roleY)), denyOf(roleX, "")}, outsiderCan},
	{"the account's roles beside a Deny whose Principal is one", []string{allowIf(owner, arnIs("StringLike", "arn:aws:iam::"+three+":role/*")), denyOf(roleX, "")}, outsiderCan},
	{"the account's role of a name beside a Deny of the role and one of the name", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(roleX, ""), denyAll(arnIs("StringEquals", roleX))}, outsiderNone},
	{"the account's role of a name beside a Deny of the role and one that spares another account", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(roleX, ""), sparesOnly([]string{one}, nil, nil)}, outsiderNone},
	{"the account's role of a name beside a Deny of the role and one that spares the name", []string{allowIf(owner, arnIs("StringEquals", roleX)), denyOf(roleX, ""), denyAll(arnIs("StringNotEquals", roleX))}, outsiderCould},
	{"a federated user beside a Deny whose Principal is it", []string{allowIf(fedX, ""), denyOf(fedX, "")}, outsiderNone},
	{"the account's federated user of a name beside a Deny whose Principal is it", []string{allowIf(owner, arnIs("StringEquals", fedX)), denyOf(fedX, "")}, outsiderCould},

	// a name asked for in any case is one a Deny may spare in another
	{"the account's role of a name in any case beside a Deny of all but it in another", []string{allowIf(owner, arnIs("StringEqualsIgnoreCase", "arn:aws:iam::"+three+":role/X")), denyAll(arnIs("StringNotEquals", roleX))}, outsiderCan},
	{"the account's role of a name in any case beside a Deny of all but it in capitals", []string{allowIf(owner, arnIs("StringEqualsIgnoreCase", roleX)), denyAll(arnIs("StringNotEquals", "arn:aws:iam::"+three+":role/X"))}, outsiderCan},

	// who a NotPrincipal spares is not read: its Deny opens and closes no door
	{"a user beside a Deny of all but it", []string{allowIf(userX, ""), exceptOf(userX)}, outsiderCan},
	{"a user beside a Deny of all but another", []string{allowIf(userX, ""), exceptOf(userY)}, outsiderCan},
	{"a role beside a Deny of all but it", []string{allowIf(roleX, ""), exceptOf(roleX)}, outsiderCan},
	{"a role beside a Deny of all but another", []string{allowIf(roleX, ""), exceptOf(roleY)}, outsiderCan},
	{"the account's role of a name beside a Deny of all but it", []string{allowIf(owner, arnIs("StringEquals", roleX)), exceptOf(roleX)}, outsiderCan},
	{"the account's role of a name beside a Deny of all but another", []string{allowIf(owner, arnIs("StringEquals", roleX)), exceptOf(roleY)}, outsiderCan},
	{"a renamed user beside a Deny of all but it", []string{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX)), exceptOf(userX)}, outsiderCould},
}

// A user a condition keeps out by its name alone is not said to be kept
// out, since it may be renamed, nor said to get in: it could. What holds
// for every name it may have is said as before, on both sides.
func TestAUserKeptOutByItsNameAloneIsNotRuledOut(t *testing.T) {
	for _, c := range renamed {
		a := answerOf(t, AdmitsFor(denyLeaves(c.statements...), nil))
		if a.Headline.Sentence != c.headline {
			t.Errorf("%s: %q, want %q", c.name, a.Headline.Sentence, c.headline)
		}
		pops, _ := awsPopulations(a)
		for _, p := range pops {
			if (c.headline == outsiderCould || c.headline == withServices) && (p.State != ring.StateUnknown.String() || p.Finding != nil) {
				t.Errorf("%s: a population is %s, finding %v, want it not known and no finding", c.name, p.State, p.Finding)
			}
		}
	}
}

// The traps of reading a user by every name it may have. A Deny whose
// Principal is another user refuses nobody of this one, whatever either is
// called; a condition that no user of the account and partition meets lets
// no renamed user in; and what only a rename opens is never said to be
// open, while the user let in under its own name still can.
func TestTheTrapsOfARenamedUser(t *testing.T) {
	read := func(statements ...string) Population {
		t.Helper()
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(denyLeaves(statements...), nil)))
		if len(pops) == 0 {
			return Population{}
		}
		return pops[0]
	}
	for _, c := range []struct {
		name  string
		pop   Population
		state string // "" where nobody is placed
	}{
		{"another user's Deny", read(allowIf(userX, ""), denyOf(userY, "")), ring.StateExact.String()},
		{"its own Deny follows it", read(allowIf(userX, ""), denyOf(userX, "")), ""},
		{"no rename makes a role", read(allowIf(userX, arnIs("StringLike", "arn:aws:iam::"+three+":role/*"))), ""},
		{"no rename leaves the account", read(allowIf(userX, arnIs("StringLike", "arn:aws:iam::"+one+":user/*"))), ""},
		{"no rename leaves the partition", read(allowIf(userX, arnIs("StringLike", "arn:aws-us-gov:iam::"+three+":user/*"))), ""},
		{"only a rename lets it in", read(allowIf(userX, arnIs("StringEquals", userY))), ring.StateUnknown.String()},
		{"spared by its own name", read(allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userX))), ring.StateExact.String()},
		{"asked for by its own name", read(allowIf(userX, arnIs("StringEquals", userX))), ring.StateExact.String()},
	} {
		if c.pop.State != c.state {
			t.Errorf("%s: the user is %q, want %q", c.name, c.pop.State, c.state)
		}
	}
}

// With the account the reader's own, nothing has a finding, and a user is no
// louder than it was: the headline is the same. A role is one anybody it lets
// in may act as, which one policy alone does not say, so a role made again is
// said as the Allow alone says it. Nobody can act as a user, whatever names
// its Allow asks for.
func TestADeclaredUserIsNoLouderForItsRename(t *testing.T) {
	for _, c := range renamed {
		if c.headline != outsiderCould {
			continue
		}
		var allows []string
		for _, s := range c.statements {
			if strings.HasPrefix(s, `{"Effect":"Allow"`) {
				allows = append(allows, s)
			}
		}
		a := answerOf(t, AdmitsFor(denyLeaves(c.statements...), []byte("aws:"+three)))
		alone := answerOf(t, AdmitsFor(denyLeaves(allows...), []byte("aws:"+three))).Headline.Sentence
		want, place := outsiderNone, ring.Yours.String()
		if !strings.Contains(strings.Join(allows, ""), `"Principal":{"AWS":"`+users) && strings.HasPrefix(alone, "Not ruled out: anyone, through ") && a.Headline.Sentence == alone {
			want, place = alone, ring.Anyone.String()
		}
		if a.Headline.Sentence != want {
			t.Errorf("%s: %q, want %q", c.name, a.Headline.Sentence, want)
		}
		pops, _ := awsPopulations(a)
		for _, p := range pops {
			if p.Place != place || p.Finding != nil || p.State != ring.StateUnknown.String() {
				t.Errorf("%s: placed %s, %s, finding %v, want %s, not known and none", c.name, p.Place, p.State, p.Finding, place)
			}
		}
	}
}

// An answer kept is marked again as the read would say it, byte for byte,
// whoever is declared now.
func TestRemarkSaysAgainWhatARenameLeaves(t *testing.T) {
	owners := []string{"", "aws:" + three, "aws:" + one, "aws:o-a1b2c3d4e5"}
	for _, c := range renamed {
		policy := denyLeaves(c.statements...)
		for _, u := range owners {
			kept := AdmitsFor(policy, []byte(u))
			for _, n := range owners {
				if got, want := remarkNow(kept, n), asPlacedAgain(AdmitsFor(policy, []byte(n))); !bytes.Equal(got, want) {
					at := firstDifference(got, want)
					t.Errorf("%s, kept with %q, marked again with %q:\n...%s...\nAdmitsFor\n...%s...", c.name, u, n, around(got, at), around(want, at))
				}
			}
		}
	}
}

// In a bundle each of them reads as it does alone, whoever is declared: what
// is not known has no finding to decide, and a role read among many is read by
// its own statements.
func TestABundleSaysOfANameWhatItsRoleDoes(t *testing.T) {
	var roles []testRole
	for i, c := range renamed {
		roles = append(roles, testRole{fmt.Sprintf("r%02d", i), string(denyLeaves(c.statements...))})
	}
	for _, owners := range []string{"", "aws:" + three} {
		f := findingsOf(t, bundleOf(t, nil, roles...), owners)
		if f.Error != "" || len(f.Roles) != len(roles) {
			t.Fatalf("error %q, %d roles, want %d", f.Error, len(f.Roles), len(roles))
		}
		read := map[string][]byte{}
		for _, r := range f.Roles {
			read[r.Name] = r.Answer
		}
		for i, c := range renamed {
			a := answerOf(t, read[roles[i].name])
			alone := answerOf(t, AdmitsFor(denyLeaves(c.statements...), []byte(owners)))
			pops, _ := awsPopulations(a)
			if owners == "" && a.Headline.Sentence != c.headline {
				t.Errorf("%s, in a bundle: %q, want %q", c.name, a.Headline.Sentence, c.headline)
			}
			sure := slices.ContainsFunc(pops, func(p Population) bool { return p.State != ring.StateUnknown.String() || p.Finding != nil })
			if c.headline == outsiderCould && (len(pops) == 0 || sure || a.Headline.Sentence != alone.Headline.Sentence) {
				t.Errorf("%s, in a bundle, declaring %q: %q, populations %+v; want %q, each not known, with no finding", c.name, owners, a.Headline.Sentence, pops, alone.Headline.Sentence)
			}
		}
	}
}

// An account a condition holds to names of its users is not followed, whether it
// is declared, now or when the answer is marked again, or is the one a scan read.
// A Deny of those users makes that no surer: whoever is given one of the names
// next gets in. One user let in by its own id is the account's by any name.
func TestADenyOfTheUsersAnAccountIsHeldToFollowsNobody(t *testing.T) {
	const a, b = "arn:aws:iam::" + bundleAccount + ":user/a", "arn:aws:iam::" + bundleAccount + ":user/b"
	both := `{"Effect":"Deny","Principal":{"AWS":["` + a + `","` + b + `"]},"Action":"sts:AssumeRole"}`
	account := allowIf("arn:aws:iam::"+bundleAccount+":root", arnIs("StringEquals", a, b))
	through := "Not ruled out: anyone, through aws:" + bundleAccount + "."
	for _, c := range []struct {
		name, want string
		statements []string
	}{
		{"the Allow alone", through, []string{account}},
		{"beside a Deny of both", through, []string{account, both}},
		{"one user, by its id", outsiderNone, []string{allowIf(a, arnIs("StringEquals", b))}},
	} {
		policy, owner := denyLeaves(c.statements...), "aws:"+bundleAccount
		scan := findingsOf(t, bundleOf(t, nil, testRole{"r", string(policy)}), "")
		if scan.Error != "" || len(scan.Roles) != 1 {
			t.Fatalf("%s: error %q, %d roles", c.name, scan.Error, len(scan.Roles))
		}
		for how, answer := range map[string][]byte{"declared": AdmitsFor(policy, []byte(owner)), "marked again": remarkNow(AdmitsFor(policy, nil), owner), "in a scan": scan.Roles[0].Answer} {
			if got := answerOf(t, answer).Headline.Sentence; got != c.want {
				t.Errorf("%s, %s: %q, want %q", c.name, how, got, c.want)
			}
		}
	}
}

// Inside a scan: role ci is open to anyone on GitHub, and target lets its
// account's role of the name ci in while a Deny names ci itself. Deleted and
// made again, ci is let in, and whoever can assume it with it, so target does
// not read closed; denied by its name it does.
func TestARoleMadeAgainOpensAScannedRole(t *testing.T) {
	const ci = "arn:aws:iam::" + bundleAccount + ":role/ci"
	open := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::` + bundleAccount + `:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]}`
	allow := allowIf("arn:aws:iam::"+bundleAccount+":root", arnIs("StringEquals", ci))
	for _, c := range []struct{ name, deny, headline string }{
		{"by its Principal", denyOf(ci, ""), "Not ruled out: anyone, through role ci."},
		{"by its name", denyAll(arnIs("StringEquals", ci)), outsiderNone},
	} {
		f := findingsOf(t, bundleOf(t, nil, testRole{"ci", open}, testRole{"target", string(denyLeaves(allow, c.deny))}), "")
		if f.Error != "" || len(f.Roles) != 2 {
			t.Fatalf("error %q, %d roles", f.Error, len(f.Roles))
		}
		for _, r := range f.Roles {
			want := "Anyone on GitHub can assume this role."
			if r.Name == "target" {
				want = c.headline
			}
			if got := answerOf(t, r.Answer).Headline.Sentence; got != want {
				t.Errorf("denied %s, role %s: %q, want %q", c.name, r.Name, got, want)
			}
		}
	}
}

// The words beside the grant say why it is not known, once, name no value
// of the policy, and never say that the grant admits nobody or that a Deny
// refuses it whole.
func TestWhyARenameLeavesItNotKnownIsSaid(t *testing.T) {
	for _, statements := range [][]string{
		{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX))},
		{allowIf(userX, arnIs("StringEquals", userY))},
		{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userY))},
	} {
		a := answerOf(t, AdmitsFor(denyLeaves(statements...), nil))
		i := slices.IndexFunc(a.Grants, func(g Grant) bool { return g.Effect == string(trust.Allow) })
		g := a.Grants[i]
		var said []string
		for _, n := range g.Notes {
			if strings.Contains(n.Message, "names one by its id") {
				said = append(said, n.Message)
			}
		}
		// a caveat, and the anomaly it is the sentence of
		if len(said) != 2 || said[0] != said[1] || strings.Contains(said[0], "arn:") {
			t.Errorf("%s: the notes on a rename are %q, want one sentence that quotes no ARN", statements, said)
		}
		if g.Exact || g.Empty || !slices.Equal(g.Placement, []string{ring.Outsider.String()}) {
			t.Errorf("%s: exact %v, empty %v, placed %q, want an upper bound placed outsider", statements, g.Exact, g.Empty, g.Placement)
		}
	}
}

// The Deny that a rename may lead round is not one that refuses the user,
// and a grant with no such note is read against its Denies as written.
func TestADenyOfANameRefusesOnlyThatName(t *testing.T) {
	allow := func(caveats ...eval.Caveat) trust.Grant {
		admits := eval.NewAdmittedSet(eval.Term{"aws:principalarn": eval.Exact(userX), "aws:principalaccount": eval.Exact(three)})
		for _, c := range caveats {
			admits = admits.WithCaveat(c)
		}
		return trust.Grant{Issuer: aws.AWSPrincipalIssuer, Effect: trust.Allow, Admits: admits}
	}
	deny := func(values eval.StringSet) []trust.Grant {
		return []trust.Grant{{Issuer: aws.AWSPrincipalIssuer, Effect: trust.Deny, Admits: eval.NewAdmittedSet(eval.Term{"aws:principalarn": values})}}
	}
	r, err := readPolicy(denyLeaves(allowIf(userX, arnIs("StringEquals", userY))))
	if err != nil {
		t.Fatal(err)
	}
	g, ok := r.read.ByAnyName(0, true)
	if !ok {
		t.Fatal("a user asked for by another name is let in by none")
	}
	moved := allow(g.Admits.Caveats()...)
	if at := refuserOf(deny(eval.Exact(userX)), allow(), ring.Population{}); at != 0 {
		t.Errorf("a user read by its name is refused by %d, want 0", at)
	}
	if at := refuserOf(deny(eval.Exact(userX)), moved, ring.Population{}); at != -1 {
		t.Errorf("a user that may be renamed is refused by %d, want none", at)
	}
}

// A token is read against the grant's name as written: what the user is
// called now is refused by the Deny that names it, and no token of the user
// under its own name is said to be admitted.
func TestATokenOfAUserIsReadByItsNameNow(t *testing.T) {
	policy := denyLeaves(allowIf(userX, ""), denyAll(arnIs("StringEquals", userX)))
	token := []byte(`{"aws:principalaccount":"` + three + `","aws:principalarn":"` + userX + `"}`)
	if heading, _ := netOf(t, policy, token); !strings.HasPrefix(heading, "Refused by grant ") {
		t.Errorf("the user under the name a Deny lists: %q, want it refused", heading)
	}
	asked := denyLeaves(allowIf(userX, arnIs("StringEquals", userY)))
	if heading, _ := netOf(t, asked, token); strings.HasPrefix(heading, "Admitted") {
		t.Errorf("the user under a name its Allow does not ask for: %q, want it not admitted for certain", heading)
	}
}

// The way in is the statement that names the user, no Deny that names another
// said to spare it, and its fix takes that statement out, with nobody left
// after it.
func TestTheWayInOfAUserThatMayBeRenamed(t *testing.T) {
	for _, c := range []struct {
		statements []string
		how        string
	}{
		{[]string{allowIf(userX, ""), denyAll(arnIs("StringEquals", userX))}, "Statement 1, line 1, names this principal, with no condition, so the set shown is an upper bound."},
		{[]string{allowIf(userX, ""), denyAll(arnIs("StringNotEquals", userY))}, "Statement 1, line 1, names this principal, with no condition, so the set shown is an upper bound."},
	} {
		pops, _ := awsPopulations(answerOf(t, AdmitsFor(denyLeaves(c.statements...), nil)))
		if len(pops) != 1 {
			t.Fatalf("%s: %d populations, want one", c.statements, len(pops))
		}
		way := pops[0].Way
		if way.How.Sentence != c.how {
			t.Errorf("how %q, want %q", way.How.Sentence, c.how)
		}
		if way.Fix == nil || way.Fix.After == nil || way.Fix.After.Sentence != outsiderNone {
			t.Errorf("%s: fix %+v, want one that leaves nobody outside", c.statements, way.Fix)
		}
	}
}

// A row placed from no grant is of no user a rename lets in.
func TestARowOfNoGrantIsNoRenamedUser(t *testing.T) {
	if (row{grants: []*placed{{}}}).restsOnAName() {
		t.Error("a row that holds no grant is read as a user only a rename lets in")
	}
}
