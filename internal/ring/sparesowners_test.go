package ring

import (
	"testing"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// TestSparesOwnersWhereEveryAlternativeNamesThem: a Deny leaves only the
// owners it names where every alternative it spares by pins one, read
// exactly. One alternative that spares whoever meets it, as a claim of no
// owner or a pattern an owner's name runs past, leaves anyone, whatever
// stands beside it.
func TestSparesOwnersWhereEveryAlternativeNamesThem(t *testing.T) {
	sub := func(v string) aws.Spare { return aws.Spare{Claim: "sub", Values: eval.Glob(v)} }
	is := func(claim, v string) aws.Spare { return aws.Spare{Claim: trust.ClaimKey(claim), Values: eval.Exact(v)} }
	for _, c := range []struct {
		name string
		alts []aws.Spare
		want bool
		// unnamed is whether what it leaves names no owner
		unnamed bool
	}{
		{"an owner by sub", []aws.Spare{sub("repo:acme/*")}, true, false},
		{"an owner by id", []aws.Spare{is("repository_owner_id", "123456")}, true, false},
		{"a repository", []aws.Spare{is("repository", "acme/infra")}, true, false},
		{"two that name owners", []aws.Spare{sub("repo:acme/*"), is("repository_owner_id", "999")}, true, false},
		{"two owners of one claim", []aws.Spare{{Claim: "sub", Values: eval.Glob("repo:acme/*").Join(eval.Glob("repo:beta/*"))}}, true, false},
		{"a repository's id", []aws.Spare{is("repository_id", "456789")}, true, true},
		{"an enterprise's id", []aws.Spare{is("enterprise_id", "123")}, true, true},
		{"an owner, or a repository by its id", []aws.Spare{sub("repo:acme/*"), is("repository_id", "456789")}, true, true},
		{"an owner's repositories", []aws.Spare{{Claim: "repository", Values: eval.Glob("acme/*")}}, true, false},
		{"repositories whose owner's name begins so", []aws.Spare{{Claim: "repository", Values: eval.Glob("acme*")}}, false, false},
		{"an owner's id after a star, which a branch's name may hold", []aws.Spare{sub("repo:*@123456/*")}, false, false},
		{"an owner, and a ref of anyone's", []aws.Spare{sub("repo:acme/*"), is("ref", "refs/heads/main")}, false, false},
		{"a person, who writes to others' repositories", []aws.Spare{is("actor_id", "42")}, false, false},
		{"a name another's begins with", []aws.Spare{sub("repo:acme*")}, false, false},
		{"an owner or every repository", []aws.Spare{{Claim: "sub", Values: eval.Glob("repo:acme/*").Join(eval.Glob("repo:*"))}}, false, false},
		{"a star compared as written", []aws.Spare{is("sub", "repo:acme/*")}, false, false},
	} {
		if got, named := SparesOwners(githubIssuer, githubFacts(), c.alts); got != c.want || named != (c.want && !c.unnamed) {
			t.Errorf("%s: leaves only those it names %v, and names their owners %v, want %v and unnamed %v", c.name, got, named, c.want, c.unnamed)
		}
	}
	none := githubFacts()
	none.Tenancy = nil
	if leaves, _ := SparesOwners(githubIssuer, none, []aws.Spare{sub("repo:acme/*")}); leaves {
		t.Error("an issuer whose tenancy is not recorded names no owner")
	}
}
