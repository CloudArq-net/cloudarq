package oracle

// provider is a statement's principal, action and the condition on its
// audience, as a GitHub Actions trust policy writes them; the subject
// follows.
const provider = `"Principal":{"Federated":"arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":`

// The policies the controls compare, each one statement or two.
const (
	anyRepository = `{"Effect":"Allow",` + provider + `"repo:acme/*"}},"Action":"sts:AssumeRoleWithWebIdentity"}`
	oneRepository = `{"Effect":"Allow",` + provider + `"repo:acme/app:*"}},"Action":"sts:AssumeRoleWithWebIdentity"}`
	taggingAny    = `{"Effect":"Allow",` + provider + `"repo:acme/*"}},"Action":["sts:AssumeRoleWithWebIdentity","sts:TagSession"]}`
	oneAccount    = `{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":"sts:AssumeRole"}`
	taggingOne    = `{"Effect":"Allow","Principal":{"AWS":"111122223333"},"Action":["sts:AssumeRole","sts:TagSession"]}`
	twoAccounts   = `{"Effect":"Allow","Principal":{"AWS":["111122223333","444455556666"]},"Action":"sts:AssumeRole"}`
	refusingOne   = `{"Effect":"Deny",` + provider + `"repo:acme/app:*"}},"Action":"sts:AssumeRoleWithWebIdentity"}`
	oneService    = `{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`
	taggingBy     = `{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":["sts:AssumeRole","sts:TagSession"]}`
)

// controls are the calls whose right answer is certain, in the order the
// file opens with them. The first four and the last hold the reasoner to
// what every other call rests on: that it takes a trust policy, reads a
// provider's condition keys and an account, and subtracts a Deny of whom an
// Allow names the same way (notComparable says which it does not). The
// others, and the fourth, hold it to what this package adds to an answer:
// that the statement of other actions lets in all it must, and lets nobody
// assume the role, beside a provider's answer or an account's, and that the
// answer of nobody lets nobody. Each FAIL is
// certain because the new policy does let in someone the existing one does
// not, and AWS gives "a high degree of assurance that a passed check means
// access wasn't granted by the policy"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html);
// each PASS because it does not. A PASS that comes back FAIL says that the
// reasoner does not settle this shape of question, and so that no FAIL of
// it counts for anything.
func controls() []call {
	list := []struct{ name, existing, new, right string }{
		{"a policy beside itself", document(anyRepository), document(anyRepository), pass},
		{"a provider's subject held wider", document(oneRepository), document(anyRepository), fail},
		{"a provider's subject held narrower", document(anyRepository), document(oneRepository), pass},
		{"a second account, beside other actions", document(oneAccount, otherActions), document(twoAccounts), fail},
		{"another action, for a provider", document(anyRepository, otherActions), document(taggingAny), pass},
		{"another action, for an account", document(oneAccount, otherActions), document(taggingOne), pass},
		{"another action, for a service", document(oneService, otherActions), document(taggingBy), pass},
		{"another action, and a subject held wider", document(oneRepository, otherActions), document(taggingAny), fail},
		{"an account, where nobody was let in", document(nobody), document(oneAccount), fail},
		{"a provider's subject no longer refused", document(anyRepository, refusingOne), document(anyRepository), fail},
	}
	calls := make([]call, len(list))
	for i, c := range list {
		calls[i] = asking(call{Kind: kindTrust, Asks: asksControl, Policy: "control: " + c.name, Right: c.right}, c.existing, c.new)
	}
	return calls
}
