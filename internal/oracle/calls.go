package oracle

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
	"github.com/CloudArq-net/cloudarq/internal/report"
)

// Policy is one role trust policy of a corpus: its name, which every count
// and every reply is told by, and its bytes, which AWS is asked about as
// they are.
type Policy struct {
	Name string
	Text []byte
}

// Calls is a calls file and what it holds.
type Calls struct {
	// File is the file's bytes.
	File []byte
	// Count is how many calls it holds, each of which AWS charges for.
	Count int
	// Policies is how many policies were given and Asked how many of them
	// the file asks AWS about.
	Policies, Asked int

	notAsked []notAsked
}

// The format of a calls file, and what its members say.
const (
	callsFormat = "cloudarq.oracle.calls/v1"

	kindTrust = "trust"
	kindReach = "reach"

	asksUnsafe     = "unsafe"
	asksOverReport = "over-report"
	asksControl    = "control"

	checkNoNewAccess = "access-analyzer:CheckNoNewAccess"

	pass = "PASS"
	fail = "FAIL"
)

// callsFile is a calls file. Digest is of everything else in it, so that a
// policy taken out of it, or any other change, is seen.
type callsFile struct {
	Format   string     `json:"format"`
	Digest   string     `json:"digest,omitempty"`
	Calls    []call     `json:"calls"`
	NotAsked []notAsked `json:"not_asked"`
}

// call is one question to AWS. Right is the answer a control must get, and
// "" for every other call. Input is the operation's own request.
type call struct {
	ID        string          `json:"id,omitempty"`
	Kind      string          `json:"kind"`
	Asks      string          `json:"asks"`
	Policy    string          `json:"policy"`
	Right     string          `json:"right,omitempty"`
	Operation string          `json:"operation"`
	Input     json.RawMessage `json:"input"`
}

// request is CheckNoNewAccess's request, each document a string holding a
// policy, and its members named as the API names them.
type request struct {
	Existing string `json:"existingPolicyDocument"`
	New      string `json:"newPolicyDocument"`
	Type     string `json:"policyType"`
}

// notAsked is a policy AWS is not asked about, and why, as a key of reasons.
type notAsked struct {
	Policy string `json:"policy"`
	Why    string `json:"why"`
}

// The reasons AWS is not asked about a policy.
const (
	whyNotRead       = "not-read"
	whyNotByItself   = "not-a-policy-by-itself"
	whyNoStatement   = "no-statement"
	whyPartNotRead   = "part-not-read"
	whyOtherAssume   = "another-assume-action"
	whyNoPrincipal   = "no-principal"
	whyServiceCase   = "service-in-another-case"
	whyNeverSent     = "a-key-a-service-never-sends"
	whyEmptyAudience = "an-empty-audience"
	whyReadOtherwise = "may-be-read-otherwise"
	whyAccountKey    = "aws:PrincipalAccount"
	whyOrgKey        = "aws:PrincipalOrgID"
	whyArnKey        = "aws:PrincipalArn"
	whyOaudKey       = "oaud"
	whyRefusesAWS    = "refuses-aws"
)

// reasons are the words for each reason AWS is not asked about a policy.
var reasons = map[string]string{
	whyNotRead:       "the engine did not read the policy",
	whyNotByItself:   "the file is not a trust policy by itself",
	whyOtherAssume:   "it may grant an action to assume a role that a principal it names cannot use, which AWS's check may count as access",
	whyNoStatement:   "it holds no statement, so who it lets in is not known",
	whyPartNotRead:   "the engine did not read a part of the policy, so its answer is not to the whole of it, and none of it is compared",
	whyNoPrincipal:   "the engine's answer holds identities that no principal is written here for, as every AWS service together or a SAML provider's sign-ins",
	whyServiceCase:   "a service principal it names is not written in lower case, as the engine's answer names it, and AWS tells one case from another",
	whyNeverSent:     "a part of the engine's answer rests on a condition key that an AWS service's request to assume a role never carries, and AWS does not say that its check knows so",
	whyEmptyAudience: "a part of the engine's answer rests on an empty audience being one that no token AWS accepts carries, and AWS's check was seen to count it as access",
	whyReadOtherwise: "the engine does not write its answer as a trust policy, since another reader may read a part of it otherwise, as a wildcard in a principal's name or a \"${\"",
	whyAccountKey:    "it holds a condition on aws:PrincipalAccount, which AWS says its check cannot compare",
	whyOrgKey:        "it holds a condition on aws:PrincipalOrgID, which AWS says its check cannot compare",
	whyArnKey:        "it names a principal by ARN and holds it by the condition key aws:PrincipalArn as well, and AWS does not say that its check knows the two for one",
	whyOaudKey:       "it holds a condition on the oaud key of a provider set up in IAM, and AWS's check was seen to refuse a policy that holds one on GitHub's",
	whyRefusesAWS:    "it both lets in and refuses AWS accounts, roles or users, and AWS's check was seen not to count a Deny of one user beside an Allow of that user's account",
}

// Write is the calls that ask AWS about each policy and the engine's
// answer to it: the controls, and then two calls for each policy it can be
// asked about, by name. The order the policies are given in changes
// nothing, and the same policies are the same bytes. It is an error for a
// policy to have no name, one JSON cannot hold, or another's, since a count
// could then not say which it speaks of.
func Write(policies []Policy) (Calls, error) {
	policies = slices.Clone(policies)
	slices.SortFunc(policies, func(a, b Policy) int { return cmp.Compare(a.Name, b.Name) })
	for i, p := range policies {
		if p.Name == "" {
			return Calls{}, errors.New("a policy was given with no name")
		}
		if !utf8.ValidString(p.Name) {
			return Calls{}, fmt.Errorf("the policy name %s is not UTF-8", strconv.QuoteToASCII(p.Name))
		}
		if i > 0 && policies[i-1].Name == p.Name {
			return Calls{}, fmt.Errorf("two policies are named %s", strconv.QuoteToASCII(p.Name))
		}
	}
	file := callsFile{Format: callsFormat, Calls: controls(), NotAsked: []notAsked{}}
	asked := 0
	for _, p := range policies {
		answer, why := answerTo(p.Text)
		if why != "" {
			file.NotAsked = append(file.NotAsked, notAsked{Policy: p.Name, Why: why})
			continue
		}
		asked++
		existing := document(answer...)
		if asksOtherActions(p.Text) {
			existing = document(append(slices.Clone(answer), otherActions)...)
		}
		file.Calls = append(file.Calls,
			asking(call{Kind: kindTrust, Asks: asksUnsafe, Policy: p.Name}, existing, string(p.Text)),
			asking(call{Kind: kindTrust, Asks: asksOverReport, Policy: p.Name}, string(p.Text), document(answer...)))
	}
	file.Digest = file.digest()
	var indented bytes.Buffer
	// What encode wrote is JSON, which always indents.
	_ = json.Indent(&indented, encode(file), "", "  ")
	indented.WriteByte('\n')
	return Calls{File: indented.Bytes(), Count: len(file.Calls), Policies: len(policies), Asked: asked, notAsked: file.NotAsked}, nil
}

// asking is c asking CheckNoNewAccess whether the new policy lets in
// anyone the existing one does not.
func asking(c call, existing, new string) call {
	c.Operation = checkNoNewAccess
	c.Input = encode(request{Existing: existing, New: new, Type: "RESOURCE_POLICY"})
	c.ID = c.digest()
	return c
}

// digest is the call's id: the digest of the format and of everything else
// it holds.
func (c call) digest() string {
	c.ID = ""
	return digestOf(callsFormat+"\n", c)
}

// digest is the file's: of everything else it holds.
func (f callsFile) digest() string {
	f.Digest = ""
	return digestOf("", f)
}

// digestOf is the digest of v as compact JSON, so that a file laid out
// another way is the same file.
func digestOf(prefix string, v any) string {
	sum := sha256.Sum256(append([]byte(prefix), encode(v)...))
	return hex.EncodeToString(sum[:])
}

// encode is v as compact JSON, with <, > and & as they are, since a policy
// that holds them is asked about as it is. Every v here is strings, lists
// and JSON already read as such, which always encodes.
func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// document is a trust policy of these statements.
func document(statements ...string) string {
	return `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
}

// What this package adds to an answer, none of which changes who the answer
// lets assume the role.
//
// otherActions lets everyone do everything but assume a role. An answer
// says who may assume the role and nothing of the other actions a trust
// policy may grant, sts:TagSession among them, which AWS would otherwise
// count as access the answer does not show. It is the pattern AWS gives
// for a check of some actions alone: "add a statement with a NotAction or
// NotResource element at the end that includes the specific actions and
// resources you're checking for and effectively allows all other actions
// and resources"
// (https://github.com/aws-samples/iam-access-analyzer-custom-policy-check-samples).
// It has no Resource, since "You cannot specify a resource" in a role trust
// policy
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-reference-policy-checks.html).
//
// nobody lets everyone assume the role every way and refuses them all,
// which is an answer of nobody. The Deny says it, and the Allow is there
// because the check refuses a policy without one: "You must include at
// least one allow statement for analysis" is its reply to a Deny alone.
const (
	assumeRole                = "sts:AssumeRole"
	assumeRoleWithSAML        = "sts:AssumeRoleWithSAML"
	assumeRoleWithWebIdentity = "sts:AssumeRoleWithWebIdentity"

	assumeActions = `["` + assumeRole + `","` + assumeRoleWithSAML + `","` + assumeRoleWithWebIdentity + `"]`
	otherActions  = `{"Sid":"OtherActions","Effect":"Allow","Principal":"*","NotAction":` + assumeActions + `}`
	nobody        = `{"Sid":"Everyone","Effect":"Allow","Principal":"*","Action":` + assumeActions + `},` +
		`{"Sid":"EveryoneRefused","Effect":"Deny","Principal":"*","Action":` + assumeActions + `}`
)

// answerTo is the engine's answer to a policy as the statements of a trust
// policy, or why AWS is not asked about it.
func answerTo(policy []byte) (statements []string, why string) {
	answer, err := report.AsPolicy(policy)
	if err != nil {
		// The error says what the policy holds, in its own words, so it is
		// told by its kind alone.
		for _, declined := range []struct {
			kind error
			why  string
		}{
			{report.ErrNotByItself, whyNotByItself},
			{report.ErrNotRead, whyNotRead},
			{report.ErrNoStatement, whyNoStatement},
			{report.ErrPartNotRead, whyPartNotRead},
			{report.ErrOtherAssume, whyOtherAssume},
			{report.ErrNoPrincipal, whyNoPrincipal},
			{report.ErrServiceSpelling, whyServiceCase},
			{report.ErrServiceNeverSends, whyNeverSent},
			{report.ErrEmptyAudience, whyEmptyAudience},
		} {
			if errors.Is(err, declined.kind) {
				return nil, declined.why
			}
		}
		return nil, whyReadOtherwise
	}
	if why := notComparable(policy); why != "" {
		return nil, why
	}
	var written struct{ Statement []json.RawMessage }
	// AsPolicy writes its statements as a list.
	_ = json.Unmarshal(answer, &written)
	for _, s := range written.Statement {
		statements = append(statements, string(s))
	}
	// An answer with no Allow, its Denies or no statement at all, is nobody.
	if !slices.ContainsFunc(statementsOf(answer), func(s map[string]any) bool { return s["Effect"] == "Allow" }) {
		statements = []string{nobody}
	}
	return statements, ""
}

// notComparable is why AWS's check cannot compare a policy with the answer
// to it, whose conditions are the policy's own, or "":
//
//   - it conditions aws:PrincipalAccount or aws:PrincipalOrgID, since "the
//     custom policy checks can't compare new access based on condition key
//     values for the aws:PrincipalOrgId and aws:PrincipalAccount condition
//     keys"
//     (https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-checks-validating-policies.html);
//   - a statement names a role or a user in Principal and conditions
//     aws:PrincipalArn too. The engine reads the two as one fact: it says
//     nobody where they name two roles, and of a user, which can be given
//     another name, that it is not ruled out. No page says that the check
//     does either, and AWS's own sample lists the same roles once in each
//     (https://github.com/aws-samples/iam-access-analyzer-custom-policy-check-samples/blob/main/resource-policies/check-who-is-granted-access/s3-specific-actions.md);
//   - a statement names a provider set up in IAM and conditions its oaud
//     key. Asked on 29 December 2026 about a policy that holds GitHub's, the
//     check answered InvalidParameterException, "A parameter specified in the
//     request is not valid, is unsupported, or cannot be used", as it did of
//     no other key asked about beside it. AWS was asked about no other such
//     provider's, so none is compared; Google's own, which AWS builds in and
//     whose pages give the key, is;
//   - it both lets in and refuses AWS accounts, roles or users. The check
//     answered PASS, "The modified permissions grant less or equal access
//     compared to your existing policy", to an account let in whole beside
//     the same account with a Deny of one of its users, so a PASS says
//     nothing of that Deny. AWS was asked about no other, so none is
//     compared.
func notComparable(policy []byte) string {
	statements := statementsOf(policy)
	if refusesAWS(statements) {
		return whyRefusesAWS
	}
	if slices.ContainsFunc(statements, conditionsOaud) {
		return whyOaudKey
	}
	for _, why := range []string{whyAccountKey, whyOrgKey, whyArnKey} {
		for _, s := range statements {
			if conditions(s, why) && (why != whyArnKey || namesAnIdentity(s)) {
				return why
			}
		}
	}
	return ""
}

// conditionsOaud reports whether a statement names a provider set up in IAM,
// which its ARN is of, and conditions that provider's oaud key.
func conditionsOaud(statement map[string]any) bool {
	principal, _ := statement["Principal"].(map[string]any)
	return slices.ContainsFunc(texts(principal["Federated"]), func(name string) bool {
		_, host, setUp := strings.Cut(name, ":oidc-provider/")
		return setUp && conditions(statement, host+":"+whyOaudKey)
	})
}

// conditions reports whether a statement conditions a key, in any case,
// since "Context key names are not case-sensitive"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition.html).
func conditions(statement map[string]any, key string) bool {
	operators, _ := statement["Condition"].(map[string]any)
	for _, operator := range operators {
		keys, _ := operator.(map[string]any)
		for k := range keys {
			if casefold.SimpleFoldsTo([]byte(k), key) {
				return true
			}
		}
	}
	return false
}

// refusesAWS reports whether the statements both let in and refuse AWS
// accounts, roles or users, or everyone, whomever each names.
func refusesAWS(statements []map[string]any) bool {
	effects := map[any]bool{}
	for _, s := range statements {
		principal, _ := s["Principal"].(map[string]any)
		if s["Principal"] == "*" || principal["AWS"] != nil {
			effects[s["Effect"]] = true
		}
	}
	return effects["Allow"] && effects["Deny"]
}

// namesAnIdentity reports whether a statement names an AWS principal by an
// ARN that is not an account's root.
func namesAnIdentity(statement map[string]any) bool {
	principal, _ := statement["Principal"].(map[string]any)
	return slices.ContainsFunc(texts(principal["AWS"]), func(name string) bool {
		return strings.HasPrefix(name, "arn:") && !strings.HasSuffix(name, ":root")
	})
}

// asksOtherActions reports whether a policy allows any action but the
// three a role is assumed through, spelled whole, in any case: "The prefix
// and the action name are case insensitive"
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html).
func asksOtherActions(policy []byte) bool {
	for _, s := range statementsOf(policy) {
		if s["Effect"] == "Allow" && slices.ContainsFunc(texts(s["Action"]), func(action string) bool {
			return !slices.ContainsFunc([]string{assumeRole, assumeRoleWithSAML, assumeRoleWithWebIdentity}, func(assume string) bool {
				return casefold.SimpleFoldsTo([]byte(action), assume)
			})
		}) {
			return true
		}
	}
	return false
}

// statementsOf is the statements of a policy the engine read, one or a
// list of them.
func statementsOf(policy []byte) []map[string]any {
	var document struct{ Statement any }
	// The engine read the policy, so it is JSON.
	_ = json.Unmarshal(policy, &document)
	list, ok := document.Statement.([]any)
	if !ok {
		list = []any{document.Statement}
	}
	var out []map[string]any
	for _, item := range list {
		if s, ok := item.(map[string]any); ok {
			out = append(out, s)
		}
	}
	return out
}

// texts is a value that is a string or a list of strings, as a list.
func texts(v any) []string {
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	var out []string
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
