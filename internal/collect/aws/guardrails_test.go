package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/smithy-go/middleware"
)

// The Organization of these tests: the management account 111122223333, and
// a root over a unit over a unit over the member 123456789012, beside whom
// 444455556666 stands in the inner unit.
const (
	manager   = "111122223333"
	neighbour = "444455556666"
	rootID    = "r-abcd"
	outerID   = "ou-abcd-11111111"
	innerID   = "ou-abcd-22222222"
	movedID   = "ou-abcd-33333333"
	scp       = orgtypes.PolicyTypeServiceControlPolicy
	rcp       = orgtypes.PolicyTypeResourceControlPolicy
	fullSCP   = "arn:aws:organizations::aws:policy/service_control_policy/p-FullAWSAccess"
	fullRCP   = "arn:aws:organizations::aws:policy/resource_control_policy/p-RCPFullAWSAccess"
	denySCP   = "arn:aws:organizations::" + manager + ":policy/o-exampleorgid/service_control_policy/p-deny0001"
)

// scriptedOrganizations answers the calls guardrails are read with from a
// script, and keeps what it was asked. n is how many times the call was
// made of the same thing, this one counted.
type scriptedOrganizations struct {
	mu           sync.Mutex
	asked        []string
	organization func() (*orgtypes.Organization, error)
	roots        func(token string) (*organizations.ListRootsOutput, error)
	parents      func(n int, child, token string) (*organizations.ListParentsOutput, error)
	attached     func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error)
	policy       func(n int, id string) (*orgtypes.Policy, error)
}

func (s *scriptedOrganizations) ask(asked string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, asked)
	n := 0
	for _, a := range s.asked {
		if a == asked {
			n++
		}
	}
	return n
}

// calls is how many calls were made whose name and subject start so.
func (s *scriptedOrganizations) calls(start string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.asked {
		if strings.HasPrefix(a, start) {
			n++
		}
	}
	return n
}

func (s *scriptedOrganizations) DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	s.ask("DescribeOrganization")
	organization, err := s.organization()
	return &organizations.DescribeOrganizationOutput{Organization: organization}, err
}

func (s *scriptedOrganizations) ListRoots(_ context.Context, in *organizations.ListRootsInput, _ ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	s.ask("ListRoots")
	return s.roots(sdk.ToString(in.NextToken))
}

func (s *scriptedOrganizations) ListParents(_ context.Context, in *organizations.ListParentsInput, _ ...func(*organizations.Options)) (*organizations.ListParentsOutput, error) {
	return s.parents(s.ask("ListParents "+*in.ChildId), *in.ChildId, sdk.ToString(in.NextToken))
}

func (s *scriptedOrganizations) ListPoliciesForTarget(_ context.Context, in *organizations.ListPoliciesForTargetInput, _ ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error) {
	return s.attached(s.ask("ListPoliciesForTarget "+*in.TargetId+" "+string(in.Filter)), *in.TargetId, in.Filter, sdk.ToString(in.NextToken))
}

func (s *scriptedOrganizations) DescribePolicy(_ context.Context, in *organizations.DescribePolicyInput, _ ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	policy, err := s.policy(s.ask("DescribePolicy "+*in.PolicyId), *in.PolicyId)
	if policy != nil && policy.PolicySummary == nil {
		policy.PolicySummary = &orgtypes.PolicySummary{Id: in.PolicyId}
	}
	return &organizations.DescribePolicyOutput{Policy: policy}, err
}

func typeStatus(kind orgtypes.PolicyType, status orgtypes.PolicyTypeStatus) orgtypes.PolicyTypeSummary {
	return orgtypes.PolicyTypeSummary{Type: kind, Status: status}
}

func rootWith(types ...orgtypes.PolicyTypeSummary) func(string) (*organizations.ListRootsOutput, error) {
	return func(string) (*organizations.ListRootsOutput, error) {
		return &organizations.ListRootsOutput{Roots: []orgtypes.Root{{Id: sdk.String(rootID), PolicyTypes: append([]orgtypes.PolicyTypeSummary{}, types...)}}}, nil
	}
}

func parentIs(id string) *organizations.ListParentsOutput {
	kind := orgtypes.ParentTypeOrganizationalUnit
	if strings.HasPrefix(id, "r-") {
		kind = orgtypes.ParentTypeRoot
	}
	return &organizations.ListParentsOutput{Parents: []orgtypes.Parent{{Id: sdk.String(id), Type: kind}}}
}

func attachedPolicies(arns ...string) *organizations.ListPoliciesForTargetOutput {
	out := &organizations.ListPoliciesForTargetOutput{Policies: []orgtypes.PolicySummary{}}
	for _, arn := range arns {
		kind := scp
		if strings.Contains(arn, "/resource_control_policy/") {
			kind = rcp
		}
		out.Policies = append(out.Policies, orgtypes.PolicySummary{Type: kind, Arn: sdk.String(arn), Id: sdk.String(arn[strings.LastIndex(arn, "/")+1:])})
	}
	return out
}

// guardrailText is the document of the policy of this id. Organizations
// sends it as it is, so its percent signs are its own.
func guardrailText(id string) string {
	return `{"Statement":[{"Sid":"` + keptOut + `","Effect":"Allow","Action":"*","Resource":"` + id + `%2B+"}]}`
}

// organized is that Organization, both policy types on and every call
// answered.
func organized() *scriptedOrganizations {
	above := map[string]string{account: innerID, neighbour: innerID, manager: rootID, innerID: outerID, outerID: rootID, movedID: rootID}
	return &scriptedOrganizations{
		organization: func() (*orgtypes.Organization, error) {
			return &orgtypes.Organization{MasterAccountId: sdk.String(manager), FeatureSet: orgtypes.OrganizationFeatureSetAll}, nil
		},
		roots: rootWith(typeStatus(scp, "ENABLED"), typeStatus(rcp, "ENABLED"), typeStatus("TAG_POLICY", "ENABLED")),
		parents: func(_ int, child, _ string) (*organizations.ListParentsOutput, error) {
			return parentIs(above[child]), nil
		},
		attached: func(_ int, target string, kind orgtypes.PolicyType, _ string) (*organizations.ListPoliciesForTargetOutput, error) {
			switch {
			case kind == rcp:
				return attachedPolicies(fullRCP), nil
			case target == outerID:
				return attachedPolicies(fullSCP, denySCP), nil
			}
			return attachedPolicies(fullSCP), nil
		},
		policy: func(_ int, id string) (*orgtypes.Policy, error) {
			return &orgtypes.Policy{Content: sdk.String(guardrailText(id))}, nil
		},
	}
}

// guardrailsBy reads guardrails with the credentials of the account caller.
func guardrailsBy(client guardrailCalls, caller string, explain io.Writer) *PolicyReader {
	return readerOf(nil, client, caller, explain)
}

// accountsOf is the guardrails of these accounts, read in one run.
func accountsOf(r *PolicyReader, of ...string) []AccountGuardrails {
	return policiesRead(r, nil, of).Accounts
}

// guardrailsOf is the guardrails of one account, asked for alone.
func guardrailsOf(r *PolicyReader, of string) AccountGuardrails { return accountsOf(r, of)[0] }

// guardrailsFrom reads the member's guardrails with the credentials of this account.
func guardrailsFrom(s *scriptedOrganizations, caller string) AccountGuardrails {
	return guardrailsOf(guardrailsBy(s, caller, nil), account)
}

// pathDrawn is a path as one line a level, its target and its policies' names,
// with each document held to be the policy's own.
func pathDrawn(t *testing.T, path GuardrailPath) string {
	t.Helper()
	var lines []string
	for _, level := range path.Levels() {
		line := level.Target
		for _, p := range level.Policies {
			line += " " + p.Name()
			if want := guardrailText(p.Name()[strings.LastIndex(p.Name(), "/")+1:]); p.Text() != want {
				t.Errorf("the document of %s is %s, want %s", p.Name(), p.Text(), want)
			}
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

const (
	wholeSCPs = rootID + " " + fullSCP + "\n" + outerID + " " + fullSCP + " " + denySCP + "\n" + innerID + " " + fullSCP + "\n" + account + " " + fullSCP
	wholeRCPs = rootID + " " + fullRCP + "\n" + outerID + " " + fullRCP + "\n" + innerID + " " + fullRCP + "\n" + account + " " + fullRCP
)

func pathReadAs(t *testing.T, path GuardrailPath, want string) {
	t.Helper()
	if got := pathDrawn(t, path); path.State() != GuardrailsRead || path.Reason() != "" || got != want {
		t.Errorf("state %v, reason %+q, levels\n%s\nwant\n%s", path.State(), path.Reason(), got, want)
	}
}

func pathLost(t *testing.T, path GuardrailPath, says ...string) {
	t.Helper()
	if path.State() != GuardrailsNotRead || path.Levels() != nil {
		t.Errorf("the path is in state %v with %d levels, not a path that was not read", path.State(), len(path.Levels()))
	}
	for _, words := range says {
		if !strings.Contains(path.Reason(), words) {
			t.Errorf("the reason is %+q and does not say %+q", path.Reason(), words)
		}
	}
}

func TestBothPathsAreReadFromTheRootToTheAccount(t *testing.T) {
	got := guardrailsFrom(organized(), manager)
	pathReadAs(t, got.ServiceControl, wholeSCPs)
	pathReadAs(t, got.ResourceControl, wholeRCPs)
	if got.Management != ManagementNo || len(got.Refused) != 0 || len(got.Limits) != 0 {
		t.Errorf("management %v, refused %+v, limits %+q", got.Management, got.Refused, got.Limits)
	}
}

func TestAPathNobodyReadIsNotReadAndSaysSo(t *testing.T) {
	pathLost(t, GuardrailPath{}, "nothing was said of it")
}

func TestATypeSwitchedOffIsAnAnswerAndLeavesTheOtherTypeRead(t *testing.T) {
	s := organized()
	s.roots = rootWith(typeStatus(scp, "ENABLED"))
	got := guardrailsFrom(s, account)
	pathReadAs(t, got.ServiceControl, wholeSCPs)
	if got.ResourceControl.State() != GuardrailsOff || got.ResourceControl.Reason() != "" || len(got.Limits) != 0 {
		t.Errorf("state %v, reason %+q, limits %+q", got.ResourceControl.State(), got.ResourceControl.Reason(), got.Limits)
	}
	if s.calls("ListPoliciesForTarget "+rootID+" RESOURCE") != 0 {
		t.Error("policies of a type that is off were asked for")
	}
	// With both off, an account known to be in the Organization needs no path.
	s = organized()
	s.roots = rootWith()
	got = guardrailsFrom(s, account)
	if got.ServiceControl.State() != GuardrailsOff || got.ResourceControl.State() != GuardrailsOff || s.calls("ListParents") != 0 {
		t.Errorf("states %v and %v, %d parents asked for", got.ServiceControl.State(), got.ResourceControl.State(), s.calls("ListParents"))
	}
}

func TestOffAndNoOrganizationAndRefusedAreThreeAnswers(t *testing.T) {
	off, none, refused := organized(), organized(), organized()
	off.roots = rootWith()
	none.organization = func() (*orgtypes.Organization, error) { return nil, &orgtypes.AWSOrganizationsNotInUseException{} }
	refused.organization = func() (*orgtypes.Organization, error) { return nil, &orgtypes.AccessDeniedException{} }
	for name, c := range map[string]struct {
		script     *scriptedOrganizations
		state      GuardrailState
		management ManagementAccount
	}{
		"off":             {off, GuardrailsOff, ManagementNo},
		"no Organization": {none, GuardrailsNoOrganization, ManagementNo},
		"refused":         {refused, GuardrailsNotRead, ManagementNotKnown},
	} {
		got := guardrailsFrom(c.script, account)
		if got.ServiceControl.State() != c.state || got.ResourceControl.State() != c.state || got.Management != c.management {
			t.Errorf("%s: states %v and %v, management %v", name, got.ServiceControl.State(), got.ResourceControl.State(), got.Management)
		}
	}
	got := guardrailsFrom(refused, account)
	pathLost(t, got.ServiceControl, "organizations:DescribeOrganization", "was refused: AccessDeniedException")
	if len(got.Refused) != 1 {
		t.Errorf("one refusal is told as %+v", got.Refused)
	}
}

// "Your account isn't a member of an organization" is said of the account
// whose credentials ask, and of no other.
func TestCredentialsInNoOrganizationSayNothingOfAnotherAccount(t *testing.T) {
	s := organized()
	s.organization = func() (*orgtypes.Organization, error) { return nil, &orgtypes.AWSOrganizationsNotInUseException{} }
	got := guardrailsFrom(s, neighbour)
	pathLost(t, got.ServiceControl, "in no Organization", account)
	pathLost(t, got.ResourceControl, "in no Organization", account)
	if got.Management != ManagementNotKnown || len(got.Limits) != 1 {
		t.Errorf("management %v, limits %+q", got.Management, got.Limits)
	}
	got = guardrailsOf(guardrailsBy(s, "", nil), "")
	pathLost(t, got.ServiceControl, "no account")
	if got.Management != ManagementNotKnown || len(s.asked) != 1 {
		t.Errorf("management %v, asked %+q", got.Management, s.asked)
	}
}

func TestTheManagementAccountIsKnownByItsID(t *testing.T) {
	got := guardrailsOf(guardrailsBy(organized(), manager, nil), manager)
	if got.Management != ManagementYes {
		t.Errorf("the management account reads as %v", got.Management)
	}
	pathReadAs(t, got.ServiceControl, rootID+" "+fullSCP+"\n"+manager+" "+fullSCP)

	// Another account manages this Organization, which says of an account
	// outside it nothing: it can manage one of its own.
	s := organized()
	s.parents = func(int, string, string) (*organizations.ListParentsOutput, error) {
		return nil, &orgtypes.ChildNotFoundException{}
	}
	got = guardrailsFrom(s, manager)
	if got.Management != ManagementNotKnown {
		t.Errorf("an account not found in the Organization reads as %v", got.Management)
	}
	pathLost(t, got.ServiceControl, "organizations:ListParents", account, "ChildNotFoundException")
	pathLost(t, got.ResourceControl, "organizations:ListParents", account, "ChildNotFoundException")
	if len(got.Refused) != 1 {
		t.Errorf("one refusal is told as %+v", got.Refused)
	}
}

// DescribeOrganization can be called "from any account in a organization",
// and the other calls only from the management account or a delegated
// administrator.
func TestAMemberWithoutDelegationLearnsWhoManagesAndNoPath(t *testing.T) {
	s := organized()
	s.roots = func(string) (*organizations.ListRootsOutput, error) { return nil, &orgtypes.AccessDeniedException{} }
	got := guardrailsFrom(s, account)
	if got.Management != ManagementNo {
		t.Errorf("management %v", got.Management)
	}
	pathLost(t, got.ServiceControl, "organizations:ListRoots", "AccessDeniedException")
	pathLost(t, got.ResourceControl, "organizations:ListRoots", "AccessDeniedException")
	if want := []string{"DescribeOrganization", "ListRoots", "DescribeOrganization"}; len(got.Refused) != 1 || !slices.Equal(s.asked, want) {
		t.Errorf("refused %+v, asked %+q", got.Refused, s.asked)
	}
}

func TestAnOrganizationForBillingOnlyHasNoGuardrails(t *testing.T) {
	billing := func() (*orgtypes.Organization, error) {
		return &orgtypes.Organization{MasterAccountId: sdk.String(manager), FeatureSet: orgtypes.OrganizationFeatureSetConsolidatedBilling}, nil
	}
	s := organized()
	s.organization = billing
	got := guardrailsFrom(s, account)
	if got.ServiceControl.State() != GuardrailsOff || got.ResourceControl.State() != GuardrailsOff || got.Management != ManagementNo || len(s.asked) != s.calls("DescribeOrganization") {
		t.Errorf("states %v and %v, management %v, asked %+q", got.ServiceControl.State(), got.ResourceControl.State(), got.Management, s.asked)
	}
	// Of another account it says so only once that account is found in it.
	s = organized()
	s.organization = billing
	if got = guardrailsFrom(s, neighbour); got.ServiceControl.State() != GuardrailsOff || s.calls("ListParents "+account) != 2 {
		t.Errorf("state %v, asked %+q", got.ServiceControl.State(), s.asked)
	}
	s.parents = func(int, string, string) (*organizations.ListParentsOutput, error) {
		return nil, &orgtypes.ChildNotFoundException{}
	}
	pathLost(t, guardrailsFrom(s, neighbour).ServiceControl, "ChildNotFoundException")
}

func TestATypeThatIsNeitherOnNorOffIsNotRead(t *testing.T) {
	for name, c := range map[string]struct {
		roots func(string) (*organizations.ListRootsOutput, error)
		says  string
	}{
		"being switched on":  {rootWith(typeStatus(scp, "PENDING_ENABLE"), typeStatus(rcp, "ENABLED")), "PENDING_ENABLE"},
		"being switched off": {rootWith(typeStatus(scp, "PENDING_DISABLE"), typeStatus(rcp, "ENABLED")), "PENDING_DISABLE"},
		"with no status":     {rootWith(typeStatus(scp, ""), typeStatus(rcp, "ENABLED")), "without a status"},
		"in an unknown one":  {rootWith(typeStatus(scp, "PAUSED"), typeStatus(rcp, "ENABLED")), "PAUSED"},
		"listed twice":       {rootWith(typeStatus(scp, "ENABLED"), typeStatus(scp, "PENDING_DISABLE"), typeStatus(rcp, "ENABLED")), "PENDING_DISABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			s.roots = c.roots
			got := guardrailsFrom(s, manager)
			pathLost(t, got.ServiceControl, "SERVICE_CONTROL_POLICY", c.says)
			pathReadAs(t, got.ResourceControl, wholeRCPs)
			if len(got.Limits) != 1 {
				t.Errorf("limits %+q", got.Limits)
			}
		})
	}
	s := organized()
	s.roots = func(string) (*organizations.ListRootsOutput, error) {
		return &organizations.ListRootsOutput{Roots: []orgtypes.Root{{Id: sdk.String(rootID)}}}, nil
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, "organizations:ListRoots", "AWS answered without")
	pathLost(t, got.ResourceControl, "organizations:ListRoots", "AWS answered without")
}

// A type AWS lists without its name could be either of the two, so neither
// is known to be off, nor to be listed once.
func TestATypeListedWithoutItsNameLeavesNeitherRead(t *testing.T) {
	for name, listed := range map[string][]orgtypes.PolicyTypeSummary{
		"alone":            {typeStatus("", "ENABLED")},
		"beside one named": {typeStatus(scp, "ENABLED"), typeStatus("", "ENABLED")},
		"and no status":    {{}},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			s.roots = rootWith(listed...)
			got := guardrailsFrom(s, manager)
			pathLost(t, got.ServiceControl, "organizations:ListRoots", "without the name of a policy type")
			pathLost(t, got.ResourceControl, "organizations:ListRoots", "without the name of a policy type")
			if len(got.Refused) != 1 {
				t.Errorf("refused %+v", got.Refused)
			}
		})
	}
}

func TestARefusalOnTheSecondPageOfOneLevelLosesThatPathWhole(t *testing.T) {
	s := organized()
	was := s.attached
	s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if target != innerID || kind != scp {
			return was(n, target, kind, token)
		}
		if token == "p2" {
			return nil, &orgtypes.TooManyRequestsException{}
		}
		out := attachedPolicies(fullSCP)
		out.NextToken = sdk.String("p2")
		return out, nil
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, "organizations:ListPoliciesForTarget", "page 2", innerID, "SERVICE_CONTROL_POLICY", "TooManyRequestsException")
	pathReadAs(t, got.ResourceControl, wholeRCPs)
	if len(got.Refused) != 1 || got.Refused[0].Code != "TooManyRequestsException" {
		t.Errorf("refused %+v", got.Refused)
	}
}

// "These operations can occasionally return an empty set of results even
// when more results are available."
func TestAnEmptyPageIsNotTheEndOfAList(t *testing.T) {
	s := organized()
	roots, parents, attached := s.roots, s.parents, s.attached
	s.roots = func(token string) (*organizations.ListRootsOutput, error) {
		if token == "" {
			return &organizations.ListRootsOutput{NextToken: sdk.String("t")}, nil
		}
		return roots(token)
	}
	s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
		if token == "" {
			return &organizations.ListParentsOutput{NextToken: sdk.String("t")}, nil
		}
		return parents(n, child, token)
	}
	s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if token == "" {
			return &organizations.ListPoliciesForTargetOutput{NextToken: sdk.String("t")}, nil
		}
		return attached(n, target, kind, token)
	}
	got := guardrailsFrom(s, manager)
	pathReadAs(t, got.ServiceControl, wholeSCPs)
	pathReadAs(t, got.ResourceControl, wholeRCPs)
}

func TestALevelWhoseListChangedBetweenItsPagesOrEndsWithoutOneIsNotRead(t *testing.T) {
	const newDeny = "arn:aws:organizations::" + manager + ":policy/o-exampleorgid/service_control_policy/p-anew0001"
	for name, c := range map[string]struct {
		pages []*organizations.ListPoliciesForTargetOutput
		says  string
	}{
		"one guardrail replaced by another": {[]*organizations.ListPoliciesForTargetOutput{
			attachedPolicies(fullSCP), attachedPolicies(), attachedPolicies(newDeny, fullSCP), attachedPolicies(),
		}, "changed while"},
		"a last page with no list": {[]*organizations.ListPoliciesForTargetOutput{
			attachedPolicies(fullSCP), {},
		}, "AWS answered without"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			was := s.attached
			s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
				if target != outerID || kind != scp {
					return was(n, target, kind, token)
				}
				out := *c.pages[n-1]
				if token == "" {
					out.NextToken = sdk.String("p2")
				}
				return &out, nil
			}
			got := guardrailsFrom(s, manager)
			pathLost(t, got.ServiceControl, "SERVICE_CONTROL_POLICY", outerID, c.says)
			pathReadAs(t, got.ResourceControl, wholeRCPs)
		})
	}
}

func TestAnEmptyTokenIsNotTheEndOfAList(t *testing.T) {
	s := organized()
	s.attached = func(int, string, orgtypes.PolicyType, string) (*organizations.ListPoliciesForTargetOutput, error) {
		out := attachedPolicies(fullSCP)
		out.NextToken = sdk.String("")
		return out, nil
	}
	pathLost(t, guardrailsFrom(s, manager).ServiceControl, "more follows")
}

func TestALevelWithNoPolicyIsAPathNotRead(t *testing.T) {
	s := organized()
	was := s.attached
	s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if target == outerID && kind == rcp {
			return attachedPolicies(), nil
		}
		return was(n, target, kind, token)
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ResourceControl, outerID, "no policy")
	pathReadAs(t, got.ServiceControl, wholeSCPs)
}

func TestAGuardrailDeletedBetweenTheListAndTheReadLosesThePath(t *testing.T) {
	s := organized()
	was := s.policy
	s.policy = func(n int, id string) (*orgtypes.Policy, error) {
		if id == "p-deny0001" {
			return nil, &orgtypes.PolicyNotFoundException{}
		}
		return was(n, id)
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, "organizations:DescribePolicy", denySCP, "PolicyNotFoundException")
	pathReadAs(t, got.ResourceControl, wholeRCPs)
}

func TestAnAccountOrAUnitThatMovedWhileThePathWasReadIsNotRead(t *testing.T) {
	for _, moved := range []string{account, innerID} {
		t.Run(moved, func(t *testing.T) {
			s := organized()
			was := s.parents
			s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
				if child == moved && n == 2 {
					return parentIs(movedID), nil
				}
				return was(n, child, token)
			}
			got := guardrailsFrom(s, manager)
			pathLost(t, got.ServiceControl, account, "moved")
			pathLost(t, got.ResourceControl, account, "moved")
			if len(got.Limits) != 1 {
				t.Errorf("limits %+q", got.Limits)
			}
		})
	}
	s := organized()
	was := s.parents
	s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
		if n == 2 {
			return nil, &orgtypes.AWSOrganizationsNotInUseException{}
		}
		return was(n, child, token)
	}
	s.roots = rootWith(typeStatus(scp, "ENABLED"))
	got := guardrailsFrom(s, account)
	pathLost(t, got.ServiceControl, "organizations:ListParents", "AWSOrganizationsNotInUseException")
	if got.ResourceControl.State() != GuardrailsOff {
		t.Errorf("the type that is off reads as %v", got.ResourceControl.State())
	}
}

// changing is an Organization whose service control policies are held, level
// by level, and changed as soon as this level's have been listed once.
func changing(held map[string][]string, after string, change func(held map[string][]string)) *scriptedOrganizations {
	s := organized()
	s.attached = func(n int, target string, kind orgtypes.PolicyType, _ string) (*organizations.ListPoliciesForTargetOutput, error) {
		if kind == rcp {
			return attachedPolicies(fullRCP), nil
		}
		out := attachedPolicies(append([]string{fullSCP}, held[target]...)...)
		if target == after && n == 1 {
			change(held)
		}
		return out, nil
	}
	return s
}

func TestAPolicyMovedWhileTheGuardrailsWereReadLosesThePath(t *testing.T) {
	for name, c := range map[string]struct {
		from, to, after string
		says            string
	}{
		"up to a level already read":                   {outerID, rootID, rootID, rootID},
		"up from the account to a unit already read":   {account, innerID, innerID, innerID},
		"down to a level not read yet":                 {rootID, outerID, rootID, rootID},
		"down to a level already read":                 {rootID, outerID, account, rootID},
		"down to the account, which was read already":  {innerID, account, account, innerID},
		"off a unit already read, and to another unit": {outerID, movedID, innerID, outerID},
	} {
		t.Run(name, func(t *testing.T) {
			s := changing(map[string][]string{c.from: {denySCP}}, c.after, func(held map[string][]string) {
				held[c.from], held[c.to] = nil, []string{denySCP}
			})
			got := guardrailsFrom(s, manager)
			pathLost(t, got.ServiceControl, "SERVICE_CONTROL_POLICY", c.says, "changed while")
			pathReadAs(t, got.ResourceControl, wholeRCPs)
			if len(got.Refused) != 0 || !slices.Equal(got.Limits, []string{got.ServiceControl.Reason()}) {
				t.Errorf("refused %+v, limits %+q", got.Refused, got.Limits)
			}
		})
	}
}

// Two policies that change places leave every list as long as it was.
func TestTwoPoliciesThatChangePlacesLoseThePath(t *testing.T) {
	const other = "arn:aws:organizations::" + manager + ":policy/o-exampleorgid/service_control_policy/p-other001"
	s := changing(map[string][]string{outerID: {denySCP}, rootID: {other}}, rootID, func(held map[string][]string) {
		held[outerID], held[rootID] = []string{other}, []string{denySCP}
	})
	pathLost(t, guardrailsFrom(s, manager).ServiceControl, rootID, "changed while")
}

func TestAChangeToTheAccountsOwnPoliciesLosesThePath(t *testing.T) {
	const other = "arn:aws:organizations::" + manager + ":policy/o-exampleorgid/service_control_policy/p-other001"
	for name, before := range map[string][]string{"one put there": nil, "one put beside the Deny": {denySCP}} {
		t.Run(name, func(t *testing.T) {
			changed := false
			s := changing(map[string][]string{account: before}, account, func(held map[string][]string) {
				held[account], changed = append(held[account], other), true
			})
			// The Deny is taken out of its own document once the other holds it.
			was := s.policy
			s.policy = func(n int, id string) (*orgtypes.Policy, error) {
				if id == "p-deny0001" && changed {
					return &orgtypes.Policy{Content: sdk.String(allows)}, nil
				}
				return was(n, id)
			}
			pathLost(t, guardrailsFrom(s, manager).ServiceControl, account, "changed while")
		})
	}
}

// A Deny that the account has as one type first, and then as the other, is
// on it at every moment, and in neither list when that was read.
func TestADenyMovedToThePolicyTypeAlreadyReadLosesThatPath(t *testing.T) {
	s := organized()
	was, moved := s.attached, false
	s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if target != account || kind != scp {
			return was(n, target, kind, token)
		}
		if moved {
			return attachedPolicies(fullSCP, denySCP), nil
		}
		moved = true
		return attachedPolicies(fullSCP), nil
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, account, "changed while")
	pathReadAs(t, got.ResourceControl, wholeRCPs)
}

// The Deny goes from the unit to the account, and then the account leaves the
// unit: it bears on the account all the time.
func TestAnAccountNamedTwiceIsNotAnsweredFromItsOldList(t *testing.T) {
	up := innerID
	s := changing(map[string][]string{innerID: {denySCP}}, account, func(held map[string][]string) {
		held[account], up = []string{denySCP}, movedID
	})
	was := s.parents
	s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
		if child == account {
			return parentIs(up), nil
		}
		return was(n, child, token)
	}
	got := accountsOf(guardrailsBy(s, manager, nil), account, account)
	pathLost(t, got[0].ServiceControl, account, "moved")
	pathLost(t, got[1].ServiceControl, account, "moved")
}

func TestACallAnswersNothingFromTheCallBefore(t *testing.T) {
	held := map[string][]string{}
	s := changing(held, "", nil)
	whole := s.organization
	s.organization = func() (*orgtypes.Organization, error) {
		return &orgtypes.Organization{MasterAccountId: sdk.String(manager), FeatureSet: orgtypes.OrganizationFeatureSetConsolidatedBilling}, nil
	}
	reader := guardrailsBy(s, manager, nil)
	if got := guardrailsOf(reader, account); got.ServiceControl.State() != GuardrailsOff {
		t.Errorf("for billing only: state %v", got.ServiceControl.State())
	}
	s.organization = whole
	drawn := func(root, own string) string {
		return rootID + " " + fullSCP + root + "\n" + outerID + " " + fullSCP + "\n" + innerID + " " + fullSCP + "\n" + account + " " + fullSCP + own
	}
	pathReadAs(t, guardrailsOf(reader, account).ServiceControl, drawn("", ""))
	held[account] = []string{denySCP}
	pathReadAs(t, guardrailsOf(reader, account).ServiceControl, drawn("", " "+denySCP))
	held[account], held[rootID] = nil, []string{denySCP}
	pathReadAs(t, guardrailsOf(reader, account).ServiceControl, drawn(" "+denySCP, ""))
}

func TestATypeSwitchedWhileTheGuardrailsWereReadIsNotRead(t *testing.T) {
	on, off := rootWith(typeStatus(scp, "ENABLED"), typeStatus(rcp, "ENABLED")), rootWith(typeStatus(scp, "ENABLED"))
	for name, c := range map[string]struct {
		first, then func(string) (*organizations.ListRootsOutput, error)
		says        string
	}{
		"on":           {off, on, "switched on or off while"},
		"off":          {on, off, "switched on or off while"},
		"partly on":    {off, rootWith(typeStatus(scp, "ENABLED"), typeStatus(rcp, "PENDING_ENABLE")), "PENDING_ENABLE"},
		"to no status": {on, rootWith(typeStatus(scp, "ENABLED"), typeStatus(rcp, "")), "without a status"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			s.roots = func(token string) (*organizations.ListRootsOutput, error) {
				if s.calls("ListRoots") == 1 {
					return c.first(token)
				}
				return c.then(token)
			}
			for _, got := range accountsOf(guardrailsBy(s, manager, nil), account, account) {
				pathReadAs(t, got.ServiceControl, wholeSCPs)
				pathLost(t, got.ResourceControl, "RESOURCE_CONTROL_POLICY", c.says)
				if len(got.Refused) != 0 || !slices.Equal(got.Limits, []string{got.ResourceControl.Reason()}) {
					t.Errorf("refused %+v, limits %+q", got.Refused, got.Limits)
				}
			}
			if n := s.calls("ListRoots"); n != 2 {
				t.Errorf("the root was asked for %d times, want once and once more", n)
			}
		})
	}
}

// A call that failed once is made again for the next account, as it is in the
// first reading.
func TestWhatCannotBeReadAgainLosesThePath(t *testing.T) {
	roots, list, document := organized(), organized(), organized()
	attached, policy := list.attached, document.policy
	roots.roots = func(token string) (*organizations.ListRootsOutput, error) {
		if roots.calls("ListRoots") == 2 {
			return nil, &orgtypes.TooManyRequestsException{}
		}
		return rootWith(typeStatus(scp, "ENABLED"))(token)
	}
	list.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if target == outerID && kind == scp && n == 2 {
			return nil, &orgtypes.TooManyRequestsException{}
		}
		return attached(n, target, kind, token)
	}
	document.policy = func(n int, id string) (*orgtypes.Policy, error) {
		if id == "p-deny0001" && n == 2 {
			return nil, &orgtypes.TooManyRequestsException{}
		}
		return policy(n, id)
	}
	for says, s := range map[string]*scriptedOrganizations{"the policy types": roots, outerID: list, denySCP: document} {
		got := accountsOf(guardrailsBy(s, manager, nil), account, neighbour)
		pathLost(t, got[0].ServiceControl, says, "was refused: TooManyRequestsException")
		if s == roots {
			pathLost(t, got[0].ResourceControl, says, "was refused: TooManyRequestsException")
		} else {
			pathReadAs(t, got[0].ResourceControl, wholeRCPs)
		}
		if len(got[0].Refused) != 1 || got[0].Refused[0].Code != "TooManyRequestsException" || len(got[0].Limits) != 0 {
			t.Errorf("%s: refused %+v, limits %+q", says, got[0].Refused, got[0].Limits)
		}
		pathReadAs(t, got[1].ServiceControl, strings.ReplaceAll(wholeSCPs, account, neighbour))
	}
}

func TestALevelThatChangedLosesThePathsThroughItAndNoOther(t *testing.T) {
	s := changing(map[string][]string{innerID: {denySCP}}, account, func(held map[string][]string) { held[innerID] = nil })
	was := s.parents
	s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
		if child == neighbour {
			return parentIs(movedID), nil
		}
		return was(n, child, token)
	}
	got := accountsOf(guardrailsBy(s, manager, nil), account, neighbour, account)
	pathLost(t, got[0].ServiceControl, innerID, "changed while")
	pathReadAs(t, got[1].ServiceControl, rootID+" "+fullSCP+"\n"+movedID+" "+fullSCP+"\n"+neighbour+" "+fullSCP)
	pathLost(t, got[2].ServiceControl, innerID, "changed while")
	pathReadAs(t, got[0].ResourceControl, wholeRCPs)
}

// A Deny can move from one policy's document into another's and leave every
// list as it was.
func TestAPolicyWhoseDocumentChangedMeanwhileLosesThePath(t *testing.T) {
	s := organized()
	was := s.policy
	s.policy = func(n int, id string) (*orgtypes.Policy, error) {
		if id == "p-deny0001" && n > 1 {
			return &orgtypes.Policy{Content: sdk.String(guardrailText("p-deny0002"))}, nil
		}
		return was(n, id)
	}
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, outerID, "their documents, changed while")
	pathReadAs(t, got.ResourceControl, wholeRCPs)
	if said := fmt.Sprintf("%+v %#v", got, got); strings.Contains(said, keptOut) {
		t.Errorf("a document is quoted: %s", said)
	}
}

func TestAnAccountsOwnPolicyWhoseDocumentChangedMeanwhileLosesThePath(t *testing.T) {
	s := changing(map[string][]string{account: {denySCP}}, "", nil)
	was := s.policy
	s.policy = func(n int, id string) (*orgtypes.Policy, error) {
		if id == "p-deny0001" && n > 1 {
			return &orgtypes.Policy{Content: sdk.String(allows)}, nil
		}
		return was(n, id)
	}
	pathLost(t, guardrailsFrom(s, manager).ServiceControl, account, "their documents, changed while")
}

// A unit that moves when one account was read, and the other was not, is on
// the way of the second alone where it was halfway through the run.
func TestAUnitMovedBetweenTwoAccountsLosesBothThatAreUnderIt(t *testing.T) {
	s := organized()
	was, moved := s.parents, false
	s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
		moved = moved || child == neighbour
		if child == innerID && moved {
			return parentIs(movedID), nil
		}
		return was(n, child, token)
	}
	got := accountsOf(guardrailsBy(s, manager, nil), account, neighbour)
	pathLost(t, got[0].ServiceControl, account, "moved")
	pathLost(t, got[0].ResourceControl, account, "moved")
	// The unit's parent is asked for once in each half, so both have the old one.
	pathLost(t, got[1].ServiceControl, neighbour, "moved")
	pathLost(t, got[1].ResourceControl, neighbour, "moved")
	if len(got[0].Limits) != 1 || len(got[1].Limits) != 1 {
		t.Errorf("limits %+q and %+q", got[0].Limits, got[1].Limits)
	}
}

// The neighbour is in the unit that denies at first. When the account was
// read and the neighbour was not, the account moves into it, and then
// the neighbour out: one of the two is denied at every moment.
func TestADenyThatOneAccountLeavesAndAnotherEntersIsNotInNeither(t *testing.T) {
	s := organized()
	above := map[string]string{account: movedID, neighbour: outerID, outerID: rootID, movedID: rootID}
	s.parents = func(n int, child, _ string) (*organizations.ListParentsOutput, error) {
		if child == neighbour && n == 1 {
			above[account], above[neighbour] = outerID, movedID
		}
		return parentIs(above[child]), nil
	}
	got := accountsOf(guardrailsBy(s, manager, nil), account, neighbour)
	pathLost(t, got[0].ServiceControl, account, "moved")
	pathReadAs(t, got[1].ResourceControl, rootID+" "+fullRCP+"\n"+movedID+" "+fullRCP+"\n"+neighbour+" "+fullRCP)
}

func TestTheOrganizationIsAskedForAgain(t *testing.T) {
	const changed = "the Organization that \"" + account + "\" is in, or who manages it, changed while"
	is := func(id, manager string, features orgtypes.OrganizationFeatureSet) func() (*orgtypes.Organization, error) {
		return func() (*orgtypes.Organization, error) {
			return &orgtypes.Organization{Id: &id, MasterAccountId: &manager, FeatureSet: features}, nil
		}
	}
	none := func() (*orgtypes.Organization, error) { return nil, &orgtypes.AWSOrganizationsNotInUseException{} }
	throttled := func() (*orgtypes.Organization, error) { return nil, &orgtypes.TooManyRequestsException{} }
	first := is("o-one", manager, "ALL")
	for name, c := range map[string]struct {
		first, then func() (*orgtypes.Organization, error)
		says        string
	}{
		"joined":                     {none, first, changed},
		"left":                       {first, none, changed},
		"another":                    {first, is("o-two", manager, "ALL"), changed},
		"with another manager":       {first, is("o-one", neighbour, "ALL"), changed},
		"that has other features on": {first, is("o-one", manager, "CONSOLIDATED_BILLING"), changed},
		"that cannot be read":        {first, throttled, "TooManyRequestsException"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			s.roots = rootWith(typeStatus(scp, "ENABLED"))
			s.organization = func() (*orgtypes.Organization, error) {
				if s.calls("DescribeOrganization") == 1 {
					return c.first()
				}
				return c.then()
			}
			got := guardrailsFrom(s, account)
			pathLost(t, got.ServiceControl, c.says)
			pathLost(t, got.ResourceControl, c.says)
			if got.Management != ManagementNotKnown || len(got.Refused)+len(got.Limits) != 1 {
				t.Errorf("management %v, refused %+v, limits %+q", got.Management, got.Refused, got.Limits)
			}
		})
	}
}

// Another account is known to be in the Organization by its way alone, and an
// account whose way changed may have been out of it meanwhile.
func TestAnAccountThatMovedKeepsWhoManagesWhenTheWayDidNotTell(t *testing.T) {
	for of, want := range map[string]ManagementAccount{manager: ManagementYes, account: ManagementNo, neighbour: ManagementNotKnown} {
		s := organized()
		was := s.parents
		s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
			if child == of && n > 1 {
				return parentIs(movedID), nil
			}
			return was(n, child, token)
		}
		got := guardrailsOf(guardrailsBy(s, account, nil), of)
		pathLost(t, got.ServiceControl, of, "moved")
		if got.Management != want || len(got.Limits) != 1 {
			t.Errorf("%s: management %v, limits %+q", of, got.Management, got.Limits)
		}
	}
}

func TestWithoutAClientForOrganizationsNoGuardrailIsReadAndTheRolesAre(t *testing.T) {
	got := policiesRead(readerOf(deployRole(), nil, account, nil), []Role{deploy}, []string{account})
	layerReadAs(t, got.Roles[0].Identity, wholeIdentity)
	pathLost(t, got.Accounts[0].ServiceControl, "no client")
	pathLost(t, got.Accounts[0].ResourceControl, "no client")
	if got.Accounts[0].Management != ManagementNotKnown || len(got.Accounts[0].Limits) != 1 {
		t.Errorf("management %v, limits %+q", got.Accounts[0].Management, got.Accounts[0].Limits)
	}
}

// A field of the client's type with no client in it is not nil once it is
// taken for the calls.
func TestAnOrganizationsClientThatIsNilIsNoClient(t *testing.T) {
	var none *organizations.Client
	got := policiesRead(readerOf(deployRole(), none, account, nil), []Role{deploy}, []string{account})
	layerReadAs(t, got.Roles[0].Identity, wholeIdentity)
	pathLost(t, got.Accounts[0].ServiceControl, "no client")
}

// A path lost in the first reading keeps its reason, whatever the second says
// of the account.
func TestAPathLostFirstKeepsItsReason(t *testing.T) {
	for says, then := range map[string]func(*scriptedOrganizations){
		"moved": func(s *scriptedOrganizations) {
			was := s.parents
			s.parents = func(n int, child, token string) (*organizations.ListParentsOutput, error) {
				if child == account && n == 2 {
					return parentIs(movedID), nil
				}
				return was(n, child, token)
			}
		},
		"TooManyRequestsException": func(s *scriptedOrganizations) {
			was := s.organization
			s.organization = func() (*orgtypes.Organization, error) {
				if s.calls("DescribeOrganization") == 2 {
					return nil, &orgtypes.TooManyRequestsException{}
				}
				return was()
			}
		},
	} {
		s := organized()
		s.roots = rootWith(typeStatus(scp, "PENDING_ENABLE"), typeStatus(rcp, "ENABLED"))
		then(s)
		got := guardrailsFrom(s, account)
		pathLost(t, got.ServiceControl, "PENDING_ENABLE")
		pathLost(t, got.ResourceControl, says)
	}
}

// An account whose way nobody needed at first has not moved by that.
func TestATypeSwitchedOnWhenNoneWasIsNotToldAsAMove(t *testing.T) {
	s := organized()
	s.roots = func(token string) (*organizations.ListRootsOutput, error) {
		if s.calls("ListRoots") == 1 {
			return rootWith()(token)
		}
		return rootWith(typeStatus(scp, "ENABLED"))(token)
	}
	got := guardrailsFrom(s, account)
	pathLost(t, got.ServiceControl, "switched on or off while")
	if got.ResourceControl.State() != GuardrailsOff {
		t.Errorf("the type that stayed off reads as %v: %s", got.ResourceControl.State(), got.ResourceControl.Reason())
	}
}

func TestARunStoppedBeforeTheLevelsWereListedAgainReadsNothing(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	s := organized()
	was := s.attached
	s.attached = func(n int, target string, kind orgtypes.PolicyType, token string) (*organizations.ListPoliciesForTargetOutput, error) {
		if n > 1 {
			stop()
			return nil, ctx.Err()
		}
		return was(n, target, kind, token)
	}
	for _, got := range guardrailsBy(s, manager, nil).Read(ctx, nil, []string{account, neighbour}, nil, nil, nil).Accounts {
		pathLost(t, got.ServiceControl, "organizations:ListPoliciesForTarget", rootID)
		pathLost(t, got.ResourceControl, "organizations:ListPoliciesForTarget", rootID)
	}
}

func TestEveryLevelAndPolicyIsReadOnceMoreForAllTheAccounts(t *testing.T) {
	s := organized()
	got := accountsOf(guardrailsBy(s, manager, nil), account, neighbour)
	pathReadAs(t, got[0].ServiceControl, wholeSCPs)
	pathReadAs(t, got[1].ServiceControl, strings.ReplaceAll(wholeSCPs, account, neighbour))
	for start, want := range map[string]int{
		// for each type
		"ListPoliciesForTarget " + rootID: 4, "ListPoliciesForTarget " + outerID: 4, "ListPoliciesForTarget " + innerID: 4,
		"ListPoliciesForTarget " + account: 4, "ListPoliciesForTarget " + neighbour: 4,
		"DescribeOrganization": 2, "ListRoots": 2, "ListParents": 8, "DescribePolicy p-FullAWSAccess": 2, "DescribePolicy": 6,
	} {
		if n := s.calls(start); n != want {
			t.Errorf("%s was asked %d times, want %d", start, n, want)
		}
	}
	if none := accountsOf(guardrailsBy(s, manager, nil)); len(none) != 0 {
		t.Errorf("of no account it says %+v", none)
	}
}

func TestThePathIsNotAskedForAgainWhenNothingOfItWasRead(t *testing.T) {
	s := organized()
	s.policy = func(int, string) (*orgtypes.Policy, error) { return nil, &orgtypes.AccessDeniedException{} }
	got := guardrailsFrom(s, manager)
	pathLost(t, got.ServiceControl, "AccessDeniedException")
	pathLost(t, got.ResourceControl, "AccessDeniedException")
	if s.calls("ListPoliciesForTarget") != 2 || s.calls("ListRoots") != 1 {
		t.Errorf("asked %+q", s.asked)
	}
}

func TestAPathThatDoesNotLeadToTheRootIsNotRead(t *testing.T) {
	two := parentIs(innerID)
	two.Parents = append(two.Parents, two.Parents[0])
	for name, c := range map[string]struct {
		parent *organizations.ListParentsOutput
		says   string
	}{
		"no parent":                {&organizations.ListParentsOutput{}, "AWS answered without"},
		"two parents":              {two, "AWS answered without"},
		"a parent with no id":      {&organizations.ListParentsOutput{Parents: []orgtypes.Parent{{Type: orgtypes.ParentTypeRoot}}}, "AWS answered without"},
		"a parent of another kind": {&organizations.ListParentsOutput{Parents: []orgtypes.Parent{{Id: sdk.String(innerID)}}}, "AWS answered without"},
		"a unit within itself":     {parentIs(innerID), "still climbing"},
		"another root":             {parentIs("r-other"), "r-other"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			s.parents = func(int, string, string) (*organizations.ListParentsOutput, error) { return c.parent, nil }
			got := guardrailsFrom(s, account)
			pathLost(t, got.ServiceControl, c.says)
			pathLost(t, got.ResourceControl, c.says)
			if s.calls("ListPoliciesForTarget") != 0 || len(got.Refused)+len(got.Limits) != 1 {
				t.Errorf("refused %+v, limits %+q, asked %+q", got.Refused, got.Limits, s.asked)
			}
		})
	}
}

func TestAnOrganizationsAnswerWithoutWhatWasAskedIsNotRead(t *testing.T) {
	for name, c := range map[string]struct {
		script func(*scriptedOrganizations)
		call   string
	}{
		"no organization": {func(s *scriptedOrganizations) {
			s.organization = func() (*orgtypes.Organization, error) { return nil, nil }
		}, "organizations:DescribeOrganization"},
		"no management account": {func(s *scriptedOrganizations) {
			s.organization = func() (*orgtypes.Organization, error) { return &orgtypes.Organization{}, nil }
		}, "organizations:DescribeOrganization"},
		"no root": {func(s *scriptedOrganizations) {
			s.roots = func(string) (*organizations.ListRootsOutput, error) { return &organizations.ListRootsOutput{}, nil }
		}, "organizations:ListRoots"},
		"two roots": {func(s *scriptedOrganizations) {
			s.roots = func(string) (*organizations.ListRootsOutput, error) {
				root := orgtypes.Root{Id: sdk.String(rootID), PolicyTypes: []orgtypes.PolicyTypeSummary{}}
				return &organizations.ListRootsOutput{Roots: []orgtypes.Root{root, root}}, nil
			}
		}, "organizations:ListRoots"},
		"a policy with no id": {func(s *scriptedOrganizations) {
			s.attached = func(_ int, _ string, kind orgtypes.PolicyType, _ string) (*organizations.ListPoliciesForTargetOutput, error) {
				return &organizations.ListPoliciesForTargetOutput{Policies: []orgtypes.PolicySummary{{Type: kind, Arn: sdk.String(fullSCP)}}}, nil
			}
		}, "organizations:ListPoliciesForTarget"},
		"a policy with no ARN": {func(s *scriptedOrganizations) {
			s.attached = func(_ int, _ string, kind orgtypes.PolicyType, _ string) (*organizations.ListPoliciesForTargetOutput, error) {
				return &organizations.ListPoliciesForTargetOutput{Policies: []orgtypes.PolicySummary{{Type: kind, Id: sdk.String("p-FullAWSAccess")}}}, nil
			}
		}, "organizations:ListPoliciesForTarget"},
		"nothing of the policy": {func(s *scriptedOrganizations) {
			s.policy = func(int, string) (*orgtypes.Policy, error) { return nil, nil }
		}, "organizations:DescribePolicy"},
		"no document": {func(s *scriptedOrganizations) {
			s.policy = func(int, string) (*orgtypes.Policy, error) { return &orgtypes.Policy{Content: sdk.String("")}, nil }
		}, "organizations:DescribePolicy"},
		"policies of another type": {func(s *scriptedOrganizations) {
			s.attached = func(int, string, orgtypes.PolicyType, string) (*organizations.ListPoliciesForTargetOutput, error) {
				out := attachedPolicies(fullSCP)
				out.Policies[0].Type = "TAG_POLICY"
				return out, nil
			}
		}, "organizations:ListPoliciesForTarget"},
		"another policy": {func(s *scriptedOrganizations) {
			s.policy = func(int, string) (*orgtypes.Policy, error) {
				return &orgtypes.Policy{Content: sdk.String("{}"), PolicySummary: &orgtypes.PolicySummary{Id: sdk.String("p-other001")}}, nil
			}
		}, "organizations:DescribePolicy"},
		"a document that names no policy": {func(s *scriptedOrganizations) {
			s.policy = func(int, string) (*orgtypes.Policy, error) {
				return &orgtypes.Policy{Content: sdk.String("{}"), PolicySummary: &orgtypes.PolicySummary{}}, nil
			}
		}, "organizations:DescribePolicy"},
		"a document cut short": {func(s *scriptedOrganizations) {
			s.policy = func(int, string) (*orgtypes.Policy, error) {
				return &orgtypes.Policy{Content: sdk.String(`{"Statement":[{"Sid":"` + keptOut)}, nil
			}
		}, "organizations:DescribePolicy"},
	} {
		t.Run(name, func(t *testing.T) {
			s := organized()
			c.script(s)
			got := guardrailsFrom(s, account)
			pathLost(t, got.ServiceControl, c.call, "AWS answered without")
			pathLost(t, got.ResourceControl, c.call, "AWS answered without")
			if len(got.Refused) == 0 || got.Refused[0].Call != c.call || got.Refused[0].Code != unanswered {
				t.Errorf("refused %+v", got.Refused)
			}
			if said := fmt.Sprintf("%+v", got); strings.Contains(said, keptOut) {
				t.Errorf("a document is quoted: %s", said)
			}
		})
	}
}

func TestCallersAtOnceEachReadForThemselves(t *testing.T) {
	s := organized()
	reader := guardrailsBy(s, manager, nil)
	var done sync.WaitGroup
	for i := range 20 {
		done.Add(1)
		go func() {
			defer done.Done()
			of := []string{account, neighbour}[i%2]
			got := guardrailsOf(reader, of)
			pathReadAs(t, got.ServiceControl, strings.ReplaceAll(wholeSCPs, account, of))
			pathReadAs(t, got.ResourceControl, strings.ReplaceAll(wholeRCPs, account, of))
		}()
	}
	done.Wait()
	for start, want := range map[string]int{
		"DescribeOrganization": 20 * 2, "ListRoots": 20 * 2,
		// the root, two units and the account, for each type
		"ListPoliciesForTarget": 20 * 8 * 2, "DescribePolicy": 20 * 3 * 2,
	} {
		if got := s.calls(start); got != want {
			t.Errorf("%s was called %d times, want %d", start, got, want)
		}
	}
}

func TestAnOrganizationRefusedOnceIsAskedForAgain(t *testing.T) {
	s := organized()
	was := s.organization
	s.organization = func() (*orgtypes.Organization, error) {
		if s.calls("DescribeOrganization") == 1 {
			return nil, &orgtypes.TooManyRequestsException{}
		}
		return was()
	}
	got := accountsOf(guardrailsBy(s, manager, nil), account, account)
	pathLost(t, got[0].ServiceControl, "TooManyRequestsException")
	pathReadAs(t, got[1].ServiceControl, wholeSCPs)
}

func TestWhoeverTakesTheLevelsOfAPathCannotChangeThePath(t *testing.T) {
	path := guardrailsFrom(organized(), manager).ServiceControl
	path.Levels()[0].Policies[0] = PolicyDocument{}
	path.Levels()[1] = GuardrailLevel{}
	pathReadAs(t, path, wholeSCPs)
}

func TestEveryCallForAnAccountIsNamedAndNoDocumentIs(t *testing.T) {
	var explained bytes.Buffer
	s := organized()
	guardrailsOf(guardrailsBy(s, manager, &explained), account)
	lines := strings.Split(strings.TrimSpace(explained.String()), "\n")
	if len(lines) != len(s.asked) {
		t.Fatalf("%d calls and %d lines", len(s.asked), len(lines))
	}
	for i, asked := range s.asked {
		name, _, _ := strings.Cut(asked, " ")
		if !strings.HasPrefix(lines[i], "cloudarq-collect: calling organizations:"+name+": ") {
			t.Errorf("call %d is %s and is explained as %+q", i, asked, lines[i])
		}
	}
	if strings.Contains(explained.String(), keptOut) {
		t.Errorf("a document is explained:\n%s", explained.String())
	}
}

// aboutWhatWasAsked puts the policy type or the policy a request is for in
// the place of ASKED.
func aboutWhatWasAsked(r *http.Request, body string) string {
	var asked struct{ Filter, PolicyId string }
	if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
		return err.Error()
	}
	return strings.ReplaceAll(body, "ASKED", asked.Filter+asked.PolicyId)
}

// AWS's own client reads the codes and an empty list of policy types from
// the wire as the fakes give them.
func TestOrganizationsAnswersReadTheSameFromTheWire(t *testing.T) {
	const member = `{"Organization":{"MasterAccountId":"` + manager + `","FeatureSet":"ALL"}}`
	for name, c := range map[string]struct {
		answers map[string]string
		state   GuardrailState
		says    string
	}{
		"no Organization": {map[string]string{"DescribeOrganization": `!{"__type":"AWSOrganizationsNotInUseException","Message":"m"}`}, GuardrailsNoOrganization, ""},
		"every type off":  {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd","PolicyTypes":[]}]}`}, GuardrailsOff, ""},
		"types not said":  {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd"}]}`}, GuardrailsNotRead, "AWS answered without"},
		"a type with no name": {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Status":"ENABLED"}]}]}`},
			GuardrailsNotRead, "without the name of a policy type"},
		"a type that is nothing": {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd","PolicyTypes":[null]}]}`}, GuardrailsNotRead, "got no answer that could be read"},
		"types with no status": {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY"},{"Type":"RESOURCE_CONTROL_POLICY"}]}]}`},
			GuardrailsNotRead, "without a status"},
		"types with a status nobody knows": {map[string]string{"DescribeOrganization": member, "ListRoots": `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"PAUSED"},{"Type":"RESOURCE_CONTROL_POLICY","Status":"enabled"}]}]}`},
			GuardrailsNotRead, "its status is"},
		"refused": {map[string]string{"DescribeOrganization": member, "ListRoots": `!{"__type":"AccessDeniedException","Message":"m"}`}, GuardrailsNotRead, "was refused: AccessDeniedException"},
		"a document of no policy": {map[string]string{
			"DescribeOrganization":  member,
			"ListRoots":             `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"RESOURCE_CONTROL_POLICY","Status":"ENABLED"}]}]}`,
			"ListParents":           `{"Parents":[{"Id":"r-abcd","Type":"ROOT"}]}`,
			"ListPoliciesForTarget": `{"Policies":[{"Id":"p-FullAWSAccess","Arn":"` + fullSCP + `","Type":"ASKED"}]}`,
			"DescribePolicy":        `{"Policy":{"Content":"{}"}}`,
		}, GuardrailsNotRead, "AWS answered without that policy"},
		"a document the SDK cannot read": {map[string]string{
			"DescribeOrganization":  member,
			"ListRoots":             `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"RESOURCE_CONTROL_POLICY","Status":"ENABLED"}]}]}`,
			"ListParents":           `{"Parents":[{"Id":"r-abcd","Type":"ROOT"}]}`,
			"ListPoliciesForTarget": `{"Policies":[{"Id":"p-FullAWSAccess","Arn":"` + fullSCP + `","Type":"ASKED"}]}`,
			"DescribePolicy":        `{"Policy":{"Content":"` + keptOut + `" ` + keptOut + `}}`,
		}, GuardrailsNotRead, "organizations:DescribePolicy"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AWSOrganizationsV20161128.")
				body, scripted := c.answers[action]
				if !scripted {
					t.Errorf("asked for %+q", action)
				}
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				if refused, is := strings.CutPrefix(body, "!"); is {
					w.WriteHeader(http.StatusBadRequest)
					body = refused
				}
				fmt.Fprint(w, aboutWhatWasAsked(r, body))
			}))
			defer server.Close()
			client := organizations.New(organizations.Options{
				Region:           "us-east-1",
				BaseEndpoint:     sdk.String(server.URL),
				Credentials:      credentials.NewStaticCredentialsProvider("test", "test", ""),
				RetryMaxAttempts: 1,
			})
			reader := guardrailsBy(client, account, nil)
			reader.accounts.pace.clock = &steppedClock{at: stamp}
			got := guardrailsOf(reader, account)
			for _, path := range []GuardrailPath{got.ServiceControl, got.ResourceControl} {
				if path.State() != c.state || !strings.Contains(path.Reason(), c.says) {
					t.Errorf("state %v, reason %+q", path.State(), path.Reason())
				}
			}
			if said := fmt.Sprintf("%+v", got); strings.Contains(said, keptOut) {
				t.Errorf("the document is quoted: %s", said)
			}
		})
	}
}

// steppedClock is a clock that moves only when it is slept on.
type steppedClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *steppedClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *steppedClock) sleep(_ context.Context, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

// oldRetryer is a retryer of the SDK's first kind, which gives a token for
// the first request alone.
type oldRetryer struct{ sdk.Retryer }

// The rates are AWS's for one account, halved:
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html
func TestGuardrailRequestsLeaveHalfOfAWSsRateToOthers(t *testing.T) {
	half := map[string]time.Duration{
		"DescribeOrganization": time.Second, "ListRoots": time.Second, "DescribePolicy": time.Second,
		"ListParents": 400 * time.Millisecond, "ListPoliciesForTarget": 400 * time.Millisecond,
	}
	for name, retryer := range map[string]sdk.Retryer{"the SDK's own retryer": atOnce(), "a retryer of its first kind": oldRetryer{atOnce()}} {
		t.Run(name, func(t *testing.T) {
			clock := &steppedClock{at: stamp}
			var mu sync.Mutex
			sent := map[string][]time.Time{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				action := strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "AWSOrganizationsV20161128.")
				mu.Lock()
				sent[action] = append(sent[action], clock.now())
				first := len(sent[action]) == 1
				mu.Unlock()
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				if first {
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, `{"__type":"TooManyRequestsException","Message":"m"}`)
					return
				}
				fmt.Fprint(w, aboutWhatWasAsked(r, map[string]string{
					"DescribeOrganization":  `{"Organization":{"MasterAccountId":"` + manager + `","FeatureSet":"ALL"}}`,
					"ListRoots":             `{"Roots":[{"Id":"r-abcd","PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"},{"Type":"RESOURCE_CONTROL_POLICY","Status":"ENABLED"}]}]}`,
					"ListParents":           `{"Parents":[{"Id":"r-abcd","Type":"ROOT"}]}`,
					"ListPoliciesForTarget": `{"Policies":[{"Id":"p-FullAWSAccess","Arn":"` + fullSCP + `","Type":"ASKED"},{"Id":"p-deny0001","Arn":"` + denySCP + `","Type":"ASKED"}]}`,
					"DescribePolicy":        fmt.Sprintf(`{"Policy":{"Content":%q,"PolicySummary":{"Id":"ASKED"}}}`, allows),
				}[action]))
			}))
			defer server.Close()
			reader := guardrailsBy(organizations.New(organizations.Options{
				Region: "us-east-1", BaseEndpoint: sdk.String(server.URL), Retryer: retryer,
				Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
			}), manager, nil)
			reader.accounts.pace.clock = clock
			for _, got := range accountsOf(reader, account, neighbour) {
				if got.ServiceControl.State() != GuardrailsRead || got.ResourceControl.State() != GuardrailsRead {
					t.Fatalf("not read: %+v", got)
				}
			}
			for action, apart := range half {
				if action == "ListPoliciesForTarget" && len(sent[action]) != 1+6+6 {
					t.Errorf("%s was sent %d times, want 1 throttled, 6 for the levels and 6 for them again", action, len(sent[action]))
				}
				if len(sent[action]) < 2 {
					t.Errorf("%s was sent %d times, and its first was throttled", action, len(sent[action]))
				}
				for i := 1; i < len(sent[action]); i++ {
					if gap := sent[action][i].Sub(sent[action][i-1]); gap < apart {
						t.Errorf("%s was sent %s after the last one, want %s or more", action, gap, apart)
					}
				}
			}
		})
	}
}

// A caller stopped while it waits its turn sends nothing more, and is not
// answered as if there were nothing.
func TestACallerStoppedInItsTurnSendsNothing(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	clock := &givingUp{steppedClock: steppedClock{at: stamp}, stop: stop}
	sent := &parentsSent{clock: clock}
	reader := guardrailsBy(organizations.New(organizations.Options{
		Region: "us-east-1", HTTPClient: sent, Retryer: atOnce(),
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
	}), manager, nil)
	reader.accounts.pace.clock = clock
	if _, failed := wayFrom(ctx, reader); failed != nil {
		t.Fatal(failed.reason)
	}
	if way, failed := wayFrom(ctx, reader); failed == nil || len(sent.at) != 1 || clock.waits != 1 {
		t.Errorf("%d requests were sent after %d waits, and the way is %+q", len(sent.at), clock.waits, way)
	}
}

// givingUp is a clock on which whoever waits is stopped after a moment.
type givingUp struct {
	steppedClock
	stop  func()
	waits int
}

func (g *givingUp) sleep(ctx context.Context, d time.Duration) {
	g.waits++
	g.stop()
	g.steppedClock.sleep(ctx, min(d, time.Millisecond))
}

func TestACallerWhoGivesUpTakesNoTurn(t *testing.T) {
	clock := &givingUp{steppedClock: steppedClock{at: stamp}}
	pace := callPace{clock: clock}
	if err := pace.wait(context.Background(), "one", time.Hour); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		ctx, stop := context.WithCancel(context.Background())
		clock.stop = stop
		if pace.wait(ctx, "one", time.Hour) == nil || pace.wait(ctx, "another", time.Hour) == nil {
			t.Fatal("a caller that gave up got a turn")
		}
	}
	if next := pace.next["one"]; !next.Equal(stamp.Add(time.Hour)) || !pace.next["another"].IsZero() {
		t.Errorf("after 100 callers gave up the next may go %s after the first, want 1h", next.Sub(stamp))
	}
}

func TestCallersAtOnceShareOnePace(t *testing.T) {
	clock := &steppedClock{at: stamp}
	pace := callPace{clock: clock}
	var all sync.WaitGroup
	for range 20 {
		all.Add(1)
		go func() {
			defer all.Done()
			if err := pace.wait(context.Background(), "one", time.Second); err != nil {
				t.Error(err)
			}
		}()
	}
	all.Wait()
	if last := pace.next["one"]; last.Before(stamp.Add(20 * time.Second)) {
		t.Errorf("20 callers took turns until %s after the start, want 20s or more", last.Sub(stamp))
	}
	if err := pace.wait(context.Background(), "another", time.Second); err != nil || pace.next["another"].IsZero() {
		t.Errorf("another kind waits its own turn: %v", err)
	}
}

func TestAWaitOnTheWallEndsWithItsCaller(t *testing.T) {
	wall, began := guardrailsBy(nil, manager, nil).accounts.pace.clock, time.Now()
	wall.sleep(context.Background(), time.Millisecond)
	if waited := wall.now().Sub(began); waited < time.Millisecond {
		t.Errorf("a wait of 1ms took %s", waited)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if wall.sleep(ctx, time.Minute); time.Since(began) > 30*time.Second {
		t.Error("a caller that gave up was kept waiting")
	}
}

// crowdClock is the time of callers who all run at once. It moves on only
// when every one of them waits on it, to the first moment one waits for, so
// what they do takes no time of its own. Nobody on it may wait for another
// in any other way.
type crowdClock struct {
	mu      sync.Mutex
	at      time.Time
	running int
	waiting map[time.Time][]chan struct{}
	stall   time.Duration // how far it jumps, once, the first time it moves
}

func (c *crowdClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *crowdClock) sleep(_ context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	c.mu.Lock()
	woken, until := make(chan struct{}), c.at.Add(d)
	c.waiting[until] = append(c.waiting[until], woken)
	c.stops()
	c.mu.Unlock()
	<-woken
}

// stops is one caller fewer running. The caller holds mu.
func (c *crowdClock) stops() {
	c.running--
	if c.running > 0 || len(c.waiting) == 0 {
		return
	}
	c.at = slices.MinFunc(slices.Collect(maps.Keys(c.waiting)), time.Time.Compare).Add(c.stall)
	c.stall = 0
	for until, waiting := range c.waiting {
		if until.After(c.at) {
			continue
		}
		c.running += len(waiting)
		for _, woken := range waiting {
			close(woken)
		}
		delete(c.waiting, until)
	}
}

// wayFrom asks for the way of the account in a reading of its own.
func wayFrom(ctx context.Context, reader *PolicyReader) ([]string, *unread) {
	return (&guardrailReading{guardrailReader: &reader.accounts}).way(ctx, account)
}

// waysAtOnce has this many callers ask for the way of an account twice each,
// all at once on a clock of their own.
func waysAtOnce(t *testing.T, callers int, clientOn func(*crowdClock) organizations.Options) {
	t.Helper()
	clock := &crowdClock{at: stamp, running: callers, waiting: map[time.Time][]chan struct{}{}}
	reader := guardrailsBy(organizations.New(clientOn(clock)), manager, nil)
	reader.accounts.pace.clock = clock
	var all sync.WaitGroup
	for range callers {
		all.Add(1)
		go func() {
			defer all.Done()
			for range 2 {
				if _, failed := wayFrom(context.Background(), reader); failed != nil {
					t.Error(failed.reason)
				}
			}
			clock.mu.Lock()
			defer clock.mu.Unlock()
			clock.stops()
		}()
	}
	all.Wait()
}

// parentsSent answers every ListParents with the root, and keeps when each
// request came. The ones throttled counts are throttled.
type parentsSent struct {
	clock     callClock
	throttled func(n int) bool
	mu        sync.Mutex
	at        []time.Time
}

func (p *parentsSent) Do(*http.Request) (*http.Response, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.at = append(p.at, p.clock.now())
	status, body := http.StatusOK, `{"Parents":[{"Id":"r-abcd","Type":"ROOT"}]}`
	if p.throttled != nil && p.throttled(len(p.at)) {
		status, body = http.StatusBadRequest, `{"__type":"TooManyRequestsException","Message":"m"}`
	}
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {"application/x-amz-json-1.1"}},
		Body: io.NopCloser(strings.NewReader(body)),
	}, nil
}

// apart holds that this many requests were sent, and no two of them closer
// than half of AWS's rate has them.
func (p *parentsSent) apart(t *testing.T, want int) {
	t.Helper()
	slices.SortFunc(p.at, time.Time.Compare)
	least := time.Hour
	for i := 1; i < len(p.at); i++ {
		least = min(least, p.at[i].Sub(p.at[i-1]))
	}
	if len(p.at) != want || least < 400*time.Millisecond {
		t.Errorf("%d requests were sent, two of them %s apart, want %d and 400ms or more", len(p.at), least, want)
	}
}

// renewing is credentials whose renewal begins at one moment and keeps
// everyone who asks for them until it is done, as the SDK's own cache does.
type renewing struct {
	clock       callClock
	begin, done time.Time
}

func (r renewing) Retrieve(ctx context.Context) (sdk.Credentials, error) {
	if now := r.clock.now(); !now.Before(r.begin) {
		r.clock.sleep(ctx, r.done.Sub(now))
	}
	return sdk.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
}

// atOnce is a retryer that asks again without a wait of its own.
func atOnce() sdk.RetryerV2 {
	return retry.NewStandard(func(o *retry.StandardOptions) {
		o.Backoff = retry.BackoffDelayerFunc(func(int, error) (time.Duration, error) { return 0, nil })
	})
}

func TestCallersWhoseCredentialsAreRenewedMeanwhileAreNotSentTogether(t *testing.T) {
	var sent *parentsSent
	waysAtOnce(t, 20, func(clock *crowdClock) organizations.Options {
		sent = &parentsSent{clock: clock}
		return organizations.Options{
			Region: "us-east-1", HTTPClient: sent, Retryer: atOnce(),
			Credentials: renewing{clock, stamp.Add(2 * time.Second), stamp.Add(6 * time.Second)},
		}
	})
	sent.apart(t, 40)
}

// A process that was stopped for a while finds that everyone has waited long
// enough.
func TestCallersWhoAllWaitedThroughAStallAreNotSentTogether(t *testing.T) {
	var sent *parentsSent
	waysAtOnce(t, 20, func(clock *crowdClock) organizations.Options {
		clock.stall = 10 * time.Second
		sent = &parentsSent{clock: clock}
		return organizations.Options{
			Region: "us-east-1", HTTPClient: sent, Retryer: atOnce(),
			Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		}
	})
	sent.apart(t, 40)
}

// adaptive stands for the SDK's adaptive mode, which "can delay or block the
// initial request, not just retries, when throttling is detected"
// (https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html)
// and waits on the wall's clock. This one waits on the test's: there are
// tokens for all until an answer is throttled, then one every two seconds,
// and ten a second once an answer comes that is not. Whoever finds none waits
// until there should be one, and looks again.
type adaptive struct {
	sdk.RetryerV2
	clock callClock
	mu    sync.Mutex
	next  time.Time
	apart time.Duration
}

func (a *adaptive) GetAttemptToken(ctx context.Context) (func(error) error, error) {
	for {
		a.mu.Lock()
		now := a.clock.now()
		wait := a.next.Sub(now)
		if wait <= 0 {
			a.next = now.Add(a.apart)
		}
		a.mu.Unlock()
		if wait <= 0 {
			return a.answered, nil
		}
		a.clock.sleep(ctx, wait)
	}
}

func (a *adaptive) answered(err error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case err != nil:
		a.apart = 2 * time.Second
		a.next = a.clock.now().Add(a.apart)
	case a.apart > 0:
		a.apart = 100 * time.Millisecond
	}
	return nil
}

func TestCallersKeptBackByTheirOwnRetryerAreNotSentTogether(t *testing.T) {
	var sent *parentsSent
	waysAtOnce(t, 12, func(clock *crowdClock) organizations.Options {
		sent = &parentsSent{clock: clock, throttled: func(n int) bool { return n > 4 && n <= 7 }}
		return organizations.Options{
			Region: "us-east-1", HTTPClient: sent, Retryer: &adaptive{RetryerV2: atOnce(), clock: clock},
			Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		}
	})
	sent.apart(t, 24+3)
}

func TestTheTurnIsTakenJustBeforeTheRequestIsSigned(t *testing.T) {
	var options organizations.Options
	(&callPace{}).each("one", time.Second)(&options)
	stack := middleware.NewStack("a call", func() any { return nil })
	for _, step := range []string{"GetIdentity", "Signing", "Send"} {
		if err := stack.Finalize.Add(middleware.FinalizeMiddlewareFunc(step, nil), middleware.After); err != nil {
			t.Fatal(err)
		}
	}
	if err := options.APIOptions[0](stack); err != nil {
		t.Fatal(err)
	}
	if got, want := stack.Finalize.List(), []string{"GetIdentity", "WaitForTurn", "Signing", "Send"}; !slices.Equal(got, want) {
		t.Errorf("the steps are %q, want %q", got, want)
	}
}

// A client with no step to wait before sends nothing: it does not send
// without waiting.
func TestAClientThatDoesNotSignSendsNothing(t *testing.T) {
	clock := &steppedClock{at: stamp}
	sent := &parentsSent{clock: clock}
	reader := guardrailsBy(organizations.New(organizations.Options{
		Region: "us-east-1", HTTPClient: sent,
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		APIOptions: []func(*middleware.Stack) error{func(stack *middleware.Stack) error {
			_, err := stack.Finalize.Remove("Signing")
			return err
		}},
	}), manager, nil)
	reader.accounts.pace.clock = clock
	if _, failed := wayFrom(context.Background(), reader); failed == nil || !strings.Contains(failed.refused.Message, "Signing") {
		t.Errorf("a request that is never signed came back with %+v", failed)
	}
	if len(sent.at) != 0 {
		t.Errorf("%d requests were sent", len(sent.at))
	}
}
