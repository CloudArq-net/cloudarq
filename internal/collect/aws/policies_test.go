package aws

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/smithy-go"
)

const (
	deployID     = "AROADEPLOY"
	logsARN      = "arn:aws:iam::" + account + ":policy/logs"
	readOnlyARN  = "arn:aws:iam::aws:policy/ReadOnlyAccess"
	boundaryARN  = "arn:aws:iam::" + account + ":policy/boundary"
	inlineText   = `{"Statement":[{"Sid":"KeepOutInline","Effect":"Allow","Action":"s3:*","Resource":"*"}]}`
	logsText     = `{"Statement":[{"Sid":"KeepOutLogs","Effect":"Allow","Action":"logs:*","Resource":"*"}]}`
	readOnlyText = `{"Statement":[{"Sid":"KeepOutReadOnly","Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}`
	boundaryText = `{"Statement":[{"Sid":"KeepOutBoundary","Effect":"Allow","Action":"*","Resource":"*"}]}`
)

// keptOut is in every document of these tests, and so may be in nothing the
// reads print, write or refuse with.
const keptOut = "KeepOut"

var errDenied = &smithy.GenericAPIError{Code: "AccessDenied", Message: "not authorized"}

func errGone() error {
	return &iamtypes.NoSuchEntityException{Message: sdk.String("cannot be found")}
}

// scriptedIAM answers the calls a role's policies are read with from a
// script, and keeps what it was asked. n is how many times the call was
// made, this one counted.
type scriptedIAM struct {
	mu          sync.Mutex
	asked       []string
	role        func(n int) (*iamtypes.Role, error)
	inlineNames func(n int, marker string) (*iam.ListRolePoliciesOutput, error)
	inline      func(name string) (*string, error)
	attached    func(n int, marker string) (*iam.ListAttachedRolePoliciesOutput, error)
	policy      func(n int, arn string) (*iamtypes.Policy, error)
	version     func(n int, arn, version string) (*iamtypes.PolicyVersion, error)
}

func (s *scriptedIAM) ask(call, of string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, call+" "+of)
	n := 0
	for _, a := range s.asked {
		if strings.HasPrefix(a, call+" ") {
			n++
		}
	}
	return n
}

// times is how often the call was made of this thing.
func (s *scriptedIAM) times(asked string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, a := range s.asked {
		if a == asked {
			n++
		}
	}
	return n
}

func (s *scriptedIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	role, err := s.role(s.ask("GetRole", *in.RoleName))
	return &iam.GetRoleOutput{Role: role}, err
}

func (s *scriptedIAM) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	return s.inlineNames(s.ask("ListRolePolicies", *in.RoleName), sdk.ToString(in.Marker))
}

func (s *scriptedIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	s.ask("GetRolePolicy", *in.RoleName+"/"+*in.PolicyName)
	document, err := s.inline(*in.PolicyName)
	return &iam.GetRolePolicyOutput{RoleName: in.RoleName, PolicyName: in.PolicyName, PolicyDocument: document}, err
}

func (s *scriptedIAM) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	return s.attached(s.ask("ListAttachedRolePolicies", *in.RoleName), sdk.ToString(in.Marker))
}

func (s *scriptedIAM) GetPolicy(_ context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	policy, err := s.policy(s.ask("GetPolicy", *in.PolicyArn), *in.PolicyArn)
	if policy != nil {
		policy.Arn = in.PolicyArn
	}
	return &iam.GetPolicyOutput{Policy: policy}, err
}

func (s *scriptedIAM) GetPolicyVersion(_ context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	version, err := s.version(s.ask("GetPolicyVersion", *in.PolicyArn), *in.PolicyArn, *in.VersionId)
	if version != nil {
		version.VersionId = in.VersionId
	}
	return &iam.GetPolicyVersionOutput{PolicyVersion: version}, err
}

// inlineNamed and attachedARNs are the last page of their lists. A list with
// nothing in it is there and empty, as AWS's client reads it from the wire.
func inlineNamed(names ...string) *iam.ListRolePoliciesOutput {
	return &iam.ListRolePoliciesOutput{PolicyNames: append([]string{}, names...)}
}

func attachedARNs(arns ...string) *iam.ListAttachedRolePoliciesOutput {
	out := &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: []iamtypes.AttachedPolicy{}}
	for _, arn := range arns {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: sdk.String(arn)})
	}
	return out
}

// deployRole is a role with one inline policy, two managed ones and no
// boundary, every call for it answered.
func deployRole() *scriptedIAM {
	texts := map[string]string{logsARN: logsText, readOnlyARN: readOnlyText, boundaryARN: boundaryText}
	return &scriptedIAM{
		role: func(int) (*iamtypes.Role, error) { return &iamtypes.Role{RoleId: sdk.String(deployID)}, nil },
		inlineNames: func(int, string) (*iam.ListRolePoliciesOutput, error) {
			return inlineNamed("own"), nil
		},
		inline: func(string) (*string, error) { return sdk.String(encoded(inlineText)), nil },
		attached: func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) {
			return attachedARNs(logsARN, readOnlyARN), nil
		},
		policy: func(int, string) (*iamtypes.Policy, error) {
			return &iamtypes.Policy{PolicyId: sdk.String("ANPAHELD"), DefaultVersionId: sdk.String("v3")}, nil
		},
		version: func(_ int, arn, version string) (*iamtypes.PolicyVersion, error) {
			if version != "v3" {
				return nil, errGone()
			}
			return &iamtypes.PolicyVersion{Document: sdk.String(encoded(cmp.Or(texts[arn], allows))), IsDefaultVersion: true}, nil
		},
	}
}

// bounded gives the role a permissions boundary.
func (s *scriptedIAM) bounded() *scriptedIAM {
	s.role = func(int) (*iamtypes.Role, error) {
		return &iamtypes.Role{RoleId: sdk.String(deployID), PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: sdk.String(boundaryARN)}}, nil
	}
	return s
}

var deploy = Role{RoleName: "deploy", RoleId: deployID}

func deployRead(s *scriptedIAM) RolePolicies { return roleRead(s, deploy) }

// readerOf has no client for a resource, and is asked about none.
func readerOf(roles rolePolicyCalls, guardrails guardrailCalls, caller string, explain io.Writer) *PolicyReader {
	return NewPolicyReader(roles, guardrails, nil, nil, nil, nil, Caller{Account: caller}, explain)
}

// policiesRead is a run that names no resource.
func policiesRead(r *PolicyReader, roles []Role, accounts []string) PolicyReading {
	return r.Read(context.Background(), roles, accounts, nil, nil, nil)
}

// roleRead is one role of the account, read in a run of its own.
func roleRead(iam rolePolicyCalls, role Role) RolePolicies {
	return policiesRead(readerOf(iam, nil, account, nil), []Role{role}, nil).Roles[0]
}

// documentsWritten is the documents as name=text, for a comparison that shows both.
func documentsWritten(policies []PolicyDocument) string {
	var all []string
	for _, p := range policies {
		all = append(all, p.Name()+"="+p.Text())
	}
	return strings.Join(all, "\n")
}

// wholeIdentity is what deployRole's identity layer reads as.
const wholeIdentity = "own=" + inlineText + "\n" + logsARN + "=" + logsText + "\n" + readOnlyARN + "=" + readOnlyText

// layerLost holds a layer to be not read, to give no policy, and to say each of
// these.
func layerLost(t *testing.T, layer PolicyLayer, says ...string) {
	t.Helper()
	if layer.State() != LayerNotRead || layer.Policies() != nil {
		t.Errorf("the layer is in state %v with %d policies, not a layer that was not read", layer.State(), len(layer.Policies()))
	}
	for _, words := range says {
		if !strings.Contains(layer.Reason(), words) {
			t.Errorf("the reason is %+q and does not say %+q", layer.Reason(), words)
		}
	}
}

func layerReadAs(t *testing.T, layer PolicyLayer, want string) {
	t.Helper()
	if layer.State() != LayerRead || layer.Reason() != "" || documentsWritten(layer.Policies()) != want {
		t.Errorf("state %v, reason %+q, policies\n%s\nwant\n%s", layer.State(), layer.Reason(), documentsWritten(layer.Policies()), want)
	}
}

func TestARoleIsReadWithEveryPolicyUnderItsNameOrItsARN(t *testing.T) {
	got := deployRead(deployRole())
	layerReadAs(t, got.Identity, wholeIdentity)
	if got.Boundary.State() != LayerNone || got.Boundary.Reason() != "" {
		t.Errorf("a role without a boundary has one in state %v (%s)", got.Boundary.State(), got.Boundary.Reason())
	}
	if len(got.Refused) != 0 || len(got.Limits) != 0 {
		t.Errorf("a whole read says it lacks something: %+v %+q", got.Refused, got.Limits)
	}
}

func TestTheBoundaryIsALayerOfItsOwn(t *testing.T) {
	got := deployRead(deployRole().bounded())
	layerReadAs(t, got.Boundary, boundaryARN+"="+boundaryText)
	layerReadAs(t, got.Identity, wholeIdentity)
}

func TestARoleWithNoPolicyIsReadAndHasNone(t *testing.T) {
	s := deployRole()
	s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return inlineNamed(), nil }
	s.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) { return attachedARNs(), nil }
	got := deployRead(s)
	if got.Identity.State() != LayerNone || got.Identity.Reason() != "" || got.Identity.Policies() != nil {
		t.Errorf("state %v, reason %+q", got.Identity.State(), got.Identity.Reason())
	}
}

func TestALayerNobodyReadIsNotReadAndSaysSo(t *testing.T) {
	layerLost(t, PolicyLayer{}, "nothing was said of it")
}

func TestEveryPageOfBothListsIsRead(t *testing.T) {
	s := deployRole()
	s.inlineNames = func(_ int, marker string) (*iam.ListRolePoliciesOutput, error) {
		if marker == "" {
			// "IAM might return fewer results, even when there are more".
			return &iam.ListRolePoliciesOutput{IsTruncated: true, Marker: sdk.String("i2")}, nil
		}
		if marker != "i2" {
			t.Errorf("a page was asked for by the marker %+q", marker)
		}
		return inlineNamed("own"), nil
	}
	s.attached = func(_ int, marker string) (*iam.ListAttachedRolePoliciesOutput, error) {
		if marker == "" {
			out := attachedARNs(logsARN)
			out.IsTruncated, out.Marker = true, sdk.String("a2")
			return out, nil
		}
		if marker != "a2" {
			t.Errorf("a page was asked for by the marker %+q", marker)
		}
		return attachedARNs(readOnlyARN), nil
	}
	layerReadAs(t, deployRead(s).Identity, wholeIdentity)
}

// "When IsTruncated is true, this element is present", so a page with a marker
// is not taken as the last one, whatever its flag says.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRolePolicies.html
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAttachedRolePolicies.html
func TestAPageWithAMarkerIsNotTheLastOne(t *testing.T) {
	inlined, managed := deployRole(), deployRole()
	inlined.inlineNames = func(_ int, marker string) (*iam.ListRolePoliciesOutput, error) {
		if marker == "m" {
			return inlineNamed("second"), nil
		}
		out := inlineNamed("own")
		out.Marker = sdk.String("m")
		return out, nil
	}
	layerReadAs(t, deployRead(inlined).Identity, strings.Replace(wholeIdentity, "\n", "\nsecond="+inlineText+"\n", 1))
	managed.attached = func(_ int, marker string) (*iam.ListAttachedRolePoliciesOutput, error) {
		if marker == "m" {
			return attachedARNs(readOnlyARN), nil
		}
		out := attachedARNs(logsARN)
		out.Marker = sdk.String("m")
		return out, nil
	}
	layerReadAs(t, deployRead(managed).Identity, wholeIdentity)
}

// An empty marker says nothing of what follows, as no marker does.
func TestAPageWithAnEmptyMarkerIsTheLastOneUnlessItSaysMoreFollows(t *testing.T) {
	for _, more := range []bool{false, true} {
		s := deployRole()
		s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) {
			return &iam.ListRolePoliciesOutput{PolicyNames: []string{"own"}, IsTruncated: more, Marker: sdk.String("")}, nil
		}
		if got := deployRead(s); more {
			layerLost(t, got.Identity, "iam:ListRolePolicies", "more follows")
		} else {
			layerReadAs(t, got.Identity, wholeIdentity)
		}
	}
}

func TestARefusalOnTheSecondPageLeavesNoPolicyRead(t *testing.T) {
	for _, list := range []string{"ListRolePolicies", "ListAttachedRolePolicies"} {
		t.Run(list, func(t *testing.T) {
			s := deployRole().bounded()
			if list == "ListRolePolicies" {
				s.inlineNames = func(n int, _ string) (*iam.ListRolePoliciesOutput, error) {
					if n == 2 {
						return nil, errDenied
					}
					return &iam.ListRolePoliciesOutput{PolicyNames: []string{"own"}, IsTruncated: true, Marker: sdk.String("m")}, nil
				}
			} else {
				s.attached = func(n int, _ string) (*iam.ListAttachedRolePoliciesOutput, error) {
					if n == 2 {
						return nil, errDenied
					}
					out := attachedARNs(logsARN)
					out.IsTruncated, out.Marker = true, sdk.String("m")
					return out, nil
				}
			}
			got := deployRead(s)
			layerLost(t, got.Identity, "iam:"+list, "page 2", "was refused: AccessDenied")
			layerReadAs(t, got.Boundary, boundaryARN+"="+boundaryText)
			if want := []Refused{{Call: "iam:" + list, Code: "AccessDenied", Message: "not authorized"}}; !slices.Equal(got.Refused, want) {
				t.Errorf("refused %+v, want %+v", got.Refused, want)
			}
		})
	}
}

func TestAListThatDoesNotSayHowItGoesOnOrDoesNotEndIsNotRead(t *testing.T) {
	unmarked, endless := deployRole(), deployRole()
	unmarked.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) {
		out := attachedARNs(logsARN)
		out.IsTruncated = true
		return out, nil
	}
	got := deployRead(unmarked)
	layerLost(t, got.Identity, "iam:ListAttachedRolePolicies", "more follows")
	if len(got.Refused) != 1 || got.Refused[0].Code != unanswered {
		t.Errorf("refused %+v", got.Refused)
	}
	endless.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) {
		return &iam.ListRolePoliciesOutput{PolicyNames: []string{"own"}, IsTruncated: true, Marker: sdk.String("again")}, nil
	}
	got = deployRead(endless)
	layerLost(t, got.Identity, "iam:ListRolePolicies", "100 pages")
	if endless.times("ListRolePolicies deploy") != MaxPages || len(got.Limits) != 1 || got.Limits[0] != got.Identity.Reason() {
		t.Errorf("%d pages, limits %+q", endless.times("ListRolePolicies deploy"), got.Limits)
	}
}

// One page is a list at one moment, and two are not: a policy put in the
// place of another between them can be on the page already read while the
// other is gone from the page still to come, and then neither is seen.
func TestAListThatChangedBetweenItsPagesIsNotRead(t *testing.T) {
	const replacement = "arn:aws:iam::" + account + ":policy/a-replacement"
	const changed = `the managed policies attached to the role "deploy": the list changed while its pages were read`
	// paged answers the n-th call with the n-th page, two pages a reading.
	paged := func(pages ...*iam.ListAttachedRolePoliciesOutput) *scriptedIAM {
		s := deployRole()
		s.attached = func(n int, marker string) (*iam.ListAttachedRolePoliciesOutput, error) {
			if n > len(pages) {
				return nil, errDenied
			}
			out := *pages[n-1]
			if marker == "" {
				out.IsTruncated, out.Marker = true, sdk.String("a2")
			}
			return &out, nil
		}
		return s
	}
	for name, s := range map[string]*scriptedIAM{
		"one replaced by another": paged(attachedARNs(logsARN), attachedARNs(), attachedARNs(replacement, logsARN), attachedARNs()),
		"one seen on both pages":  paged(attachedARNs(logsARN), attachedARNs(logsARN), attachedARNs(replacement), attachedARNs(logsARN)),
		"one gone from the list":  paged(attachedARNs(logsARN), attachedARNs(readOnlyARN), attachedARNs(logsARN), attachedARNs()),
	} {
		t.Run(name, func(t *testing.T) {
			got := deployRead(s)
			layerLost(t, got.Identity, changed)
			if len(got.Limits) != 1 || s.times("ListAttachedRolePolicies deploy") != 4 {
				t.Errorf("limits %+q, %d pages asked for", got.Limits, s.times("ListAttachedRolePolicies deploy"))
			}
		})
	}
	layerLost(t, deployRead(paged(attachedARNs(logsARN), attachedARNs(readOnlyARN))).Identity, "iam:ListAttachedRolePolicies", "page 1", "AccessDenied")
	// The same policies split or ordered otherwise are the same list.
	one, other := []*iam.ListAttachedRolePoliciesOutput{attachedARNs(logsARN), attachedARNs(readOnlyARN)}, []*iam.ListAttachedRolePoliciesOutput{attachedARNs(readOnlyARN, logsARN), attachedARNs()}
	layerReadAs(t, deployRead(paged(slices.Concat(one, other, other, one)...)).Identity, wholeIdentity)
}

// "If there are no inline policies embedded with the specified role, the
// operation returns an empty list", and an answer with no list in it, as
// AWS's client makes of one with no body, is not that.
func TestAnAnswerWithNoListIsNotAnEmptyList(t *testing.T) {
	inline, attached := deployRole(), deployRole()
	for _, s := range []*scriptedIAM{inline, attached} {
		s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return inlineNamed(), nil }
		s.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) { return attachedARNs(), nil }
	}
	inline.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return &iam.ListRolePoliciesOutput{}, nil }
	layerLost(t, deployRead(inline).Identity, "iam:ListRolePolicies", "AWS answered without")
	attached.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) {
		return &iam.ListAttachedRolePoliciesOutput{}, nil
	}
	layerLost(t, deployRead(attached).Identity, "iam:ListAttachedRolePolicies", "AWS answered without")

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	got := roleRead(iamAt(server), deploy)
	layerLost(t, got.Identity, "iam:ListRolePolicies", "AWS answered without")
	layerLost(t, got.Boundary, "iam:GetRole", "AWS answered without")
}

func TestOnePolicyRefusedLeavesNoPolicyRead(t *testing.T) {
	for call, refuse := range map[string]func(*scriptedIAM){
		"iam:GetRolePolicy": func(s *scriptedIAM) { s.inline = func(string) (*string, error) { return nil, errDenied } },
		"iam:GetPolicy": func(s *scriptedIAM) {
			was := s.policy
			s.policy = func(n int, arn string) (*iamtypes.Policy, error) {
				if arn == readOnlyARN {
					return nil, errDenied
				}
				return was(n, arn)
			}
		},
		"iam:GetPolicyVersion": func(s *scriptedIAM) {
			was := s.version
			s.version = func(n int, arn, version string) (*iamtypes.PolicyVersion, error) {
				if arn == readOnlyARN {
					return nil, errDenied
				}
				return was(n, arn, version)
			}
		},
	} {
		t.Run(call, func(t *testing.T) {
			s := deployRole()
			refuse(s)
			got := deployRead(s)
			layerLost(t, got.Identity, call, "was refused: AccessDenied")
			if len(got.Refused) != 1 || got.Refused[0].Call != call || got.Boundary.State() != LayerNone {
				t.Errorf("refused %+v, boundary %v", got.Refused, got.Boundary.State())
			}
		})
	}
}

func TestAPolicyDeletedBetweenTheListAndTheReadLeavesNoPolicyRead(t *testing.T) {
	inline, managed := deployRole(), deployRole()
	inline.inline = func(string) (*string, error) { return nil, errGone() }
	got := deployRead(inline)
	layerLost(t, got.Identity, "iam:GetRolePolicy", `"own"`, "NoSuchEntity")
	managed.policy = func(int, string) (*iamtypes.Policy, error) { return nil, errGone() }
	got = deployRead(managed)
	layerLost(t, got.Identity, "iam:GetPolicy", logsARN, "NoSuchEntity")
	if len(got.Refused) != 1 || got.Refused[0].Code != "NoSuchEntity" {
		t.Errorf("refused %+v", got.Refused)
	}
}

// A policy whose default version is set anew between GetPolicy and
// GetPolicyVersion answers with the version that was the default, or, when
// that one was deleted since, with none.
func TestADefaultVersionThatChangedBetweenTheTwoCallsIsAskedForAgain(t *testing.T) {
	for name, before := range map[string]func() (*iamtypes.PolicyVersion, error){
		"no longer the default": func() (*iamtypes.PolicyVersion, error) {
			return &iamtypes.PolicyVersion{Document: sdk.String(encoded(`{"old":"` + keptOut + `"}`))}, nil
		},
		"deleted since": func() (*iamtypes.PolicyVersion, error) { return nil, errGone() },
	} {
		t.Run(name, func(t *testing.T) {
			s := deployRole()
			s.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) { return attachedARNs(logsARN), nil }
			s.policy = func(n int, _ string) (*iamtypes.Policy, error) {
				return &iamtypes.Policy{PolicyId: sdk.String("ANPAHELD"), DefaultVersionId: sdk.String([]string{"v2", "v3", "v3"}[n-1])}, nil
			}
			now := s.version
			s.version = func(n int, arn, version string) (*iamtypes.PolicyVersion, error) {
				if version == "v2" {
					return before()
				}
				return now(n, arn, version)
			}
			got := deployRead(s)
			layerReadAs(t, got.Identity, "own="+inlineText+"\n"+logsARN+"="+logsText)
			if len(got.Refused) != 0 {
				t.Errorf("refused %+v, of a policy that was read", got.Refused)
			}
		})
	}
}

func TestADefaultVersionThatKeepsChangingIsNotRead(t *testing.T) {
	s := deployRole()
	s.version = func(int, string, string) (*iamtypes.PolicyVersion, error) {
		return &iamtypes.PolicyVersion{Document: sdk.String(encoded(logsText))}, nil
	}
	got := deployRead(s)
	layerLost(t, got.Identity, logsARN, "default version", "3 times")
	if s.times("GetPolicy "+logsARN) != 3 || len(got.Limits) != 1 {
		t.Errorf("asked %d times, limits %+q", s.times("GetPolicy "+logsARN), got.Limits)
	}
}

func TestARoleDeletedWhileItWasReadHasNothingRead(t *testing.T) {
	s := deployRole()
	s.role = func(int) (*iamtypes.Role, error) { return nil, errGone() }
	got := deployRead(s)
	layerLost(t, got.Identity, "iam:GetRole", "NoSuchEntity")
	layerLost(t, got.Boundary, "iam:GetRole", "NoSuchEntity")
	if len(got.Refused) != 1 {
		t.Errorf("one refusal is told as %+v", got.Refused)
	}
	// The read that was lost first keeps its own reason.
	s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return nil, errGone() }
	layerLost(t, deployRead(s).Identity, "iam:ListRolePolicies")
}

func TestAnotherRoleMadeUnderTheNameHasNothingRead(t *testing.T) {
	s := deployRole().bounded()
	got := roleRead(s, Role{RoleName: "deploy", RoleId: "AROALISTED"})
	layerLost(t, got.Identity, "another role")
	layerLost(t, got.Boundary, "another role")
	if len(got.Limits) != 1 || s.times("GetPolicy "+boundaryARN) != 0 {
		t.Errorf("limits %+q, the other role's boundary asked for %d times", got.Limits, s.times("GetPolicy "+boundaryARN))
	}
}

// A role that was there once and is not said to be there again may be another
// by now.
func TestARoleIsConfirmedToBeTheSameRole(t *testing.T) {
	for says, then := range map[string]func() (*iamtypes.Role, error){
		"another role": func() (*iamtypes.Role, error) { return &iamtypes.Role{RoleId: sdk.String("AROAANEW")}, nil },
		"AccessDenied": func() (*iamtypes.Role, error) { return nil, errDenied },
		"NoSuchEntity": func() (*iamtypes.Role, error) { return nil, errGone() },
	} {
		for _, s := range []*scriptedIAM{deployRole(), deployRole().bounded()} {
			was := s.role
			s.role = func(n int) (*iamtypes.Role, error) {
				if n == 1 {
					return was(n)
				}
				return then()
			}
			got := deployRead(s)
			layerLost(t, got.Identity, says)
			layerLost(t, got.Boundary, says)
			if len(got.Refused)+len(got.Limits) != 1 {
				t.Errorf("one failure is told as %+v %+q", got.Refused, got.Limits)
			}
		}
	}
}

// Policies refused the first time leave the boundary to be confirmed alone.
func TestABoundaryIsConfirmedWhenThePoliciesWereNotRead(t *testing.T) {
	s := deployRole().bounded()
	s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return nil, errDenied }
	was := s.role
	s.role = func(n int) (*iamtypes.Role, error) {
		if n == 1 {
			return was(n)
		}
		return &iamtypes.Role{RoleId: sdk.String(deployID)}, nil
	}
	got := deployRead(s)
	layerLost(t, got.Identity, "iam:ListRolePolicies", "AccessDenied")
	layerLost(t, got.Boundary, "the permissions boundary", "changed while")
	if s.times("ListRolePolicies deploy") != 1 {
		t.Error("policies that were not read were asked for again")
	}
}

// A boundary that could not be read leaves the policies to be confirmed alone.
func TestThePoliciesAreConfirmedWhenTheBoundaryWasNotRead(t *testing.T) {
	s := deployRole().bounded()
	was := s.policy
	s.policy = func(n int, arn string) (*iamtypes.Policy, error) {
		if arn == boundaryARN {
			return nil, errDenied
		}
		return was(n, arn)
	}
	s.inlineNames = func(n int, _ string) (*iam.ListRolePoliciesOutput, error) {
		return inlineNamed([]string{"own", "put-there"}[:n]...), nil
	}
	got := deployRead(s)
	layerLost(t, got.Identity, "the policies of the role", "changed while")
	layerLost(t, got.Boundary, "iam:GetPolicy", boundaryARN, "AccessDenied")
}

// Two calls that fail are two lines, each layer keeping what failed it first.
func TestAPolicyListRefusedTheSecondTimeKeepsItsReason(t *testing.T) {
	s := deployRole()
	role, names := s.role, s.inlineNames
	s.inlineNames = func(n int, marker string) (*iam.ListRolePoliciesOutput, error) {
		if n == 2 {
			return nil, errDenied
		}
		return names(n, marker)
	}
	s.role = func(n int) (*iamtypes.Role, error) {
		if n == 2 {
			return nil, &smithy.GenericAPIError{Code: "Throttling", Message: "Rate exceeded"}
		}
		return role(n)
	}
	got := deployRead(s)
	layerLost(t, got.Identity, "iam:ListRolePolicies", "AccessDenied")
	layerLost(t, got.Boundary, "iam:GetRole", "Throttling")
	if len(got.Refused) != 2 {
		t.Errorf("refused %+v", got.Refused)
	}
}

// A version's number is one policy's own, and one that comes with the same
// document is still another.
func TestAManagedPolicyThatIsNotTheSameIsNotRead(t *testing.T) {
	for name, now := range map[string]iamtypes.Policy{
		"another policy under the ARN": {PolicyId: sdk.String("ANPAANEW"), DefaultVersionId: sdk.String("v3")},
		"another version":              {PolicyId: sdk.String("ANPAHELD"), DefaultVersionId: sdk.String("v4")},
	} {
		t.Run(name, func(t *testing.T) {
			s := deployRole().bounded()
			was := s.policy
			s.policy = func(n int, arn string) (*iamtypes.Policy, error) {
				if arn == boundaryARN && s.times("GetPolicy "+arn) == 2 {
					return &now, nil
				}
				return was(n, arn)
			}
			got := deployRead(s)
			layerLost(t, got.Boundary, boundaryARN, "changed while")
			layerReadAs(t, got.Identity, wholeIdentity)
		})
	}
}

// The policies are listed under a name, and only GetRole says whose it is now.
func TestARoleThatIsNotSaidToBeTheOneAskedForHasNothingRead(t *testing.T) {
	refused, noRole, noID, emptyID := deployRole(), deployRole(), deployRole(), deployRole()
	refused.role = func(int) (*iamtypes.Role, error) { return nil, errDenied }
	noRole.role = func(int) (*iamtypes.Role, error) { return nil, nil }
	noID.role = func(int) (*iamtypes.Role, error) { return &iamtypes.Role{}, nil }
	emptyID.role = func(int) (*iamtypes.Role, error) { return &iamtypes.Role{RoleId: sdk.String("")}, nil }
	for says, scripts := range map[string][]*scriptedIAM{"AccessDenied": {refused}, "AWS answered without": {noRole, noID, emptyID}} {
		for _, s := range scripts {
			got := deployRead(s)
			layerLost(t, got.Identity, "iam:GetRole", says)
			layerLost(t, got.Boundary, "iam:GetRole", says)
			if len(got.Refused) != 1 || s.times("GetRole deploy") != 1 {
				t.Errorf("refused %+v, the role asked for %d times", got.Refused, s.times("GetRole deploy"))
			}
		}
	}
}

// An inline policy turned into a managed one, or the other way about, is in
// neither list when each is read on the wrong side of the change.
func TestInlinePoliciesThatChangedAroundTheAttachedListAreNotRead(t *testing.T) {
	// listed reads a role whose inline policies were these before the
	// attached ones were read, and after answers for them.
	listed := func(before []string, after func() (*iam.ListRolePoliciesOutput, error)) RolePolicies {
		s := deployRole()
		s.inlineNames = func(n int, _ string) (*iam.ListRolePoliciesOutput, error) {
			if n == 1 {
				return inlineNamed(before...), nil
			}
			return after()
		}
		return deployRead(s)
	}
	got := listed(nil, func() (*iam.ListRolePoliciesOutput, error) { return inlineNamed("was-managed"), nil })
	layerLost(t, got.Identity, "changed while")
	if len(got.Limits) != 1 {
		t.Errorf("limits %+q", got.Limits)
	}
	got = listed([]string{"own"}, func() (*iam.ListRolePoliciesOutput, error) { return nil, errDenied })
	layerLost(t, got.Identity, "iam:ListRolePolicies", "AccessDenied")
	got = listed([]string{"b", "a"}, func() (*iam.ListRolePoliciesOutput, error) { return inlineNamed("a", "b"), nil })
	if got.Identity.State() != LayerRead {
		t.Errorf("the same names in another order read as a change: %s", got.Identity.Reason())
	}
}

func TestAnAnswerWithoutWhatWasAskedIsNotAPolicy(t *testing.T) {
	for name, c := range map[string]struct {
		script func(*scriptedIAM)
		says   string
	}{
		"an inline policy with no document": {func(s *scriptedIAM) { s.inline = func(string) (*string, error) { return nil, nil } }, "iam:GetRolePolicy"},
		"an inline policy with an empty one": {func(s *scriptedIAM) {
			s.inline = func(string) (*string, error) { return sdk.String(""), nil }
		}, "iam:GetRolePolicy"},
		"an inline policy with no name": {func(s *scriptedIAM) {
			s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) { return inlineNamed("own", ""), nil }
		}, "iam:ListRolePolicies"},
		"an attached policy with no ARN": {func(s *scriptedIAM) {
			s.attached = func(int, string) (*iam.ListAttachedRolePoliciesOutput, error) { return attachedARNs(logsARN, ""), nil }
		}, "iam:ListAttachedRolePolicies"},
		"a managed policy with nothing said of it": {func(s *scriptedIAM) {
			s.policy = func(int, string) (*iamtypes.Policy, error) { return nil, nil }
		}, "iam:GetPolicy"},
		"a managed policy with no default version": {func(s *scriptedIAM) {
			s.policy = func(int, string) (*iamtypes.Policy, error) {
				return &iamtypes.Policy{PolicyId: sdk.String("ANPAHELD")}, nil
			}
		}, "iam:GetPolicy"},
		"a managed policy with an empty default version": {func(s *scriptedIAM) {
			s.policy = func(int, string) (*iamtypes.Policy, error) {
				return &iamtypes.Policy{PolicyId: sdk.String("ANPAHELD"), DefaultVersionId: sdk.String("")}, nil
			}
		}, "iam:GetPolicy"},
		"a managed policy with no id": {func(s *scriptedIAM) {
			s.policy = func(int, string) (*iamtypes.Policy, error) {
				return &iamtypes.Policy{DefaultVersionId: sdk.String("v3")}, nil
			}
		}, "iam:GetPolicy"},
		"a managed policy with an empty id": {func(s *scriptedIAM) {
			s.policy = func(int, string) (*iamtypes.Policy, error) {
				return &iamtypes.Policy{PolicyId: sdk.String(""), DefaultVersionId: sdk.String("v3")}, nil
			}
		}, "iam:GetPolicy"},
		"an inline policy that is not JSON": {func(s *scriptedIAM) {
			s.inline = func(string) (*string, error) { return sdk.String(encoded(`{"Sid":"` + keptOut)), nil }
		}, "iam:GetRolePolicy"},
		"a version that is not JSON": {func(s *scriptedIAM) {
			s.version = func(int, string, string) (*iamtypes.PolicyVersion, error) {
				return &iamtypes.PolicyVersion{Document: sdk.String(encoded(keptOut)), IsDefaultVersion: true}, nil
			}
		}, "iam:GetPolicyVersion"},
		"a version with nothing said of it": {func(s *scriptedIAM) {
			s.version = func(int, string, string) (*iamtypes.PolicyVersion, error) { return nil, nil }
		}, "iam:GetPolicyVersion"},
		"a version with no document": {func(s *scriptedIAM) {
			s.version = func(int, string, string) (*iamtypes.PolicyVersion, error) {
				return &iamtypes.PolicyVersion{IsDefaultVersion: true}, nil
			}
		}, "iam:GetPolicyVersion"},
	} {
		t.Run(name, func(t *testing.T) {
			s := deployRole()
			c.script(s)
			got := deployRead(s)
			layerLost(t, got.Identity, c.says, "AWS answered without")
			if len(got.Refused) != 1 || got.Refused[0].Code != unanswered || got.Refused[0].Call != c.says {
				t.Errorf("refused %+v", got.Refused)
			}
		})
	}
	noBoundaryARN := deployRole()
	noBoundaryARN.role = func(int) (*iamtypes.Role, error) {
		return &iamtypes.Role{RoleId: sdk.String(deployID), PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{}}, nil
	}
	got := deployRead(noBoundaryARN)
	layerLost(t, got.Boundary, "iam:GetRole", "AWS answered without")
	layerReadAs(t, got.Identity, wholeIdentity)
}

// wireIAM points AWS's own client at a server answering GetRolePolicy, for
// what only its XML shows.
func wireIAM(t *testing.T, body string) *iam.Client {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "text/xml")
		switch r.PostForm.Get("Action") {
		case "ListRolePolicies":
			fmt.Fprint(w, `<ListRolePoliciesResponse><ListRolePoliciesResult><PolicyNames><member>own</member></PolicyNames><IsTruncated>false</IsTruncated></ListRolePoliciesResult></ListRolePoliciesResponse>`)
		case "ListAttachedRolePolicies":
			fmt.Fprint(w, `<ListAttachedRolePoliciesResponse><ListAttachedRolePoliciesResult><AttachedPolicies/><IsTruncated>false</IsTruncated></ListAttachedRolePoliciesResult></ListAttachedRolePoliciesResponse>`)
		case "GetRolePolicy":
			fmt.Fprint(w, `<GetRolePolicyResponse><GetRolePolicyResult><RoleName>deploy</RoleName><PolicyName>own</PolicyName><PolicyDocument>`+body+`</PolicyDocument></GetRolePolicyResult></GetRolePolicyResponse>`)
		case "GetRole":
			fmt.Fprint(w, `<GetRoleResponse><GetRoleResult><Role><RoleId>`+deployID+`</RoleId></Role></GetRoleResult></GetRoleResponse>`)
		default:
			t.Errorf("asked for %+q", r.PostForm.Get("Action"))
		}
	}))
	t.Cleanup(server.Close)
	return iamAt(server)
}

// iamAt is AWS's own client, reading from a server standing in for IAM.
func iamAt(server *httptest.Server) *iam.Client {
	return iam.New(iam.Options{
		Region:           "us-east-1",
		BaseEndpoint:     sdk.String(server.URL),
		Credentials:      credentials.NewStaticCredentialsProvider("test", "test", ""),
		RetryMaxAttempts: 1,
		// A server that hangs up is asked nothing more on that connection.
		HTTPClient: awshttp.NewBuildableClient().WithTransportOptions(func(t *http.Transport) { t.DisableKeepAlives = true }),
	})
}

func TestADocumentIsDecodedAsPercentEncodingAndAPlusSignIsAPlusSign(t *testing.T) {
	const text = `{"Statement":{"Resource":"arn:aws:s3:::a+b/100% of é/*"}}`
	for name, sent := range map[string]string{
		"a plus sign encoded":  encoded(text),
		"a plus sign as it is": strings.ReplaceAll(encoded(text), "%2B", "+"),
	} {
		got := roleRead(wireIAM(t, sent), deploy)
		t.Run(name, func(t *testing.T) { layerReadAs(t, got.Identity, "own="+text) })
	}
}

func TestADocumentThatDoesNotDecodeIsNotReadAndNotQuoted(t *testing.T) {
	for name, sent := range map[string]string{
		"a malformed escape":      keptOut + "%zz",
		"an escape cut short":     keptOut + "%2",
		"bytes that are not text": keptOut + "%FF",
	} {
		t.Run(name, func(t *testing.T) {
			got := roleRead(wireIAM(t, sent), deploy)
			layerLost(t, got.Identity, `"own"`, "percent-encoded")
			if said := fmt.Sprintf("%+v", got); strings.Contains(said, keptOut) {
				t.Errorf("the document is quoted: %s", said)
			}
		})
	}
}

// The SDK's words for an answer it cannot read quote it: "invalid character
// entity &KeepOut;".
func TestAnAnswerTheSDKCannotReadIsNotQuoted(t *testing.T) {
	got := roleRead(wireIAM(t, "&"+keptOut+";"), deploy)
	layerLost(t, got.Identity, "iam:GetRolePolicy", "got no answer")
	want := []Refused{{Call: "iam:GetRolePolicy", Code: unanswered, Message: "what came in answer could not be read; it is not quoted, since it can hold a policy"}}
	if !slices.Equal(got.Refused, want) {
		t.Errorf("refused %+v, want %+v", got.Refused, want)
	}
}

// A role's own policies, its boundary and a guardrail are held to what a
// resource's policy is.
func TestJSONThatIsNotAPolicyIsNoRolesPolicyAndNoGuardrail(t *testing.T) {
	for name, text := range noPolicies {
		t.Run(name, func(t *testing.T) {
			const says = "in a form that is not a policy"
			inline := deployRole().bounded()
			inline.inline = func(string) (*string, error) { return sdk.String(encoded(text)), nil }
			got := deployRead(inline)
			layerLost(t, got.Identity, "iam:GetRolePolicy", `"own"`, says)
			layerReadAs(t, got.Boundary, boundaryARN+"="+boundaryText)
			lines(t, got.Refused, got.Limits, 1)
			said := fmt.Sprintf("%+v", got)

			for _, of := range []string{logsARN, boundaryARN} {
				managed := deployRole().bounded()
				was := managed.version
				managed.version = func(n int, arn, version string) (*iamtypes.PolicyVersion, error) {
					if arn == of {
						return &iamtypes.PolicyVersion{Document: sdk.String(encoded(text)), IsDefaultVersion: true}, nil
					}
					return was(n, arn, version)
				}
				got := deployRead(managed)
				lost, kept, whole := got.Identity, got.Boundary, boundaryARN+"="+boundaryText
				if of == boundaryARN {
					lost, kept, whole = got.Boundary, got.Identity, wholeIdentity
				}
				layerLost(t, lost, "iam:GetPolicyVersion", of, says)
				layerReadAs(t, kept, whole)
				lines(t, got.Refused, got.Limits, 1)
				said += fmt.Sprintf("%+v", got)
			}

			for of, lose := range map[string]func(AccountGuardrails) (lost, kept GuardrailPath, whole string){
				denySCP: func(a AccountGuardrails) (GuardrailPath, GuardrailPath, string) {
					return a.ServiceControl, a.ResourceControl, wholeRCPs
				},
				fullRCP: func(a AccountGuardrails) (GuardrailPath, GuardrailPath, string) {
					return a.ResourceControl, a.ServiceControl, wholeSCPs
				},
			} {
				s := organized()
				was := s.policy
				s.policy = func(n int, id string) (*orgtypes.Policy, error) {
					if strings.HasSuffix(of, "/"+id) {
						return &orgtypes.Policy{Content: sdk.String(text)}, nil
					}
					return was(n, id)
				}
				got := guardrailsFrom(s, manager)
				lost, kept, whole := lose(got)
				pathLost(t, lost, "organizations:DescribePolicy", of, says)
				pathReadAs(t, kept, whole)
				lines(t, got.Refused, got.Limits, 1)
				said += fmt.Sprintf("%+v", got)
			}
			if strings.Contains(said, keptOut) {
				t.Errorf("a document is quoted: %s", said)
			}
		})
	}
}

// answering is a server that gives these bytes for an answer, whatever it is
// asked, and hangs up.
func answering(t *testing.T, raw string) *httptest.Server {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Hanging up on a request not read whole is a reset, and no answer.
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		fmt.Fprint(conn, raw)
	}))
	t.Cleanup(server.Close)
	return server
}

// sized is an answer that is HTTP.
func sized(status, body string) string {
	return fmt.Sprintf("HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
}

// Whatever comes in answer, and is no answer of AWS's, can hold a policy.
func TestNoAnswerThatCannotBeReadIsQuoted(t *testing.T) {
	for name, raw := range map[string]string{
		"an error that is not XML":        sized("400 Bad Request", "<ErrorResponse><22"+keptOut+"></ErrorResponse>"),
		"an error with a broken entity":   sized("403 Forbidden", "<ErrorResponse><Error><Code>&"+keptOut+";</Code></Error></ErrorResponse>"),
		"an error of a known code":        sized("404 Not Found", "<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse><"+keptOut+" &"),
		"an error cut short":              "HTTP/1.1 400 Bad Request\r\nContent-Length: 999\r\n\r\n<" + keptOut,
		"an error in broken chunks":       "HTTP/1.1 400 Bad Request\r\nTransfer-Encoding: chunked\r\n\r\n" + keptOut + "\r\n",
		"an answer that is not XML":       sized("200 OK", "<22"+keptOut+">"),
		"an answer that is not HTTP":      `{"Sid":"` + keptOut + `"}` + "\r\n\r\n",
		"a header that is not one":        "HTTP/1.1 200 OK\r\n{" + keptOut + "}\r\n\r\n",
		"a length that is not one":        "HTTP/1.1 200 OK\r\nContent-Length: " + keptOut + "\r\n\r\n",
		"a place to go that is not a URL": "HTTP/1.1 302 Found\r\nLocation: http://a b/%zz" + keptOut + "\r\nContent-Length: 0\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			got := roleRead(iamAt(answering(t, raw)), deploy)
			for _, refused := range got.Refused {
				known := refused.Code == "NoSuchEntity" && refused.Message == ""
				if !known && (refused.Code != unanswered || refused.Message != "what came in answer could not be read; it is not quoted, since it can hold a policy") {
					t.Errorf("refused %+v", refused)
				}
			}
			layerLost(t, got.Identity)
			if said := fmt.Sprintf("%+v %s %s", got, got.Identity.Reason(), got.Boundary.Reason()); len(got.Refused) == 0 || strings.Contains(said, keptOut) {
				t.Errorf("the answer is quoted, or nothing is said: %s", said)
			}
		})
	}
}

// systemRefuses is what this system says of a connection to gone, which is closed:
// "connection refused" on Linux and macOS, a sentence of its own on Windows.
func systemRefuses(t *testing.T, gone *httptest.Server) string {
	t.Helper()
	_, err := net.Dial("tcp", gone.Listener.Addr().String())
	var said syscall.Errno
	if !errors.As(err, &said) {
		t.Fatalf("a closed server was not refused by the system: %v", err)
	}
	return said.Error()
}

func TestAWordOfAWSsAndAConnectionThatFailedAreKept(t *testing.T) {
	const body = "<ErrorResponse><Error><Code>Throttling</Code><Message>Rate exceeded</Message></Error></ErrorResponse>"
	got := roleRead(iamAt(answering(t, sized("400 Bad Request", body))), deploy)
	if want := (Refused{Call: "iam:ListRolePolicies", Code: "Throttling", Message: "Rate exceeded"}); len(got.Refused) != 2 || got.Refused[0] != want {
		t.Errorf("refused %+v, want %+v first", got.Refused, want)
	}
	gone := answering(t, "")
	hungUp := roleRead(iamAt(gone), deploy)
	gone.Close()
	for says, got := range map[string]RolePolicies{"EOF": hungUp, systemRefuses(t, gone): roleRead(iamAt(gone), deploy)} {
		if len(got.Refused) != 2 || got.Refused[0].Code != unanswered || !strings.Contains(got.Refused[0].Message, says) {
			t.Errorf("refused %+v, want the words %q", got.Refused, says)
		}
	}
}

// Neither a certificate that is not trusted nor a wait that ran out has
// anything of an answer in its words.
func TestTheWordsOfACertificateAndOfATimeoutAreKept(t *testing.T) {
	untrusted := httptest.NewUnstartedServer(nil)
	untrusted.Config.ErrorLog = log.New(io.Discard, "", 0)
	untrusted.StartTLS()
	defer untrusted.Close()
	done := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))
	defer silent.Close()
	defer close(done)
	for name, client := range map[string]*iam.Client{
		"certificate": iamAt(untrusted),
		"timeout": iam.New(iamAt(silent).Options(), func(o *iam.Options) {
			o.HTTPClient = awshttp.NewBuildableClient().WithTimeout(20 * time.Millisecond)
		}),
	} {
		got := roleRead(client, deploy)
		if len(got.Refused) != 2 || got.Refused[0].Code != unanswered || !strings.Contains(got.Refused[0].Message, "request send failed") {
			t.Errorf("%s: refused %+v, want its own words", name, got.Refused)
		}
	}
}

func TestARefusalNamesNoPersonAndAReasonHasNoneOfAWSsWords(t *testing.T) {
	s := deployRole()
	s.inline = func(string) (*string, error) {
		return nil, &smithy.GenericAPIError{Code: "AccessDenied", Message: "User: arn:aws:iam::" + account + ":user/jo is not authorized"}
	}
	got := deployRead(s)
	if len(got.Refused) != 1 || got.Refused[0].Message != "User: arn:aws:iam::"+account+":user/(removed) is not authorized" {
		t.Errorf("refused %+v", got.Refused)
	}
	if strings.Contains(got.Identity.Reason(), "User") {
		t.Errorf("the reason has AWS's words: %s", got.Identity.Reason())
	}
}

func TestAManagedPolicyIsReadOnceAndAskedAboutOnceMoreForEveryRoleAndBoundary(t *testing.T) {
	s := deployRole()
	s.role = func(int) (*iamtypes.Role, error) {
		return &iamtypes.Role{RoleId: sdk.String(deployID), PermissionsBoundary: &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: sdk.String(logsARN)}}, nil
	}
	var roles []Role
	for i := range 20 {
		roles = append(roles, Role{RoleName: fmt.Sprintf("role-%d", i), RoleId: deployID})
	}
	for _, got := range policiesRead(readerOf(s, nil, account, nil), roles, nil).Roles {
		layerReadAs(t, got.Identity, wholeIdentity)
		layerReadAs(t, got.Boundary, logsARN+"="+logsText)
	}
	for asked, want := range map[string]int{
		"GetPolicy " + logsARN: 2, "GetPolicyVersion " + logsARN: 1, "GetPolicy " + readOnlyARN: 2, "GetPolicyVersion " + readOnlyARN: 1,
		"GetRole role-7": 2, "ListRolePolicies role-7": 2, "ListAttachedRolePolicies role-7": 2, "GetRolePolicy role-7/own": 2,
	} {
		if s.times(asked) != want {
			t.Errorf("%s was asked %d times, want %d", asked, s.times(asked), want)
		}
	}
}

func TestAPolicyRefusedToOneRoleIsAskedForAgainForTheNext(t *testing.T) {
	s := deployRole()
	was := s.policy
	s.policy = func(n int, arn string) (*iamtypes.Policy, error) {
		if n == 1 {
			return nil, errDenied
		}
		return was(n, arn)
	}
	got := policiesRead(readerOf(s, nil, account, nil), []Role{deploy, deploy}, nil).Roles
	layerLost(t, got[0].Identity, "AccessDenied")
	layerReadAs(t, got[1].Identity, wholeIdentity)
}

func TestADocumentHasNoWrittenForm(t *testing.T) {
	got := deployRead(deployRole().bounded())
	path := GuardrailPath{state: GuardrailsRead, levels: []GuardrailLevel{{Target: "r-abcd", Policies: got.Identity.Policies()}}}
	type holder struct{ inside PolicyDocument }
	for _, v := range []any{
		got, &got, got.Identity, got.Identity.Policies(), got.Identity.Policies()[0], &got.Identity.Policies()[0],
		map[string]PolicyDocument{"p": got.Identity.Policies()[0]}, holder{got.Identity.Policies()[0]},
		path, AccountGuardrails{ServiceControl: path}, path.levels, path.levels[0],
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%c", "%U", "%t", "%p", "%e", "%w", "%z"} {
			if said := fmt.Sprintf(verb, v); strings.Contains(said, keptOut) || strings.Contains(said, fmt.Sprintf("%x", keptOut)) || strings.Contains(said, fmt.Sprintf("%X", keptOut)) {
				t.Errorf("%s prints a document of a %T: %s", verb, v, said)
			}
		}
		if _, inside := v.(holder); inside {
			continue // encoding/json never reads an unexported field
		}
		out, err := json.Marshal(v)
		if !errors.Is(err, errNoWrittenForm) || strings.Contains(string(out)+err.Error(), keptOut) {
			t.Errorf("a %T was written as %s, error %v", v, out, err)
		}
	}
	if said := fmt.Sprint(got.Identity.Policies()[0]); said != `policy "own"` {
		t.Errorf("a document prints as %s", said)
	}
	// None and not read hold no document, and still have no written form:
	// "{}" would say neither.
	for _, v := range []any{PolicyLayer{}, GuardrailPath{}} {
		if _, err := json.Marshal(v); !errors.Is(err, errNoWrittenForm) {
			t.Errorf("a %T was written, error %v", v, err)
		}
	}
}

func TestWhoeverTakesTheListOfALayerCannotChangeTheLayer(t *testing.T) {
	layer := deployRead(deployRole()).Identity
	layer.Policies()[0] = PolicyDocument{}
	layerReadAs(t, layer, wholeIdentity)
}

func TestEveryCallForARoleIsNamedBeforeItIsMade(t *testing.T) {
	var explained bytes.Buffer
	s := deployRole().bounded()
	before := func(call string) {
		if lines := strings.Split(strings.TrimSpace(explained.String()), "\n"); !strings.HasPrefix(lines[len(lines)-1], "cloudarq-collect: calling iam:"+call+": ") {
			t.Errorf("%s was made after %+q", call, lines[len(lines)-1])
		}
	}
	role, inline := s.role, s.inline
	s.role = func(n int) (*iamtypes.Role, error) { before("GetRole"); return role(n) }
	s.inline = func(name string) (*string, error) { before("GetRolePolicy"); return inline(name) }
	policiesRead(readerOf(s, nil, account, &explained), []Role{deploy}, nil)
	if lines := strings.Count(explained.String(), "\n"); lines != len(s.asked) || lines != 17 {
		t.Errorf("%d calls and %d lines, want 17 of each:\n%s", len(s.asked), lines, explained.String())
	}
	if strings.Contains(explained.String(), keptOut) {
		t.Errorf("a document is explained:\n%s", explained.String())
	}
}

// lineByLine is an explain writer that no two may write to at once.
type lineByLine struct {
	writing atomic.Bool
	crossed atomic.Bool
}

func (w *lineByLine) Write(line []byte) (int, error) {
	if !w.writing.CompareAndSwap(false, true) {
		w.crossed.Store(true)
	}
	time.Sleep(100 * time.Microsecond)
	w.writing.Store(false)
	return len(line), nil
}

func TestCallsMadeAtOnceAreNamedOneAtATime(t *testing.T) {
	var explained lineByLine
	reader := readerOf(deployRole(), nil, account, &explained)
	var done sync.WaitGroup
	for range 8 {
		done.Add(1)
		go func() {
			defer done.Done()
			policiesRead(reader, []Role{deploy}, nil)
		}()
	}
	done.Wait()
	if explained.crossed.Load() {
		t.Error("two calls were named at once")
	}
}
