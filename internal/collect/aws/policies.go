package aws

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptrace"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// LayerState is what is known of a layer of policy. The zero value is
// LayerNotRead: a layer nobody read is not an empty one.
type LayerState int

const (
	// LayerNotRead is a layer that was not read, or not read whole.
	LayerNotRead LayerState = iota
	// LayerNone is a layer that was read and holds no policy.
	LayerNone
	// LayerRead is a layer read whole, with its policies.
	LayerRead
)

// errNoWrittenForm is what encoding/json is told of anything that holds a
// policy document.
var errNoWrittenForm = errors.New("a policy document is read to be evaluated and has no written form")

// PolicyDocument is one policy's document, in memory only: it is evaluated
// and never written, so it refuses to be JSON and prints as its name.
type PolicyDocument struct {
	name string
	// text is behind a pointer because fmt asks no Formatter of a value it
	// finds in another type's unexported field, and prints that value's
	// fields itself: a pointer inside a struct prints as an address.
	text *string
}

// Name is what the policy is called by: an inline policy's name, and any
// other's ARN.
func (p PolicyDocument) Name() string { return p.name }

// Text is the document, as the JSON text AWS holds.
func (p PolicyDocument) Text() string { return sdk.ToString(p.text) }

// Format prints the policy's name, whatever the verb, and never its document.
func (p PolicyDocument) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "policy %+q", p.name) }

// MarshalText refuses, to encoding/json and encoding/xml alike.
func (p PolicyDocument) MarshalText() ([]byte, error) { return nil, errNoWrittenForm }

// PolicyLayer is a role's own policies, or its permissions boundary: read
// whole, read and empty, or not read. The zero value was not read.
type PolicyLayer struct {
	state    LayerState
	why      *unread // why it was not read, when somebody said
	policies []PolicyDocument
}

// layerOf is a layer of these policies, or one that was not read.
func layerOf(policies []PolicyDocument, failed *unread) PolicyLayer {
	switch {
	case failed != nil:
		return PolicyLayer{why: failed}
	case len(policies) == 0:
		return PolicyLayer{state: LayerNone}
	}
	return PolicyLayer{state: LayerRead, policies: policies}
}

// State is what is known of the layer.
func (l PolicyLayer) State() LayerState { return l.state }

// Reason is why the layer was not read, and "" for one that was. It names
// the call, what it was asked of and AWS's code, and has none of AWS's
// words, which can name a person.
func (l PolicyLayer) Reason() string { return reasonUnread(l.state == LayerNotRead, l.why) }

// Policies is every policy of a layer that was read, and nil for any other.
func (l PolicyLayer) Policies() []PolicyDocument { return slices.Clone(l.policies) }

// MarshalText refuses, for an empty layer too, which would otherwise be
// written the same as one that was not read.
func (l PolicyLayer) MarshalText() ([]byte, error) { return nil, errNoWrittenForm }

// reasonUnread is the reason a layer or a path gives, when it was not read
// and when nobody said why.
func reasonUnread(notRead bool, why *unread) string {
	switch {
	case !notRead:
		return ""
	case why == nil:
		return "nothing was said of it"
	}
	return why.reason
}

// confirmed is what is left of a layer that a second reading gave as again:
// the layer where it holds the same, and one that was not read where it does
// not. of is what the layer is, for the reason.
func (l PolicyLayer) confirmed(again PolicyLayer, of string) PolicyLayer {
	switch {
	case l.state == LayerNotRead:
		return l
	case again.state == LayerNotRead:
		return again
	case !sameItems(l.policies, again.policies):
		return PolicyLayer{why: unreadLimit(of + " changed while the policies were read")}
	}
	return l
}

// RolePolicies is what was read of one role. Refused and Limits are the
// lines a bundle says it with, as Collect writes its own: every layer that
// was not read has one in one of the two.
type RolePolicies struct {
	// Identity is the role's inline policies and its attached managed
	// policies, each at its default version, as one layer.
	Identity PolicyLayer
	// Boundary is the policy set as the role's permissions boundary.
	Boundary PolicyLayer
	Refused  []Refused
	Limits   []string
}

// rolePolicyCalls are the calls a role's policies are read with. A role in
// ListRoles' answer comes without its boundary: "This operation does not
// return the following attributes ... PermissionsBoundary", "To view all of
// the information for a role, see GetRole".
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html
type rolePolicyCalls interface {
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error)
	GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error)
	GetPolicy(context.Context, *iam.GetPolicyInput, ...func(*iam.Options)) (*iam.GetPolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
}

var _ rolePolicyCalls = (*iam.Client)(nil)

// roleReader reads the policies of the roles of an account. It makes its calls
// one after another, as Collect does, and leaves asking again after a
// throttled one to the client.
type roleReader struct {
	calls  rolePolicyCalls
	naming *callNaming
}

// roleReading is one reading of a run's roles, with each managed policy once
// however many of them hold it.
type roleReading struct {
	*roleReader
	managed readOnce[string, managedPolicy]
	// versions is what the reading before this one read of each managed
	// policy, whose documents need not be read again.
	versions map[string]managedPolicy
}

// managedPolicy is a managed policy at its default version. A version's
// document never changes: "the changed policy doesn't overwrite the existing
// policy. Instead, IAM creates a new version of the managed policy", and a
// version deleted leaves its number unused
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_managed-versioning.html).
// The numbers are one policy's: another made under the ARN of a deleted one
// begins them anew, and is told by its id, "The stable and unique string
// identifying the policy"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_Policy.html).
type managedPolicy struct {
	id, version string
	document    PolicyDocument
}

// rolesRun is the roles of a run, for readThenConfirm.
type rolesRun struct {
	reader *roleReader
	asked  []Role
	read   []RolePolicies
	first  roleReading
}

func (r *rolesRun) readAll(ctx context.Context) {
	r.first = roleReading{roleReader: r.reader}
	for _, asked := range r.asked {
		r.read = append(r.read, r.first.role(ctx, asked, true))
	}
}

func (r *rolesRun) confirmAll(ctx context.Context) {
	second := roleReading{roleReader: r.reader, versions: r.first.managed.kept}
	for i, asked := range r.asked {
		role := &r.read[i]
		identity := role.Identity.state != LayerNotRead
		if identity || role.Boundary.state != LayerNotRead {
			role.confirm(second.role(ctx, asked, identity), asked.RoleName)
		}
		role.Refused, role.Limits = r.reader.naming.linesFor(role.Identity.why, role.Boundary.why)
	}
}

// confirm loses each layer that a second reading did not give the same.
func (p *RolePolicies) confirm(again RolePolicies, role string) {
	p.Identity = p.Identity.confirmed(again.Identity, fmt.Sprintf("the policies of the role %+q, or their documents,", role))
	p.Boundary = p.Boundary.confirmed(again.Boundary, fmt.Sprintf("the permissions boundary of the role %+q, or its document,", role))
}

// role reads the policies of a role once, those of its own only when identity
// says so. They are listed under its name, and GetRole, asked last, says by the
// id whether that is still the role ListRoles gave: without its answer nothing
// was read of the role.
func (r *roleReading) role(ctx context.Context, asked Role, identity bool) RolePolicies {
	var out RolePolicies
	name := asked.RoleName
	if identity {
		out.Identity = layerOf(r.identity(ctx, name))
	}

	const call = "iam:GetRole"
	of := fmt.Sprintf("the role %+q, for its id and its permissions boundary", name)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*iam.GetRoleOutput, error) {
		return r.calls.GetRole(ctx, &iam.GetRoleInput{RoleName: &name})
	})
	switch {
	case failed != nil:
	case answer.Role == nil || sdk.ToString(answer.Role.RoleId) == "":
		failed = answeredWithout(call, of, "the role and its id")
	case *answer.Role.RoleId != asked.RoleId:
		failed = unreadLimit(fmt.Sprintf("another role was made under the name %+q while it was read", name))
	}
	if failed != nil {
		out.Identity.lose(failed)
		out.Boundary = layerOf(nil, failed)
		return out
	}

	if answer.Role.PermissionsBoundary == nil {
		out.Boundary = layerOf(nil, nil)
		return out
	}
	arn := sdk.ToString(answer.Role.PermissionsBoundary.PermissionsBoundaryArn)
	if arn == "" {
		out.Boundary = layerOf(nil, answeredWithout(call, of, "the ARN of the boundary it says there is"))
		return out
	}
	boundary, failed := r.policy(ctx, arn)
	out.Boundary = layerOf([]PolicyDocument{boundary}, failed)
	return out
}

// lose makes a layer one that was not read, for something learned after it
// was. One lost already keeps its first reason.
func (l *PolicyLayer) lose(failed *unread) {
	if l.state != LayerNotRead {
		*l = PolicyLayer{why: failed}
	}
}

// identity reads a role's inline and attached policies, or says why not all
// of them.
func (r *roleReading) identity(ctx context.Context, role string) ([]PolicyDocument, *unread) {
	inline, failed := r.inlineNames(ctx, role)
	if failed != nil {
		return nil, failed
	}
	attached, failed := r.attachedARNs(ctx, role)
	if failed != nil {
		return nil, failed
	}
	var policies []PolicyDocument
	for _, name := range inline {
		policy, failed := r.inline(ctx, role, name)
		if failed != nil {
			return nil, failed
		}
		policies = append(policies, policy)
	}
	for _, arn := range attached {
		policy, failed := r.policy(ctx, arn)
		if failed != nil {
			return nil, failed
		}
		policies = append(policies, policy)
	}
	return policies, nil
}

func (r *roleReader) inlineNames(ctx context.Context, role string) ([]string, *unread) {
	const call = "iam:ListRolePolicies"
	of := fmt.Sprintf("the names of the inline policies of the role %+q", role)
	names, failed := everyPage(ctx, r.naming, call, of, func(ctx context.Context, marker *string) (listPage[string], error) {
		answer, err := r.calls.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: &role, Marker: marker})
		if err != nil {
			return listPage[string]{}, err
		}
		return markedPage(answer.PolicyNames, answer.IsTruncated, answer.Marker), nil
	})
	if failed == nil && slices.Contains(names, "") {
		return nil, answeredWithout(call, of, "the name of a policy it lists")
	}
	return names, failed
}

func (r *roleReader) attachedARNs(ctx context.Context, role string) ([]string, *unread) {
	const call = "iam:ListAttachedRolePolicies"
	of := fmt.Sprintf("the managed policies attached to the role %+q", role)
	attached, failed := everyPage(ctx, r.naming, call, of, func(ctx context.Context, marker *string) (listPage[types.AttachedPolicy], error) {
		answer, err := r.calls.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: &role, Marker: marker})
		if err != nil {
			return listPage[types.AttachedPolicy]{}, err
		}
		return markedPage(answer.AttachedPolicies, answer.IsTruncated, answer.Marker), nil
	})
	if failed != nil {
		return nil, failed
	}
	var arns []string
	for _, policy := range attached {
		arn := sdk.ToString(policy.PolicyArn)
		if arn == "" {
			return nil, answeredWithout(call, of, "the ARN of a policy it lists")
		}
		arns = append(arns, arn)
	}
	return arns, nil
}

// inline reads one inline policy. AWS returns with it "The name of the policy"
// and "The role the policy is associated with", so an answer that has not the
// two asked for is about something else.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRolePolicy.html
func (r *roleReader) inline(ctx context.Context, role, name string) (PolicyDocument, *unread) {
	const call = "iam:GetRolePolicy"
	of := fmt.Sprintf("the inline policy %+q of the role %+q", name, role)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*iam.GetRolePolicyOutput, error) {
		return r.calls.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: &role, PolicyName: &name})
	})
	if failed != nil {
		return PolicyDocument{}, failed
	}
	if sdk.ToString(answer.RoleName) != role || sdk.ToString(answer.PolicyName) != name {
		return PolicyDocument{}, answeredWithout(call, of, "the names of that role and that policy")
	}
	return iamDocument(call, of, name, answer.PolicyDocument)
}

// policy is a managed policy's document at its default version, read once in
// a reading for every role and boundary it is on.
func (r *roleReading) policy(ctx context.Context, arn string) (PolicyDocument, *unread) {
	held, failed := r.managed.get(arn, func() (managedPolicy, *unread) { return r.fetch(ctx, arn) })
	return held.document, failed
}

// noSuchEntity is IAM's code for something that is not there.
var noSuchEntity = (*types.NoSuchEntityException)(nil).ErrorCode()

// versionTries is how many times a managed policy is asked for while its
// default version keeps changing between the two calls that read it.
const versionTries = 3

// fetch reads a managed policy as AWS says to: "use GetPolicy to determine
// the policy's default version, then use GetPolicyVersion to retrieve the
// policy document"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRolePolicy.html).
// The second answer says whether the version is still the default, and is
// NoSuchEntity when it was replaced and deleted, or the policy was: in each
// case the first call is made again, and says which. A policy that the reading
// before this one read is asked for by the first call alone, which says
// whether it is still the same. AWS's examples of the two answers have the
// policy's ARN in the first and the version's id in the second, so an answer
// with another, or with none, is not taken for this policy's.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetPolicy.html
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetPolicyVersion.html
func (r *roleReading) fetch(ctx context.Context, arn string) (managedPolicy, *unread) {
	const getPolicy, getVersion = "iam:GetPolicy", "iam:GetPolicyVersion"
	for range versionTries {
		of := fmt.Sprintf("the default version of the managed policy %+q", arn)
		answer, failed := makeCall(ctx, r.naming, getPolicy, of, func(ctx context.Context) (*iam.GetPolicyOutput, error) {
			return r.calls.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: &arn})
		})
		if failed != nil {
			return managedPolicy{}, failed
		}
		if answer.Policy == nil || sdk.ToString(answer.Policy.PolicyId) == "" || sdk.ToString(answer.Policy.DefaultVersionId) == "" {
			return managedPolicy{}, answeredWithout(getPolicy, of, "the policy's id and its default version")
		}
		if sdk.ToString(answer.Policy.Arn) != arn {
			return managedPolicy{}, answeredWithout(getPolicy, of, "that policy's ARN")
		}
		id, version := *answer.Policy.PolicyId, *answer.Policy.DefaultVersionId
		if held, is := r.versions[arn]; is {
			if held.id != id || held.version != version {
				return managedPolicy{}, unreadLimit(fmt.Sprintf("the managed policy %+q, or its default version, changed while the policies were read", arn))
			}
			return held, nil
		}

		of = fmt.Sprintf("the version %+q of the managed policy %+q", version, arn)
		held, failed := makeCall(ctx, r.naming, getVersion, of, func(ctx context.Context) (*iam.GetPolicyVersionOutput, error) {
			return r.calls.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: &arn, VersionId: &version})
		})
		switch {
		case failed.code() == noSuchEntity:
			continue
		case failed != nil:
			return managedPolicy{}, failed
		case held.PolicyVersion == nil || sdk.ToString(held.PolicyVersion.VersionId) != version:
			return managedPolicy{}, answeredWithout(getVersion, of, "the version")
		case held.PolicyVersion.IsDefaultVersion:
			document, failed := iamDocument(getVersion, of, arn, held.PolicyVersion.Document)
			return managedPolicy{id, version, document}, failed
		}
	}
	return managedPolicy{}, unreadLimit(fmt.Sprintf(
		"the default version of the managed policy %+q was replaced before it could be read, %d times over", arn, versionTries))
}

// iamDocument is a document as IAM sends one, "URL-encoded compliant with
// RFC 3986"
// (https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetRolePolicy.html,
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_PolicyVersion.html).
// In that encoding a "+" is a plus sign, which trustPolicy, where the
// decoding is, keeps. A trust policy that does not decode is kept as it
// came for a person to see; this one is for evaluating, and is not read, nor
// is one that is not JSON, or that plainDocument does not take for a policy.
func iamDocument(call, of, name string, raw *string) (PolicyDocument, *unread) {
	if sdk.ToString(raw) == "" {
		return PolicyDocument{}, answeredWithout(call, of, "the document")
	}
	text, decoded := trustPolicy(raw)
	if !decoded || !utf8.ValidString(*text) {
		return PolicyDocument{}, unreadLimit(call + " gave " + of + " in a form that is not percent-encoded as IAM sends it")
	}
	if !json.Valid([]byte(*text)) {
		return PolicyDocument{}, answeredWithout(call, of, "a document that is JSON")
	}
	return plainDocument(call, of, name, text)
}

// unread is why something was not read, or not read whole.
type unread struct {
	reason string
	// refused is the line for a call that failed, and nil when every call
	// was answered and the answers were not of one thing, or did not end.
	refused *Refused
}

// code is AWS's code for a call it refused, and "" for anything else.
func (u *unread) code() string {
	if u == nil || u.refused == nil {
		return ""
	}
	return u.refused.Code
}

// write puts the failure where Collect puts its own: a call that failed
// under what was refused, anything else under the limits.
func (u *unread) write(refused *[]Refused, limits *[]string) {
	if u.refused != nil {
		*refused = append(*refused, *u.refused)
		return
	}
	*limits = append(*limits, u.reason)
}

// linesFor is the lines a bundle says these failures with, one for each
// reason. A layer that was read has none. Everything that was not read has its
// line here, so here each reason loses the person that what was asked for can
// name; the words of a failed call have lost them already.
func (n *callNaming) linesFor(failures ...*unread) (refused []Refused, limits []string) {
	said := map[string]bool{}
	for _, failed := range failures {
		if failed == nil {
			continue
		}
		failed.reason = n.caller.withoutPersonAsked(failed.reason)
		if !said[failed.reason] {
			said[failed.reason] = true
			failed.write(&refused, &limits)
		}
	}
	return refused, limits
}

// unreadLimit is a read that no single call failed.
func unreadLimit(reason string) *unread { return &unread{reason: reason} }

// answeredWithout is a call AWS answered without what was asked for.
func answeredWithout(call, of, what string) *unread {
	message := "AWS answered without " + what
	return &unread{
		reason:  call + ", for " + of + ": " + message,
		refused: &Refused{Call: call, Code: unanswered, Message: message},
	}
}

// failedCall is a call of the caller's that came back with an error. The line
// for it is refusal's, without the caller and the people its words name, and
// without anybody's words for an answer that came and could not be read. The
// reason has AWS's code alone.
func failedCall(caller Caller, call, of string, err error) *unread {
	refused := refusal(call, err)
	refused.Message, refused.Code = caller.withoutPerson(refused), caller.withoutPersonInCode(refused.Code)
	came := " was refused: " + refused.Code
	if refused.Code == unanswered {
		came = " got no answer that could be read"
		if answerUnreadable(err) {
			refused.Message = "what came in answer could not be read; it is not quoted, since it can hold a policy"
		}
	}
	return &unread{reason: call + ", for " + of + "," + came, refused: &refused}
}

// answerUnreadable is whether an error with no code of AWS's is about an
// answer, whole or in part, whose words can quote it. A service's client
// keeps the response such an error is about, with no status when none came;
// the metadata service that gives credentials is no such service, and its
// errors have a status and no request id. Go's HTTP client quotes an answer
// that is not HTTP and gives no response, so of its errors only those of a
// connection, which hold nothing of an answer, are not taken for one.
func answerUnreadable(err error) bool {
	var undecoded *smithy.DeserializationError
	var notXML *xml.SyntaxError // what S3's clients say of an error's body
	var answered interface {
		HTTPStatusCode() int
		ServiceRequestID() string
	}
	if errors.As(err, &undecoded) || errors.As(err, &notXML) || errors.As(err, &answered) && answered.HTTPStatusCode() != 0 {
		return true
	}
	var sending *smithyhttp.RequestSendError
	if !errors.As(err, &sending) {
		return false
	}
	var network *net.OpError
	var certificate *tls.CertificateVerificationError
	var request *url.Error
	return !errors.As(err, &network) && !errors.As(err, &certificate) && !errors.Is(err, io.EOF) &&
		!(errors.As(err, &request) && request.Timeout())
}

// callNaming names calls on a writer as Collect does, one at a time however
// many are made at once, and says of those that failed what may be said of the
// caller who made them.
type callNaming struct {
	mu     sync.Mutex
	to     io.Writer
	caller Caller
	within time.Duration // how long one call may take
}

func (n *callNaming) name(call, of string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	Reader{Explain: n.to}.explain(call, of)
}

// callBound is how long one call may take, all the client's tries of it
// together, as the other collectors bound theirs: a connection that hangs
// fails that call, as a refusal that names it, and not the run. It has room
// for the client's three tries and its two waits between them, neither longer
// than 25 seconds.
// https://docs.aws.amazon.com/sdkref/latest/guide/feature-retry-behavior.html
const callBound = time.Minute

// maxRequests is how many requests one call may send. The client follows the
// redirects S3 answers with, and has no end to them; its tries of a call that
// fails are few, and a minute has no time for this many.
const maxRequests = 20

// What a call that was given up came back with, for each of its bounds.
var (
	errTooLong = errors.New("no whole answer came in the time a call has")
	errSentOn  = fmt.Errorf("the call was still being sent on after %d requests, so the collector stopped it there", maxRequests)
)

// makeCall names a call and makes it, within its bounds. of is what the call
// is asked for, which the explain writer and a reason both say.
func makeCall[A any](ctx context.Context, n *callNaming, call, of string, do func(context.Context) (A, error)) (A, *unread) {
	n.name(call, of)
	ctx, release := context.WithTimeoutCause(ctx, n.within, errTooLong)
	defer release()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	var sent atomic.Int32
	// Every request a client sends asks for a connection first.
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GetConn: func(string) {
		if sent.Add(1) > maxRequests {
			stop(errSentOn)
		}
	}})
	answer, err := do(ctx)
	if cause := context.Cause(ctx); err != nil && (cause == errTooLong || cause == errSentOn) && (errors.Is(err, ctx.Err()) || errors.Is(err, cause)) {
		err = cause // and not what each layer of the client made of it
	}
	if err != nil {
		return answer, failedCall(n.caller, call, of, err)
	}
	return answer, nil
}

// listPage is one answer of a call that lists.
type listPage[T any] struct {
	items []T     // nil when the answer has no list in it, not even an empty one
	more  bool    // AWS says that more follows
	next  *string // what to ask for it by
}

// markedPage is a page of a list that says by a flag whether more follows, and
// by a marker what to ask for it by.
func markedPage[T any](items []T, truncated bool, marker *string) listPage[T] {
	return listPage[T]{items: items, more: moreFollows(truncated, marker), next: marker}
}

// moreFollows is whether a page is not the last one, by its flag or by its
// marker: "When IsTruncated is true, this element is present", so an answer
// with a marker is not taken as the last one, whatever its flag says. An empty
// marker says nothing.
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRolePolicies.html
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListAttachedRolePolicies.html
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRoles.html
// https://docs.aws.amazon.com/kms/latest/APIReference/API_ListGrants.html
func moreFollows(truncated bool, marker *string) bool {
	return truncated || sdk.ToString(marker) != ""
}

// everyPage reads a list whole, or says why not: a page that failed gives none
// of those before it.
//
// A list that came in one page is the list at one moment. One that came in
// more is read again at once, and was not read when the two differ, since an
// item that was there all the time can be on none of its pages: where a marker
// counts the items before it, one taken off a page already read moves the rest
// up, and the next page begins past one of them. The item taken off is then in
// the first of the two readings and not in the second, unless it was put back.
// So a list that was read has every item that was on it all along, which
// readThenConfirm builds on. That needs AWS to keep a list in one order.
func everyPage[T any](ctx context.Context, n *callNaming, call, of string, read func(ctx context.Context, next *string) (listPage[T], error)) ([]T, *unread) {
	all, pages, failed := readPages(ctx, MaxPages, n, call, of, read)
	if failed != nil || pages == 1 {
		return all, failed
	}
	again, _, failed := readPages(ctx, MaxPages, n, call, of, read)
	if failed != nil {
		return nil, failed
	}
	if !sameItems(all, again) {
		return nil, unreadLimit(call + ", for " + of + ": the list changed while its pages were read")
	}
	return all, nil
}

// sameItems is whether two readings of a list hold the same, in any order:
// AWS promises none.
func sameItems[T any](one, other []T) bool {
	holds := func(all, some []T) bool {
		// The search goes on from the item after the last one found, so two
		// long lists in the same order are compared in one pass.
		next := 0
		for _, item := range some {
			is := func(held T) bool { return reflect.DeepEqual(held, item) }
			if at := slices.IndexFunc(all[next:], is); at >= 0 {
				next += at + 1
				continue
			}
			at := slices.IndexFunc(all[:next], is)
			if at < 0 {
				return false
			}
			next = at + 1
		}
		return true
	}
	return holds(one, other) && holds(other, one)
}

// readPages reads a list from its first page to its last, and says how many
// pages it had. A page may be empty and not the last ("IAM might return fewer
// results, even when there are more results available",
// https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListRolePolicies.html),
// so only AWS saying that nothing follows ends the list. More is promised
// with something to ask for it by, and a list that gives nothing, or that
// goes on past the most pages, was not read whole. Nor was one whose last
// answer has no list in it: where there is nothing to list AWS "returns an
// empty list" (the same page), and its client makes an answer with no list,
// and nothing following, of a response with no body.
func readPages[T any](ctx context.Context, most int, n *callNaming, call, of string, read func(ctx context.Context, next *string) (listPage[T], error)) ([]T, int, *unread) {
	var all []T
	var next *string
	for number := 1; number <= most; number++ {
		of := "page " + strconv.Itoa(number) + " of " + of
		got, failed := makeCall(ctx, n, call, of, func(ctx context.Context) (listPage[T], error) { return read(ctx, next) })
		switch {
		case failed != nil:
			return nil, number, failed
		case got.more && sdk.ToString(got.next) == "":
			return nil, number, answeredWithout(call, of, "a marker, and said that more follows")
		case !got.more && got.items == nil:
			return nil, number, answeredWithout(call, of, "a list")
		}
		all = append(all, got.items...)
		if !got.more {
			return all, number, nil
		}
		next = got.next
	}
	return nil, most, unreadLimit(fmt.Sprintf("%s, for %s, still had more to give after %d pages, so the collector stopped there", call, of, most))
}

// readOnce holds what one reading asks for once and uses many times. An
// answer is kept. A failure is not: it is an answer about one moment, a
// throttled one often, so the next to ask makes the call again.
type readOnce[K comparable, V any] struct{ kept map[K]V }

func (s *readOnce[K, V]) get(key K, read func() (V, *unread)) (V, *unread) {
	if value, is := s.kept[key]; is {
		return value, nil
	}
	value, failed := read()
	if failed == nil {
		if s.kept == nil {
			s.kept = map[K]V{}
		}
		s.kept[key] = value
	}
	return value, failed
}
