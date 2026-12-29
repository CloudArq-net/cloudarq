package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/smithy-go/middleware"
)

// GuardrailState is what is known of the policies of one type that bear on
// an account. The zero value is GuardrailsNotRead. Off and no Organization
// are answers: AWS was asked, and no policy of the type bears on the
// account.
type GuardrailState int

const (
	// GuardrailsNotRead is a path that was not read, or not read whole.
	GuardrailsNotRead GuardrailState = iota
	// GuardrailsRead is a path read whole, with every policy at every level.
	GuardrailsRead
	// GuardrailsOff is a policy type the account's Organization has
	// switched off, or one it cannot have.
	GuardrailsOff
	// GuardrailsNoOrganization is an account in no Organization.
	GuardrailsNoOrganization
)

// ManagementAccount is whether an account is the management account of its
// Organization, on which neither type of policy has effect. The zero value
// is ManagementNotKnown, which is neither yes nor no.
type ManagementAccount int

const (
	ManagementNotKnown ManagementAccount = iota
	ManagementYes
	// ManagementNo is an account found in an Organization that another
	// account manages, or one in no Organization.
	ManagementNo
)

// GuardrailLevel is the root, a unit or the account, by its id, with every
// policy of the path's type attached to it directly.
type GuardrailLevel struct {
	Target   string
	Policies []PolicyDocument
}

// GuardrailPath is the policies of one type that bear on an account. The
// zero value was not read.
type GuardrailPath struct {
	state  GuardrailState
	why    *unread // as a layer's
	levels []GuardrailLevel
}

// State is what is known of the path.
func (p GuardrailPath) State() GuardrailState { return p.state }

// Reason is why the path was not read, and "" for any other answer. Like a
// layer's, it has none of AWS's words.
func (p GuardrailPath) Reason() string { return reasonUnread(p.state == GuardrailsNotRead, p.why) }

// Levels is a path that was read, in order from the root through the units
// to the account, each with at least one policy, and nil for any other.
func (p GuardrailPath) Levels() []GuardrailLevel {
	levels := slices.Clone(p.levels)
	for i := range levels {
		levels[i].Policies = slices.Clone(levels[i].Policies)
	}
	return levels
}

// MarshalText refuses: a path holds policy documents.
func (p GuardrailPath) MarshalText() ([]byte, error) { return nil, errNoWrittenForm }

// AccountGuardrails is what was read of one account. Refused and Limits are
// the lines a bundle says it with, as a role's are.
type AccountGuardrails struct {
	Management      ManagementAccount
	ServiceControl  GuardrailPath
	ResourceControl GuardrailPath
	Refused         []Refused
	Limits          []string

	unmanaged *unread // why Management is not known
	// organization and way are what AWS said that the answers were made of.
	// Two answers can be the same and what they are made of not: a policy
	// type is off when the root has it off, and when no feature but billing
	// is on.
	organization organizationFacts
	way          []string // nil when it was not asked for
}

// bothTypes are the types of policy that a run reads.
var bothTypes = []types.PolicyType{types.PolicyTypeServiceControlPolicy, types.PolicyTypeResourceControlPolicy}

// typedPath is a path of an account and the type of its policies.
type typedPath struct {
	kind types.PolicyType
	path *GuardrailPath
}

func (a *AccountGuardrails) typed() []typedPath {
	return []typedPath{{bothTypes[0], &a.ServiceControl}, {bothTypes[1], &a.ResourceControl}}
}

// guardrailCalls are the calls guardrails are read with. Any account of an
// Organization may make the first, and only the management account "or a
// member account that is a delegated administrator" the others.
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html
type guardrailCalls interface {
	DescribeOrganization(context.Context, *organizations.DescribeOrganizationInput, ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error)
	ListRoots(context.Context, *organizations.ListRootsInput, ...func(*organizations.Options)) (*organizations.ListRootsOutput, error)
	ListParents(context.Context, *organizations.ListParentsInput, ...func(*organizations.Options)) (*organizations.ListParentsOutput, error)
	ListPoliciesForTarget(context.Context, *organizations.ListPoliciesForTargetInput, ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error)
	DescribePolicy(context.Context, *organizations.DescribePolicyInput, ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error)
}

var _ guardrailCalls = (*organizations.Client)(nil)

// guardrailReader reads the guardrails of accounts through one account's
// credentials, keeping its calls to one pace.
type guardrailReader struct {
	calls  guardrailCalls // nil for a caller without them
	caller string
	naming *callNaming
	pace   callPace
}

// guardrailReading is one reading of a run's accounts: the Organization, its
// root, what is attached to each level and each policy once, however many
// accounts share them.
type guardrailReading struct {
	*guardrailReader
	organization readOnce[struct{}, organizationFacts]
	root         readOnce[struct{}, types.Root]
	attached     readOnce[guardrailAttachment, []PolicyDocument]
	documents    readOnce[string, PolicyDocument]
	parents      readOnce[string, types.Parent]
}

// guardrailAttachment is a level and the type of policy asked for on it.
type guardrailAttachment struct {
	target string
	kind   types.PolicyType
}

// halfOfAWSsRate is how far apart requests of one kind are sent: at half the
// rate AWS allows an account, since the account's own tools share it. AWS's
// are 2 a second for DescribeOrganization, ListRoots and DescribePolicy, and
// 5 for ListParents and ListPoliciesForTarget.
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html
const (
	halfOfTwoASecond  = time.Second
	halfOfFiveASecond = 400 * time.Millisecond
)

// callClock is the time and a wait, which a test gives without waiting.
type callClock interface {
	now() time.Time
	// sleep ends early when the context does.
	sleep(context.Context, time.Duration)
}

type wallClock struct{}

func (wallClock) now() time.Time { return time.Now() }

func (wallClock) sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
}

// callPace keeps the requests of a run apart, each kind on its own, however
// many callers send them. The first goes at once, and there is no burst.
type callPace struct {
	clock callClock
	mu    sync.Mutex
	next  map[string]time.Time // when a kind may be sent again
}

// wait returns when it is the caller's turn, or with the context's error. A
// turn is taken when it is due and not before: one kept for a caller who
// gives up would be lost to the others, and those of a process that was
// stopped for a while would all be due at once.
func (p *callPace) wait(ctx context.Context, kind string, apart time.Duration) error {
	for ctx.Err() == nil {
		p.mu.Lock()
		now := p.clock.now()
		left := p.next[kind].Sub(now)
		if left <= 0 {
			if p.next == nil {
				p.next = map[string]time.Time{}
			}
			p.next[kind] = now.Add(apart)
		}
		p.mu.Unlock()
		if left <= 0 {
			return nil
		}
		p.clock.sleep(ctx, left)
	}
	return ctx.Err()
}

// each is the option that holds a call to the pace. The turn is taken in the
// client's last step before it signs a request and sends it. Taken any
// earlier it would come before the client's own waits, for its credentials or
// for a token of its retryer, and requests kept there would then leave
// together. The step is inside the client's retries, so a request sent again
// waits its turn too. A client with no signing step makes no call.
func (p *callPace) each(kind string, apart time.Duration) func(*organizations.Options) {
	turn := middleware.FinalizeMiddlewareFunc("WaitForTurn", func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
		if err := p.wait(ctx, kind, apart); err != nil {
			return middleware.FinalizeOutput{}, middleware.Metadata{}, err
		}
		return next.HandleFinalize(ctx, in)
	})
	return func(o *organizations.Options) {
		o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
			if err := stack.Finalize.Insert(turn, "Signing", middleware.Before); err != nil {
				return fmt.Errorf("the client has no step named Signing to wait before: %w", err)
			}
			return nil
		})
	}
}

// accountsRun is the accounts of a run, for readThenConfirm.
type accountsRun struct {
	reader *guardrailReader
	asked  []string
	read   []AccountGuardrails
}

func (r *accountsRun) readAll(ctx context.Context) {
	first := guardrailReading{guardrailReader: r.reader}
	for _, asked := range r.asked {
		r.read = append(r.read, first.account(ctx, asked, bothTypes))
	}
}

func (r *accountsRun) confirmAll(ctx context.Context) {
	second := guardrailReading{guardrailReader: r.reader}
	for i, asked := range r.asked {
		account := &r.read[i]
		if account.Management != ManagementNotKnown {
			var stand []types.PolicyType
			for _, t := range account.standing() {
				stand = append(stand, t.kind)
			}
			account.confirm(second.account(ctx, asked, stand), asked, r.reader.caller)
		}
		account.Refused, account.Limits = r.reader.naming.linesFor(account.unmanaged, account.ServiceControl.why, account.ResourceControl.why)
	}
}

// confirm loses each path that a second reading did not give the same, and
// who manages the Organization when that does not stand.
func (a *AccountGuardrails) confirm(again AccountGuardrails, account, caller string) {
	switch {
	case again.unmanaged != nil:
		a.unknown(again.unmanaged)
		return
	case a.organization != again.organization:
		a.unknown(unreadLimit(fmt.Sprintf("the Organization that %+q is in, or who manages it, changed while the guardrails were read", caller)))
		return
	case a.way != nil && again.way != nil && !slices.Equal(a.way, again.way):
		moved := unreadLimit(fmt.Sprintf("the account %+q, or a unit above it, was moved while the guardrails were read", account))
		if a.Management == ManagementNo && account != caller {
			// It was the way that found it in the Organization.
			a.unknown(moved)
			return
		}
		lose(moved, a.standing()...)
		return
	}
	for i, t := range a.typed() {
		*t.path = t.path.confirmed(*again.typed()[i].path, t.kind)
	}
}

// unknown makes who manages the account's Organization not known, and loses
// each path not lost already.
func (a *AccountGuardrails) unknown(failed *unread) {
	a.Management, a.unmanaged = ManagementNotKnown, failed
	lose(failed, a.standing()...)
}

// standing is the paths that were read.
func (a *AccountGuardrails) standing() []typedPath {
	return slices.DeleteFunc(a.typed(), func(t typedPath) bool { return t.path.state == GuardrailsNotRead })
}

// confirmed is what is left of a path that a second reading of the same way
// gave as again, as a layer's is.
func (p GuardrailPath) confirmed(again GuardrailPath, kind types.PolicyType) GuardrailPath {
	switch {
	case p.state == GuardrailsNotRead:
		return p
	case again.state == GuardrailsNotRead:
		return again
	case p.state != again.state:
		return GuardrailPath{why: unreadLimit(fmt.Sprintf("the policy type %s was switched on or off while the guardrails were read", kind))}
	}
	for i, level := range p.levels {
		if !sameItems(level.Policies, again.levels[i].Policies) {
			return GuardrailPath{why: unreadLimit(fmt.Sprintf(
				"the policies of type %s attached to %+q, or their documents, changed while the guardrails were read", kind, level.Target))}
		}
	}
	return p
}

// account reads who manages an account's Organization, and its guardrails of
// these types, once.
func (r *guardrailReading) account(ctx context.Context, account string, kinds []types.PolicyType) AccountGuardrails {
	var out AccountGuardrails
	asked := slices.DeleteFunc(out.typed(), func(t typedPath) bool { return !slices.Contains(kinds, t.kind) })
	unknown := func(failed *unread) AccountGuardrails {
		out.unmanaged = failed
		lose(failed, asked...)
		return out
	}
	switch {
	case account == "":
		return unknown(unreadLimit("no account was named to read the guardrails of"))
	case r.calls == nil:
		return unknown(unreadLimit("the collector was given no client to ask Organizations with"))
	}
	organization, failed := r.organization.get(struct{}{}, func() (organizationFacts, *unread) { return r.describe(ctx) })
	if failed != nil {
		return unknown(failed)
	}
	out.organization = organization
	switch {
	case organization.none && account != r.caller:
		return unknown(unreadLimit(fmt.Sprintf(
			"the account whose credentials were used is in no Organization, which does not say whether %+q is in one", account)))
	case organization.none:
		out.Management = ManagementNo
		answerEmpty(GuardrailsNoOrganization, asked...)
		return out
	}

	// The Organization is the caller's. The caller and its management
	// account are in it, and any other account once AWS has found a parent
	// for it there; one without may be in another, or manage one.
	switch account {
	case organization.management:
		out.Management = ManagementYes
	case r.caller:
		out.Management = ManagementNo
	default:
		if out.way, failed = r.way(ctx, account); failed != nil {
			return unknown(failed)
		}
		out.Management = ManagementNo
	}
	if organization.billingOnly {
		answerEmpty(GuardrailsOff, asked...)
		return out
	}
	if len(asked) == 0 {
		return out
	}

	root, failed := r.root.get(struct{}{}, func() (types.Root, *unread) { return r.onlyRoot(ctx) })
	if failed != nil {
		lose(failed, asked...)
		return out
	}
	var on []typedPath
	for _, t := range asked {
		switch enabled, failed := switchedOn(root, t.kind); {
		case failed != nil:
			lose(failed, t)
		case enabled:
			on = append(on, t)
		default:
			answerEmpty(GuardrailsOff, t)
		}
	}
	if len(on) == 0 {
		return out
	}
	if out.way == nil {
		if out.way, failed = r.way(ctx, account); failed != nil {
			lose(failed, on...)
			return out
		}
	}
	if way := out.way; way[0] != *root.Id {
		lose(unreadLimit(fmt.Sprintf("the account %+q is under the root %+q, and the Organization's root is %+q", account, way[0], *root.Id)), on...)
		return out
	}
	for _, t := range on {
		levels, failed := r.levels(ctx, out.way, t.kind)
		if failed != nil {
			lose(failed, t)
			continue
		}
		*t.path = GuardrailPath{state: GuardrailsRead, levels: levels}
	}
	return out
}

// answerEmpty makes the paths ones that were asked for and hold no policy.
func answerEmpty(state GuardrailState, paths ...typedPath) {
	for _, t := range paths {
		*t.path = GuardrailPath{state: state}
	}
}

// lose makes the paths ones that were not read.
func lose(failed *unread, paths ...typedPath) {
	for _, t := range paths {
		*t.path = GuardrailPath{why: failed}
	}
}

// organizationFacts is what DescribeOrganization says of the caller's
// Organization.
type organizationFacts struct {
	none       bool // the caller is in no Organization
	id         string
	management string
	// billingOnly is an Organization with no policy of either type: they
	// "are available only in an organization that has all features enabled",
	// and are not "if your organization has enabled only the consolidated
	// billing features".
	// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
	// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html
	billingOnly bool
}

// describe asks which Organization the caller is in. One error is an
// answer: AWSOrganizationsNotInUseException, "Your account isn't a member of
// an organization", which is said of the account whose credentials ask.
// AccessDeniedException, "You don't have permissions to perform the requested
// operation", says nothing of an Organization either way.
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribeOrganization.html
func (r *guardrailReader) describe(ctx context.Context) (organizationFacts, *unread) {
	const call, of = "organizations:DescribeOrganization", "the Organization, and which account manages it"
	var notInUse *types.AWSOrganizationsNotInUseException
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*organizations.DescribeOrganizationOutput, error) {
		answer, err := r.calls.DescribeOrganization(ctx, &organizations.DescribeOrganizationInput{}, r.pace.each("DescribeOrganization", halfOfTwoASecond))
		if errors.As(err, &notInUse) {
			return nil, nil
		}
		return answer, err
	})
	switch {
	case failed != nil:
		return organizationFacts{}, failed
	case notInUse != nil:
		return organizationFacts{none: true}, nil
	case answer.Organization == nil || sdk.ToString(answer.Organization.MasterAccountId) == "":
		return organizationFacts{}, answeredWithout(call, of, "the account that manages the Organization")
	}
	return organizationFacts{
		id:          sdk.ToString(answer.Organization.Id),
		management:  *answer.Organization.MasterAccountId,
		billingOnly: answer.Organization.FeatureSet == types.OrganizationFeatureSetConsolidatedBilling,
	}, nil
}

// onlyRoot reads the Organization's root and the policy types it has on.
// "You can have only one root in an organization."
// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html
//
// An empty list of types says that none is on: it holds the types "that are
// currently enabled for the root"
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_Root.html).
// No list at all says nothing, and a type with no name could be either of the
// two that are asked for here.
func (r *guardrailReader) onlyRoot(ctx context.Context) (types.Root, *unread) {
	const call, of = "organizations:ListRoots", "the Organization's root, and the policy types switched on in it"
	roots, failed := everyPage(ctx, r.naming, call, of, func(ctx context.Context, token *string) (listPage[types.Root], error) {
		answer, err := r.calls.ListRoots(ctx, &organizations.ListRootsInput{NextToken: token}, r.pace.each("ListRoots", halfOfTwoASecond))
		if err != nil {
			return listPage[types.Root]{}, err
		}
		return tokenPage(answer.Roots, answer.NextToken), nil
	})
	switch {
	case failed != nil:
		return types.Root{}, failed
	case len(roots) != 1 || sdk.ToString(roots[0].Id) == "" || roots[0].PolicyTypes == nil:
		return types.Root{}, answeredWithout(call, of, "one root and its policy types")
	case slices.ContainsFunc(roots[0].PolicyTypes, func(t types.PolicyTypeSummary) bool { return t.Type == "" }):
		return types.Root{}, answeredWithout(call, of, "the name of a policy type it lists")
	}
	return roots[0], nil
}

// switchedOn is whether the root has the policy type on. A type that is
// not listed is off, and "When you disable a policy type, all policies of
// the specified type are automatically detached from all entities in the
// organization root"
// (https://docs.aws.amazon.com/organizations/latest/userguide/disable-policy-type.html).
// One being switched on or off, PENDING_ENABLE or PENDING_DISABLE
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_PolicyTypeSummary.html),
// is neither: AWS does not say which of its policies have effect meanwhile.
func switchedOn(root types.Root, kind types.PolicyType) (bool, *unread) {
	on := false
	for _, t := range root.PolicyTypes {
		if t.Type != kind {
			continue
		}
		switch t.Status {
		case types.PolicyTypeStatusEnabled:
			on = true
		case "":
			return false, unreadLimit(fmt.Sprintf("AWS lists the policy type %s without a status, which does not say whether it is on", kind))
		default:
			return false, unreadLimit(fmt.Sprintf("the policy type %s is neither on nor off in the Organization: its status is %+q", kind, string(t.Status)))
		}
	}
	return on, nil
}

// maxUnits bounds the way up. AWS nests units "Five levels of OUs deep under
// a root"
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html),
// so a way still climbing after five times as many is not ending.
const maxUnits = 25

// way is the ids from the root through the units to the account. "a child
// can have only a single parent"
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListParents.html),
// and accounts of one unit share the way above it, so a reading asks for the
// parent of each once. It is asked for in both readings, so each step of an
// account's way was so at the moment between them.
func (r *guardrailReading) way(ctx context.Context, account string) ([]string, *unread) {
	way := []string{account}
	for range maxUnits + 1 {
		child := way[len(way)-1]
		parent, failed := r.parents.get(child, func() (types.Parent, *unread) { return r.parent(ctx, child) })
		if failed != nil {
			return nil, failed
		}
		way = append(way, *parent.Id)
		if parent.Type == types.ParentTypeRoot {
			slices.Reverse(way)
			return way, nil
		}
	}
	return nil, unreadLimit(fmt.Sprintf("the way from the account %+q to the root was still climbing after %d units, so the collector stopped there", account, maxUnits))
}

// parent is the root or the unit that an account or a unit is in.
func (r *guardrailReader) parent(ctx context.Context, child string) (types.Parent, *unread) {
	const call = "organizations:ListParents"
	of := fmt.Sprintf("the parent of %+q", child)
	parents, failed := everyPage(ctx, r.naming, call, of, func(ctx context.Context, token *string) (listPage[types.Parent], error) {
		answer, err := r.calls.ListParents(ctx, &organizations.ListParentsInput{ChildId: &child, NextToken: token}, r.pace.each("ListParents", halfOfFiveASecond))
		if err != nil {
			return listPage[types.Parent]{}, err
		}
		return tokenPage(answer.Parents, answer.NextToken), nil
	})
	if failed != nil {
		return types.Parent{}, failed
	}
	if len(parents) != 1 || sdk.ToString(parents[0].Id) == "" {
		return types.Parent{}, answeredWithout(call, of, "one parent")
	}
	switch parents[0].Type {
	case types.ParentTypeRoot, types.ParentTypeOrganizationalUnit:
		return parents[0], nil
	}
	return types.Parent{}, answeredWithout(call, of, "a parent that is a root or a unit")
}

// levels is the way with what is attached to each step of it, or why not
// every step.
func (r *guardrailReading) levels(ctx context.Context, way []string, kind types.PolicyType) ([]GuardrailLevel, *unread) {
	var levels []GuardrailLevel
	for _, target := range way {
		policies, failed := r.level(ctx, target, kind)
		if failed != nil {
			return nil, failed
		}
		levels = append(levels, GuardrailLevel{Target: target, Policies: policies})
	}
	return levels, nil
}

func (r *guardrailReading) level(ctx context.Context, target string, kind types.PolicyType) ([]PolicyDocument, *unread) {
	on := guardrailAttachment{target, kind}
	return r.attached.get(on, func() ([]PolicyDocument, *unread) { return r.attachedTo(ctx, on) })
}

// tokenPage is one answer of an Organizations list. "A null NextToken value
// indicates that you have retrieved all available results", and an empty one
// is not null.
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_ListPoliciesForTarget.html
func tokenPage[T any](items []T, token *string) listPage[T] {
	return markedPage(items, token != nil, token)
}

// attachedTo is the policies of one type attached to one level directly.
// While a type is on every level has one: "Every root, OU, and account must
// have at least one SCP attached"
// (https://docs.aws.amazon.com/organizations/latest/APIReference/API_DetachPolicy.html),
// and RCPFullAWSAccess is attached to "the organization root, every OU, and
// every account" and "You cannot detach this policy"
// (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_evaluation.html).
// A level with none is one that was not read.
func (r *guardrailReading) attachedTo(ctx context.Context, on guardrailAttachment) ([]PolicyDocument, *unread) {
	const call = "organizations:ListPoliciesForTarget"
	of := fmt.Sprintf("the policies of type %s attached to %+q", on.kind, on.target)
	summaries, failed := everyPage(ctx, r.naming, call, of, func(ctx context.Context, token *string) (listPage[types.PolicySummary], error) {
		answer, err := r.calls.ListPoliciesForTarget(ctx, &organizations.ListPoliciesForTargetInput{TargetId: &on.target, Filter: on.kind, NextToken: token}, r.pace.each("ListPoliciesForTarget", halfOfFiveASecond))
		if err != nil {
			return listPage[types.PolicySummary]{}, err
		}
		return tokenPage(answer.Policies, answer.NextToken), nil
	})
	if failed != nil {
		return nil, failed
	}
	if len(summaries) == 0 {
		return nil, unreadLimit(fmt.Sprintf("AWS listed no policy of type %s on %+q, and keeps at least one on every level while the type is on", on.kind, on.target))
	}
	var policies []PolicyDocument
	for _, policy := range summaries {
		id, arn := sdk.ToString(policy.Id), sdk.ToString(policy.Arn)
		if id == "" || arn == "" || policy.Type != on.kind {
			return nil, answeredWithout(call, of, "the id and the ARN of each policy it lists, all of that type")
		}
		document, failed := r.documents.get(id, func() (PolicyDocument, *unread) { return r.document(ctx, id, arn) })
		if failed != nil {
			return nil, failed
		}
		policies = append(policies, document)
	}
	return policies, nil
}

// document reads one policy, AWS's own FullAWSAccess and RCPFullAWSAccess
// like any other. Its content comes as the JSON text itself, with no
// encoding to take off, as AWS's example has it.
// https://docs.aws.amazon.com/organizations/latest/APIReference/API_DescribePolicy.html
func (r *guardrailReader) document(ctx context.Context, id, arn string) (PolicyDocument, *unread) {
	const call = "organizations:DescribePolicy"
	of := fmt.Sprintf("the policy %+q", arn)
	answer, failed := makeCall(ctx, r.naming, call, of, func(ctx context.Context) (*organizations.DescribePolicyOutput, error) {
		return r.calls.DescribePolicy(ctx, &organizations.DescribePolicyInput{PolicyId: &id}, r.pace.each("DescribePolicy", halfOfTwoASecond))
	})
	if failed != nil {
		return PolicyDocument{}, failed
	}
	if answer.Policy == nil || answer.Policy.PolicySummary == nil || sdk.ToString(answer.Policy.PolicySummary.Id) != id ||
		!json.Valid([]byte(sdk.ToString(answer.Policy.Content))) {
		return PolicyDocument{}, answeredWithout(call, of, "that policy and its whole document")
	}
	return plainDocument(call, of, arn, answer.Policy.Content)
}
