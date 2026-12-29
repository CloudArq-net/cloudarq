package aws

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	orgtypes "github.com/aws/aws-sdk-go-v2/service/organizations/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
)

var everyMove = flag.Bool("everymove", false, "move the Deny between every two places at every call, and make 100 times as many pairs of moves, which takes minutes")

// facts is all that AWS holds, one fact a key, and no key for what is not
// there. The caller is account, a delegated administrator of the Organization,
// and the roles are its own; what they ask for is its own and the neighbour's.
//
//	in                       "yes" while the caller is in the Organization
//	features                 its feature set
//	type/<type>              "on"
//	parent/<child>           the root or unit it is in
//	on/<target>/<type>/<id>  "yes" where a guardrail is attached
//	text/<id>                a guardrail's document
//	role/<name>              the role's id
//	boundary/<name>          its boundary's ARN
//	inline/<name>/<policy>   an inline policy's document
//	attached/<name>/<arn>    "yes" where a managed policy is attached
//	managed/<arn>            the policy's id and its default version, <id>/<version>
//	version/<id>/<version>   a version's document, which never changes
//	policy/<bucket>          a bucket's policy
//	owns/<bucket>            its Object Ownership
//	block/<bucket>           "on" while it restricts public buckets
//	block/<account>          "on" while the account does
//	key/<arn>/<policy>       a key's policy, "default" or "AWS_RAM"
//	grant/<arn>/<id>         who holds a grant, what it allows, and what
//	                         constrains it, when something does
//	manager/<arn>            who manages the key
//	secret/<arn>             a secret's policy
type facts map[string]string

const (
	allows     = `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	denies     = `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}`
	ownARN     = "arn:aws:iam::" + account + ":policy/own"
	denyARN    = "arn:aws:iam::" + account + ":policy/deny"
	spareARN   = "arn:aws:iam::" + account + ":policy/a-spare"
	apartID    = "ou-abcd-44444444"
	barredID   = "ou-abcd-55555555"
	onSCP      = "/SERVICE_CONTROL_POLICY/"
	onRCP      = "/RESOURCE_CONTROL_POLICY/"
	theSCPType = "type/SERVICE_CONTROL_POLICY"
	theRCPType = "type/RESOURCE_CONTROL_POLICY"
	onKey      = "key/" + keyARNRead + "/"
	grantOn    = "grant/" + keyARNRead + "/"
	holder     = "arn:aws:iam::" + account + ":role/holder"
	decrypts   = holder + " Decrypt"
	otherKey   = "arn:aws:kms:us-east-2:" + account + ":key/0987dcba-09fe-87dc-65ba-ab0987654321"
	otherGrant = "grant/" + otherKey + "/"
)

var runRoles = []Role{{RoleName: "one", RoleId: "AROAONE"}, {RoleName: "two", RoleId: "AROATWO"}}

var runAccounts = []string{account, neighbour}

var ledger = Bucket{Name: "ledger", Account: neighbour, Region: "eu-west-1"}

var runBuckets = []Bucket{ordersBucket, ledger}

var runKeys, runSecrets = []string{keyARNRead, otherKey}, []string{secretRead}

// nothingDenied is an Organization and two roles with every kind of policy
// and no Deny in force: the caller two units deep, its neighbour in another
// unit, and a unit whose guardrails deny, with nobody in it.
func nothingDenied() facts {
	f := facts{
		"in": "yes", "features": "ALL", theSCPType: "on", theRCPType: "on",
		"parent/" + account: innerID, "parent/" + innerID: outerID, "parent/" + outerID: rootID,
		"parent/" + neighbour: apartID, "parent/" + apartID: rootID, "parent/" + barredID: rootID,
		"text/p-full": allows, "text/p-own": allows, "text/p-deny": denies, "text/p-a-spare": allows,
		"on/" + account + onSCP + "p-own": "yes", "on/" + neighbour + onRCP + "p-own": "yes",
		"on/" + barredID + onSCP + "p-deny": "yes", "on/" + barredID + onRCP + "p-deny": "yes",
		"managed/" + ownARN: "ANPAOWN/v1", "managed/" + denyARN: "ANPADENY/v1", "managed/" + boundaryARN: "ANPABOUNDARY/v1", "managed/" + spareARN: "ANPASPARE/v1",
		"version/ANPAOWN/v1": allows, "version/ANPAOWN/v2": denies, "version/ANPAOWN/v3": allows,
		"version/ANPAANEW/v1": denies, "version/ANPAAGAIN/v1": allows,
		"version/ANPADENY/v1": denies, "version/ANPABOUNDARY/v1": allows, "version/ANPASPARE/v1": allows,
	}
	for _, target := range []string{rootID, outerID, innerID, apartID, barredID, account, neighbour} {
		f["on/"+target+onSCP+"p-full"], f["on/"+target+onRCP+"p-full"] = "yes", "yes"
	}
	for _, role := range runRoles {
		f["role/"+role.RoleName], f["boundary/"+role.RoleName] = role.RoleId, boundaryARN
		f["inline/"+role.RoleName+"/own"], f["attached/"+role.RoleName+"/"+ownARN] = allows, "yes"
	}
	for _, bucket := range runBuckets {
		f["policy/"+bucket.Name], f["owns/"+bucket.Name] = allows, "BucketOwnerEnforced"
	}
	for _, key := range runKeys {
		f["key/"+key+"/default"], f["grant/"+key+"/own"], f["manager/"+key] = allows, decrypts, "CUSTOMER"
	}
	f["secret/"+secretRead] = allows
	return f
}

// change makes each fact what the step says, and takes out one it says is "".
func (f facts) change(step facts) {
	for fact, is := range step {
		if f[fact] = is; is == "" {
			delete(f, fact)
		}
	}
}

// moment is the facts between two steps, with what is asked of them over and
// over kept: thousands of runs go through the same moments.
type moment struct {
	facts
	lists map[string][]string
	all   []string   // every layer of a run, drawn
	deny  [2][6]bool // whether a Deny bears on each role with each of askedFor
}

// asked is something a role of a run asks for: what has no policy of its own
// in an account, or a resource, and where its policy is among every layer.
type asked struct {
	name            string
	account, policy int
}

const firstResource = 8 // after the two layers of each role and each account

var askedFor = []asked{
	{"what is in " + account, 0, -1}, {"what is in " + neighbour, 1, -1},
	{"the bucket orders", 0, firstResource}, {"the bucket ledger", 1, firstResource + 3},
	{"the key", 0, firstResource + 6}, {"the secret", 0, firstResource + 12},
}

func momentOf(f facts) *moment {
	m := &moment{facts: maps.Clone(f), lists: map[string][]string{}}
	for _, role := range runRoles {
		m.all = append(m.all, m.identity(role), m.boundary(role))
	}
	for _, of := range runAccounts {
		m.all = append(m.all, m.path(of, scp), m.path(of, rcp))
	}
	for _, b := range runBuckets {
		m.all = append(m.all, m.documents("policy/", b.Name), yesOrNo(f["owns/"+b.Name] == "BucketOwnerEnforced"),
			yesOrNo(f["block/"+b.Name] == "on" || f["block/"+b.Account] == "on"))
	}
	for _, key := range runKeys {
		policies, grants := "key/"+key+"/", "grant/"+key+"/"
		m.all = append(m.all, m.documents(policies, m.under(policies)...), m.documents(grants, m.under(grants)...), yesOrNo(f["manager/"+key] == "AWS"))
	}
	m.all = append(m.all, m.documents("secret/", secretRead))
	for i := range runRoles {
		for j, on := range askedFor {
			m.deny[i][j] = bearing(m.all, i, on).deny()
		}
	}
	return m
}

// after is the moment that follows a step.
func (m *moment) after(step facts) *moment {
	next := maps.Clone(m.facts)
	next.change(step)
	return momentOf(next)
}

// under is what follows the prefix in every fact that has it, in order.
func (m *moment) under(prefix string) []string {
	all, listed := m.lists[prefix]
	if listed {
		return all
	}
	for fact := range m.facts {
		if name, is := strings.CutPrefix(fact, prefix); is {
			all = append(all, name)
		}
	}
	slices.Sort(all)
	m.lists[prefix] = all
	return all
}

// Every layer is drawn as text twice, from the facts and from what a run
// gives, for the two to be compared. A layer that was not read is "".
const (
	noPolicy       = "none"
	switchedOff    = "off"
	noOrganization = "in no Organization"
	notForUs       = "nothing a run could read"
)

func (m *moment) managed(arn string) string { return m.facts["version/"+m.facts["managed/"+arn]] }

func (m *moment) identity(role Role) string {
	if m.facts["role/"+role.RoleName] != role.RoleId {
		return notForUs
	}
	var lines []string
	for _, name := range m.under("inline/" + role.RoleName + "/") {
		lines = append(lines, name+"="+m.facts["inline/"+role.RoleName+"/"+name])
	}
	for _, arn := range m.under("attached/" + role.RoleName + "/") {
		lines = append(lines, arn+"="+m.managed(arn))
	}
	return drawn(lines)
}

func (m *moment) boundary(role Role) string {
	switch arn := m.facts["boundary/"+role.RoleName]; {
	case m.facts["role/"+role.RoleName] != role.RoleId:
		return notForUs
	case arn == "":
		return noPolicy
	default:
		return arn + "=" + m.managed(arn)
	}
}

func (m *moment) path(of string, kind orgtypes.PolicyType) string {
	switch {
	case m.facts["in"] == "" && of == account:
		return noOrganization
	case m.facts["in"] == "":
		return notForUs
	case m.facts["features"] != "ALL", m.facts["type/"+string(kind)] == "":
		return switchedOff
	}
	var levels []string
	for target := of; target != ""; target = m.facts["parent/"+target] {
		line := []string{target}
		for _, id := range m.under("on/" + target + "/" + string(kind) + "/") {
			line = append(line, id+"="+m.facts["text/"+id])
		}
		levels = append([]string{strings.Join(line, " ")}, levels...)
	}
	return strings.Join(levels, "\n")
}

// documents is these facts and what each is, those that are there.
func (m *moment) documents(prefix string, names ...string) string {
	var lines []string
	for _, name := range names {
		if is, there := m.facts[prefix+name]; there {
			lines = append(lines, name+"="+is)
		}
	}
	return drawn(lines)
}

func yesOrNo(is bool) string {
	if is {
		return "yes"
	}
	return "no"
}

func factDrawn(is Fact) string { return map[Fact]string{FactYes: "yes", FactNo: "no"}[is] }

// policyDrawn is a layer of one policy under the name the facts have it by.
func policyDrawn(layer PolicyLayer, name string) string {
	return strings.NewReplacer("bucket policy=", name+"=", "default=", name+"=").Replace(layerDrawn(layer))
}

func grantsDrawn(list GrantList) string {
	if list.State() == LayerNotRead {
		return ""
	}
	var lines []string
	for _, g := range list.Grants() {
		line := g.ID() + "=" + g.Grantee() + " " + strings.Join(g.Operations(), " ")
		if g.Constrained() {
			line += " " + constrainedBy(g)
		}
		lines = append(lines, line)
	}
	return drawn(lines)
}

// forProject is a constraint of a grant.
func forProject(name string) *kmstypes.GrantConstraints {
	return &kmstypes.GrantConstraints{EncryptionContextSubset: map[string]string{"Project": name}}
}

// constrainedBy is the project a grant is for, found by what is kept of its
// constraint.
func constrainedBy(g Grant) string {
	for _, name := range []string{"IT", "HR"} {
		if grantOf(kmstypes.GrantListEntry{Constraints: forProject(name)}).constraints == g.constraints {
			return name
		}
	}
	return "something else"
}

func drawn(lines []string) string {
	if len(lines) == 0 {
		return noPolicy
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func layerDrawn(layer PolicyLayer) string {
	if layer.State() == LayerNotRead {
		return ""
	}
	var lines []string
	for _, p := range layer.Policies() {
		lines = append(lines, p.Name()+"="+p.Text())
	}
	return drawn(lines)
}

func guardrailsDrawn(path GuardrailPath) string {
	switch path.State() {
	case GuardrailsNotRead:
		return ""
	case GuardrailsOff:
		return switchedOff
	case GuardrailsNoOrganization:
		return noOrganization
	}
	var levels []string
	for _, level := range path.Levels() {
		var line []string
		for _, p := range level.Policies {
			line = append(line, p.Name()+"="+p.Text())
		}
		slices.Sort(line)
		levels = append(levels, strings.Join(append([]string{level.Target}, line...), " "))
	}
	return strings.Join(levels, "\n")
}

// layers are those that decide what a role may do with something: its
// identity policies, its boundary, the service control policies on its own
// account, the resource control policies on the other, and the policy of the
// resource, when it has one of its own.
type layers []string

// bearing is the layers, of every one a run gives, on a role with something.
func bearing(all []string, role int, on asked) layers {
	l := layers{all[2*role], all[2*role+1], all[4], all[4+2*on.account+1]}
	if on.policy >= 0 {
		l = append(l, all[on.policy])
	}
	return l
}

func (l layers) deny() bool {
	return slices.ContainsFunc(l, func(layer string) bool { return strings.Contains(layer, `"Deny"`) })
}

func (l layers) whole() bool { return !slices.Contains(l, "") }

// everyLayerRead is every layer a run gave of these buckets and all else, in
// the order of moment.all.
func everyLayerRead(read PolicyReading, buckets []Bucket) []string {
	var all []string
	for _, r := range read.Roles {
		all = append(all, layerDrawn(r.Identity), layerDrawn(r.Boundary))
	}
	for _, a := range read.Accounts {
		all = append(all, guardrailsDrawn(a.ServiceControl), guardrailsDrawn(a.ResourceControl))
	}
	for i, b := range read.Buckets {
		all = append(all, policyDrawn(b.Policy, buckets[i].Name), factDrawn(b.OwnerEnforced), factDrawn(b.RestrictsPublicBuckets))
	}
	for _, k := range read.Keys {
		all = append(all, layerDrawn(k.Policy), grantsDrawn(k.Grants), factDrawn(k.ManagedByAWS))
	}
	for _, s := range read.Secrets {
		all = append(all, policyDrawn(s.Policy, secretRead))
	}
	return all
}

// aCall is how long AWS takes to answer one call, on the clock of these tests.
const aCall = 100 * time.Millisecond

// movingAWS answers every call of a run from the facts of the moment, and goes
// to the next one just before the call whose number is in at. The time is the
// test's own: a call takes aCall of it, and what is asked of Organizations
// waits its turn by it.
type movingAWS struct {
	*moment
	clock *steppedClock
	then  []*moment
	at    []int
	page  int // how many items a page of a list holds
	calls int
	made  []string // each call, by its name
	fails func(call int) error
	// hangs is whether a call waits until it is given up.
	hangs func(call int) bool
	// crosses changes an answer that says what it is about.
	crosses func(answer any)
}

// about is an answer that says what it is about, as a test has it.
func about[A any](m *movingAWS, answer *A) (*A, error) {
	if m.crosses != nil {
		m.crosses(answer)
	}
	return answer, nil
}

// called is a call made, and the error it comes back with. One made with a
// context that has ended is never sent.
func (m *movingAWS) called(ctx context.Context, call string) error {
	m.calls++
	m.made = append(m.made, call)
	for len(m.at) > 0 && m.at[0] <= m.calls {
		m.moment, m.then, m.at = m.then[0], m.then[1:], m.at[1:]
	}
	m.clock.sleep(ctx, aCall)
	if m.fails != nil {
		if err := m.fails(m.calls); err != nil {
			return err
		}
	}
	if m.hangs != nil && m.hangs(m.calls) {
		<-ctx.Done()
	}
	return ctx.Err()
}

// ofOrganizations is a call made with these options, which hold it to the
// pace in the step of AWS's client before it signs.
func (m *movingAWS) ofOrganizations(ctx context.Context, call string, options []func(*organizations.Options)) error {
	var o organizations.Options
	for _, set := range options {
		set(&o)
	}
	stack := middleware.NewStack(call, func() any { return nil })
	signing := middleware.FinalizeMiddlewareFunc("Signing", func(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (middleware.FinalizeOutput, middleware.Metadata, error) {
		return next.HandleFinalize(ctx, in)
	})
	if err := stack.Finalize.Add(signing, middleware.After); err != nil {
		return err
	}
	for _, change := range o.APIOptions {
		if err := change(stack); err != nil {
			return err
		}
	}
	_, _, err := stack.Finalize.HandleMiddleware(ctx, nil, middleware.HandlerFunc(func(ctx context.Context, _ any) (any, middleware.Metadata, error) {
		return nil, middleware.Metadata{}, m.called(ctx, call)
	}))
	return err
}

// pageAt is a page of a list whose marker is how many items came before it,
// so that an item taken out of a page already read hides one of the next.
func (m *movingAWS) pageAt(all []string, marker *string) ([]string, *string) {
	from, _ := strconv.Atoi(sdk.ToString(marker))
	from = min(from, len(all))
	to := min(from+m.page, len(all))
	if to == len(all) {
		return all[from:], nil
	}
	return all[from:to], sdk.String(strconv.Itoa(to))
}

func (m *movingAWS) GetRole(ctx context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	if err := m.called(ctx, "iam:GetRole"); err != nil {
		return nil, err
	}
	role := &iamtypes.Role{RoleId: sdk.String(m.facts["role/"+*in.RoleName])}
	if arn := m.facts["boundary/"+*in.RoleName]; arn != "" {
		role.PermissionsBoundary = &iamtypes.AttachedPermissionsBoundary{PermissionsBoundaryArn: &arn}
	}
	return &iam.GetRoleOutput{Role: role}, nil
}

func (m *movingAWS) ListRolePolicies(ctx context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	if err := m.called(ctx, "iam:ListRolePolicies"); err != nil {
		return nil, err
	}
	names, next := m.pageAt(m.under("inline/"+*in.RoleName+"/"), in.Marker)
	return &iam.ListRolePoliciesOutput{PolicyNames: append([]string{}, names...), IsTruncated: next != nil, Marker: next}, nil
}

func (m *movingAWS) GetRolePolicy(ctx context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	if err := m.called(ctx, "iam:GetRolePolicy"); err != nil {
		return nil, err
	}
	text, is := m.facts["inline/"+*in.RoleName+"/"+*in.PolicyName]
	if !is {
		return nil, errGone()
	}
	return about(m, &iam.GetRolePolicyOutput{RoleName: in.RoleName, PolicyName: in.PolicyName, PolicyDocument: sdk.String(encoded(text))})
}

func (m *movingAWS) ListAttachedRolePolicies(ctx context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	if err := m.called(ctx, "iam:ListAttachedRolePolicies"); err != nil {
		return nil, err
	}
	arns, next := m.pageAt(m.under("attached/"+*in.RoleName+"/"), in.Marker)
	out := attachedARNs(arns...)
	out.IsTruncated, out.Marker = next != nil, next
	return out, nil
}

func (m *movingAWS) GetPolicy(ctx context.Context, in *iam.GetPolicyInput, _ ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	if err := m.called(ctx, "iam:GetPolicy"); err != nil {
		return nil, err
	}
	id, version, is := strings.Cut(m.facts["managed/"+*in.PolicyArn], "/")
	if !is {
		return nil, errGone()
	}
	return about(m, &iam.GetPolicyOutput{Policy: &iamtypes.Policy{Arn: in.PolicyArn, PolicyId: &id, DefaultVersionId: &version}})
}

func (m *movingAWS) GetPolicyVersion(ctx context.Context, in *iam.GetPolicyVersionInput, _ ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	if err := m.called(ctx, "iam:GetPolicyVersion"); err != nil {
		return nil, err
	}
	id, version, _ := strings.Cut(m.facts["managed/"+*in.PolicyArn], "/")
	text, is := m.facts["version/"+id+"/"+*in.VersionId]
	if !is {
		return nil, errGone()
	}
	return about(m, &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{VersionId: in.VersionId, Document: sdk.String(encoded(text)), IsDefaultVersion: version == *in.VersionId}})
}

func (m *movingAWS) DescribeOrganization(ctx context.Context, _ *organizations.DescribeOrganizationInput, options ...func(*organizations.Options)) (*organizations.DescribeOrganizationOutput, error) {
	if err := m.ofOrganizations(ctx, "organizations:DescribeOrganization", options); err != nil {
		return nil, err
	}
	if m.facts["in"] == "" {
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	return &organizations.DescribeOrganizationOutput{Organization: &orgtypes.Organization{MasterAccountId: sdk.String(manager), FeatureSet: orgtypes.OrganizationFeatureSet(m.facts["features"])}}, nil
}

func (m *movingAWS) ListRoots(ctx context.Context, _ *organizations.ListRootsInput, options ...func(*organizations.Options)) (*organizations.ListRootsOutput, error) {
	if err := m.ofOrganizations(ctx, "organizations:ListRoots", options); err != nil {
		return nil, err
	}
	if m.facts["in"] == "" {
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	var on []orgtypes.PolicyTypeSummary
	for _, kind := range m.under("type/") {
		on = append(on, typeStatus(orgtypes.PolicyType(kind), "ENABLED"))
	}
	return rootWith(on...)("")
}

func (m *movingAWS) ListParents(ctx context.Context, in *organizations.ListParentsInput, options ...func(*organizations.Options)) (*organizations.ListParentsOutput, error) {
	if err := m.ofOrganizations(ctx, "organizations:ListParents", options); err != nil {
		return nil, err
	}
	if m.facts["in"] == "" {
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	return parentIs(m.facts["parent/"+*in.ChildId]), nil
}

func (m *movingAWS) ListPoliciesForTarget(ctx context.Context, in *organizations.ListPoliciesForTargetInput, options ...func(*organizations.Options)) (*organizations.ListPoliciesForTargetOutput, error) {
	if err := m.ofOrganizations(ctx, "organizations:ListPoliciesForTarget", options); err != nil {
		return nil, err
	}
	switch {
	case m.facts["in"] == "":
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	case m.facts["type/"+string(in.Filter)] == "":
		return nil, &orgtypes.PolicyTypeNotEnabledException{}
	}
	ids, next := m.pageAt(m.under("on/"+*in.TargetId+"/"+string(in.Filter)+"/"), in.NextToken)
	out := &organizations.ListPoliciesForTargetOutput{Policies: []orgtypes.PolicySummary{}, NextToken: next}
	for _, id := range ids {
		out.Policies = append(out.Policies, orgtypes.PolicySummary{Id: &id, Arn: &id, Type: in.Filter})
	}
	return out, nil
}

func (m *movingAWS) DescribePolicy(ctx context.Context, in *organizations.DescribePolicyInput, options ...func(*organizations.Options)) (*organizations.DescribePolicyOutput, error) {
	if err := m.ofOrganizations(ctx, "organizations:DescribePolicy", options); err != nil {
		return nil, err
	}
	if m.facts["in"] == "" {
		return nil, &orgtypes.AWSOrganizationsNotInUseException{}
	}
	return &organizations.DescribePolicyOutput{Policy: &orgtypes.Policy{PolicySummary: &orgtypes.PolicySummary{Id: in.PolicyId}, Content: sdk.String(m.facts["text/"+*in.PolicyId])}}, nil
}

func (m *movingAWS) GetBucketPolicy(ctx context.Context, in *s3.GetBucketPolicyInput, _ ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	if err := m.called(ctx, "s3:GetBucketPolicy"); err != nil {
		return nil, err
	}
	text, is := m.facts["policy/"+*in.Bucket]
	if !is {
		return nil, coded("NoSuchBucketPolicy")
	}
	return &s3.GetBucketPolicyOutput{Policy: &text}, nil
}

func (m *movingAWS) GetBucketOwnershipControls(ctx context.Context, in *s3.GetBucketOwnershipControlsInput, _ ...func(*s3.Options)) (*s3.GetBucketOwnershipControlsOutput, error) {
	if err := m.called(ctx, "s3:GetBucketOwnershipControls"); err != nil {
		return nil, err
	}
	setting, is := m.facts["owns/"+*in.Bucket]
	if !is {
		return nil, coded("OwnershipControlsNotFoundError")
	}
	return &s3.GetBucketOwnershipControlsOutput{OwnershipControls: ownedAs(s3types.ObjectOwnership(setting))}, nil
}

func (m *movingAWS) GetPublicAccessBlock(ctx context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	if err := m.called(ctx, "s3:GetPublicAccessBlock"); err != nil {
		return nil, err
	}
	is, set := m.facts["block/"+*in.Bucket]
	if !set {
		return nil, coded("NoSuchPublicAccessBlockConfiguration")
	}
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{RestrictPublicBuckets: sdk.Bool(is == "on")}}, nil
}

// movingAccounts is the same AWS as S3 Control.
type movingAccounts struct{ *movingAWS }

func (m movingAccounts) GetPublicAccessBlock(ctx context.Context, in *s3control.GetPublicAccessBlockInput, _ ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	if err := m.called(ctx, "s3control:GetPublicAccessBlock"); err != nil {
		return nil, err
	}
	is, set := m.facts["block/"+*in.AccountId]
	if !set {
		return nil, coded("NoSuchPublicAccessBlockConfiguration")
	}
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: accountBlockIs(sdk.Bool(is == "on"))}, nil
}

func (m *movingAWS) GetKeyPolicy(ctx context.Context, in *kms.GetKeyPolicyInput, _ ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	if err := m.called(ctx, "kms:GetKeyPolicy"); err != nil {
		return nil, err
	}
	text, is := m.facts["key/"+*in.KeyId+"/"+*in.PolicyName]
	if !is {
		return nil, &kmstypes.NotFoundException{}
	}
	return about(m, &kms.GetKeyPolicyOutput{Policy: &text, PolicyName: in.PolicyName})
}

func (m *movingAWS) ListGrants(ctx context.Context, in *kms.ListGrantsInput, _ ...func(*kms.Options)) (*kms.ListGrantsOutput, error) {
	if err := m.called(ctx, "kms:ListGrants"); err != nil {
		return nil, err
	}
	ids, next := m.pageAt(m.under("grant/"+*in.KeyId+"/"), in.Marker)
	out := grantsListed()
	out.Truncated, out.NextMarker = next != nil, next
	for _, id := range ids {
		is := strings.Split(m.facts["grant/"+*in.KeyId+"/"+id], " ")
		grant := kmstypes.GrantListEntry{KeyId: in.KeyId, GrantId: &id, GranteePrincipal: &is[0], Operations: []kmstypes.GrantOperation{kmstypes.GrantOperation(is[1])}}
		if len(is) > 2 {
			grant.Constraints = forProject(is[2])
		}
		out.Grants = append(out.Grants, grant)
	}
	return about(m, out)
}

func (m *movingAWS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	if err := m.called(ctx, "kms:DescribeKey"); err != nil {
		return nil, err
	}
	return about(m, &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{Arn: in.KeyId, KeyManager: kmstypes.KeyManagerType(m.facts["manager/"+*in.KeyId])}})
}

func (m *movingAWS) GetResourcePolicy(ctx context.Context, in *secretsmanager.GetResourcePolicyInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetResourcePolicyOutput, error) {
	if err := m.called(ctx, "secretsmanager:GetResourcePolicy"); err != nil {
		return nil, err
	}
	out := &secretsmanager.GetResourcePolicyOutput{ARN: in.SecretId}
	if text, is := m.facts["secret/"+*in.SecretId]; is {
		out.ResourcePolicy = &text
	}
	return out, nil
}

// place is somewhere a Deny on role one can stand: the facts with it there,
// and the facts with it gone from there. One is of the role itself, and the
// last are of what a resource has beside its policy.
type place struct {
	name          string
	with, without facts
}

func attachedAt(name, fact string) place { return place{name, facts{fact: "yes"}, facts{fact: ""}} }

func places() []place {
	return []place{
		{"an inline policy put there", facts{"inline/one/deny": denies}, facts{"inline/one/deny": ""}},
		{"an inline policy edited in place", facts{"inline/one/own": denies}, facts{"inline/one/own": allows}},
		attachedAt("an attached policy", "attached/one/"+denyARN),
		{"the boundary", facts{"boundary/one": denyARN}, facts{"boundary/one": boundaryARN}},
		{"a boundary where there was none", facts{"boundary/one": denyARN}, facts{"boundary/one": ""}},
		{"a new default version", facts{"managed/" + ownARN: "ANPAOWN/v2"}, facts{"managed/" + ownARN: "ANPAOWN/v3"}},
		{"a policy made anew under its ARN", facts{"managed/" + ownARN: "ANPAANEW/v1"}, facts{"managed/" + ownARN: "ANPAAGAIN/v1"}},
		attachedAt("the account's SCPs", "on/"+account+onSCP+"p-deny"),
		attachedAt("its unit's SCPs", "on/"+innerID+onSCP+"p-deny"),
		attachedAt("the unit above's SCPs", "on/"+outerID+onSCP+"p-deny"),
		attachedAt("the root's SCPs", "on/"+rootID+onSCP+"p-deny"),
		attachedAt("the other account's RCPs", "on/"+neighbour+onRCP+"p-deny"),
		attachedAt("the other account's unit's RCPs", "on/"+apartID+onRCP+"p-deny"),
		attachedAt("the root's RCPs", "on/"+rootID+onRCP+"p-deny"),
		{"a guardrail edited in place", facts{"text/p-own": denies}, facts{"text/p-own": allows}},
		{"the account in the unit that denies", facts{"parent/" + account: barredID}, facts{"parent/" + account: innerID}},
		{"its unit in the unit that denies", facts{"parent/" + innerID: barredID}, facts{"parent/" + innerID: outerID}},
		{"the other account in the unit that denies", facts{"parent/" + neighbour: barredID}, facts{"parent/" + neighbour: apartID}},
		{"the SCPs switched on", facts{theSCPType: "on", "on/" + rootID + onSCP + "p-deny": "yes"}, facts{theSCPType: "", "on/" + rootID + onSCP + "p-deny": "yes"}},
		{"the RCPs switched on", facts{theRCPType: "on", "on/" + rootID + onRCP + "p-deny": "yes"}, facts{theRCPType: "", "on/" + rootID + onRCP + "p-deny": "yes"}},
		{"every feature switched on", facts{"features": "ALL", "on/" + rootID + onSCP + "p-deny": "yes"}, facts{"features": "CONSOLIDATED_BILLING", "on/" + rootID + onSCP + "p-deny": "yes"}},
		{"the Organization joined", facts{"in": "yes", "on/" + rootID + onSCP + "p-deny": "yes"}, facts{"in": "", "on/" + rootID + onSCP + "p-deny": "yes"}},
		{"the role replaced", facts{"role/one": "AROANEW"}, facts{"role/one": "AROAONE"}},
		{"a bucket's policy", facts{"policy/orders": denies}, facts{"policy/orders": allows}},
		{"another bucket's, where there was none", facts{"policy/ledger": denies}, facts{"policy/ledger": ""}},
		{"a key's policy", facts{onKey + "default": denies}, facts{onKey + "default": allows}},
		{"a key's policy from another account", facts{onKey + "AWS_RAM": denies}, facts{onKey + "AWS_RAM": ""}},
		{"a secret's policy", facts{"secret/" + secretRead: denies}, facts{"secret/" + secretRead: allows}},
		{"a secret's policy where there was none", facts{"secret/" + secretRead: denies}, facts{"secret/" + secretRead: ""}},
		{"a grant put on a key", facts{grantOn + "another": decrypts}, facts{grantOn + "another": ""}},
		{"a key's only grant", facts{grantOn + "own": decrypts}, facts{grantOn + "own": ""}},
		{"a grant on another key", facts{otherGrant + "another": decrypts}, facts{otherGrant + "another": ""}},
		{"who holds a grant", facts{grantOn + "own": holder + "-2 Decrypt"}, facts{grantOn + "own": decrypts}},
		{"a grant's constraint", facts{grantOn + "own": decrypts + " IT"}, facts{grantOn + "own": decrypts + " HR"}},
		{"a grant that was not constrained", facts{grantOn + "own": decrypts + " IT"}, facts{grantOn + "own": decrypts}},
		{"another key's policy", facts{"key/" + otherKey + "/default": denies}, facts{"key/" + otherKey + "/default": allows}},
		{"what a grant allows", facts{grantOn + "own": holder + " Sign"}, facts{grantOn + "own": decrypts}},
		{"who manages the key", facts{"manager/" + keyARNRead: "AWS"}, facts{"manager/" + keyARNRead: "CUSTOMER"}},
		{"the owner enforced", facts{"owns/ledger": "BucketOwnerEnforced"}, facts{"owns/ledger": "ObjectWriter"}},
		{"the owner enforced where nothing was set", facts{"owns/orders": "BucketOwnerEnforced"}, facts{"owns/orders": ""}},
		{"a bucket's Block Public Access", facts{"block/ledger": "on"}, facts{"block/ledger": ""}},
		{"its account's Block Public Access", facts{"block/" + neighbour: "on"}, facts{"block/" + neighbour: "off"}},
	}
}

// move is a Deny that goes from one place to another: it is put in the second
// and then taken from the first.
type move struct {
	name  string
	start facts
	steps []facts
}

// moved is the Deny going from one place to another.
func moved(from, to place) move {
	start := nothingDenied()
	start.change(to.without)
	start.change(from.with)
	return move{from.name + " -> " + to.name, start, []facts{to.with, from.without}}
}

// deniedAllAlong is whether a Deny bore on a role with something at every
// moment.
func deniedAllAlong(held []*moment, role, on int) bool {
	return !slices.ContainsFunc(held, func(m *moment) bool { return !m.deny[role][on] })
}

// moves is a move out of every place and into every place, to those beside it
// on the list and one further off, or between every two.
func moves() []move {
	var all []move
	every := places()
	for i, from := range every {
		for j, to := range every {
			apart := (j - i + len(every)) % len(every)
			if apart == 0 || !*everyMove && apart != 1 && apart != 9 && apart != len(every)-1 {
				continue
			}
			all = append(all, moved(from, to))
		}
	}
	return all
}

// moments is each moment of the move, the start first.
func (m move) moments() []*moment {
	all := []*moment{momentOf(m.start)}
	for _, step := range m.steps {
		all = append(all, all[len(all)-1].after(step))
	}
	return all
}

// running is AWS going through the moments, the first until the call of the
// first number, and so on.
func running(moments []*moment, page int, at ...int) *movingAWS {
	return &movingAWS{moment: moments[0], then: moments[1:], at: at, page: page, clock: &steppedClock{at: stamp}}
}

// wrongWith is what is wrong with what a run gave, and "" when nothing is.
// A Deny that some layer had at every moment is in one of those that bear on a
// role, when all of them are read, and every layer called read was so at one
// and the same moment. So whatever goes from one layer to another, a grant as
// much as a Deny, is in one of the two when both are read.
func wrongWith(held []*moment, got PolicyReading) string {
	read := everyLayerRead(got, runBuckets)
	for i, role := range runRoles {
		for j, on := range askedFor {
			if !deniedAllAlong(held, i, j) {
				continue
			}
			if l := bearing(read, i, on); l.whole() && !l.deny() {
				return "a Deny on the role " + role.RoleName + " with " + on.name + " held at every moment and is in no layer"
			}
		}
	}
	if !slices.ContainsFunc(held, func(m *moment) bool {
		for i := range read {
			if read[i] != "" && read[i] != m.all[i] {
				return false
			}
		}
		return true
	}) {
		return "the layers called read were never so together:\n" + strings.Join(read, "\n--\n")
	}
	return ""
}

// returned is whether a fact whose key starts so was changed and changed back.
func returned(held []*moment, start string) bool {
	all := facts{}
	for _, m := range held {
		maps.Copy(all, m.facts)
	}
	for fact := range all {
		if !strings.HasPrefix(fact, start) {
			continue
		}
		seen := map[string]bool{}
		for i, m := range held {
			if i > 0 && m.facts[fact] != held[i-1].facts[fact] && seen[m.facts[fact]] {
				return true
			}
			seen[m.facts[fact]] = true
		}
	}
	return false
}

func (m *movingAWS) reader() *PolicyReader {
	return m.readerNaming(nil)
}

func (m *movingAWS) readerNaming(explain io.Writer) *PolicyReader {
	return m.readerFor(Caller{Account: account}, explain)
}

func (m *movingAWS) readerFor(by Caller, explain io.Writer) *PolicyReader {
	reader := NewPolicyReader(m, m, m, movingAccounts{m}, m, m, by, explain)
	reader.accounts.pace.clock = m.clock
	return reader
}

// What is read apart from a run was so at no one moment with the rest of it.
func TestAReaderReadsOnlyInARun(t *testing.T) {
	reader := reflect.TypeFor[*PolicyReader]()
	if reader.NumMethod() != 1 || reader.Method(0).Name != "Read" {
		t.Errorf("a reader has %d methods, and %s first, want Read alone", reader.NumMethod(), reader.Method(0).Name)
	}
	held := reader.Elem()
	for i := range held.NumField() {
		if held.Field(i).IsExported() {
			t.Errorf("a reader gives out its %s", held.Field(i).Name)
		}
	}
}

func readRun(m *movingAWS) PolicyReading { return readRunIn(context.Background(), m) }

func readRunIn(ctx context.Context, m *movingAWS) PolicyReading {
	return m.reader().Read(ctx, runRoles, runAccounts, runBuckets, runKeys, runSecrets)
}

// Each call AWS gets is one that was named just before it, and is a call that
// reads. What the reader holds its clients by has no other.
func TestEveryCallOfARunIsNamedAndNoOtherCanBeMade(t *testing.T) {
	var explained bytes.Buffer
	m := running([]*moment{momentOf(nothingDenied())}, 1)
	m.readerNaming(&explained).Read(context.Background(), runRoles, runAccounts, runBuckets, runKeys, runSecrets)
	var named []string
	for _, line := range strings.Split(strings.TrimSpace(explained.String()), "\n") {
		call, _, _ := strings.Cut(strings.TrimPrefix(line, "cloudarq-collect: calling "), ": ")
		named = append(named, call)
	}
	if !slices.Equal(named, m.made) {
		t.Errorf("named\n%q\nand made\n%q", named, m.made)
	}

	var can []string
	for service, calls := range map[string]reflect.Type{
		"iam": reflect.TypeFor[rolePolicyCalls](), "organizations": reflect.TypeFor[guardrailCalls](),
		"s3": reflect.TypeFor[bucketCalls](), "s3control": reflect.TypeFor[accountCalls](),
		"kms": reflect.TypeFor[keyCalls](), "secretsmanager": reflect.TypeFor[secretCalls](),
	} {
		for i := range calls.NumMethod() {
			name := calls.Method(i).Name
			if !strings.HasPrefix(name, "Get") && !strings.HasPrefix(name, "List") && !strings.HasPrefix(name, "Describe") {
				t.Errorf("%s:%s does not read", service, name)
			}
			can = append(can, service+":"+name)
		}
	}
	slices.Sort(can)
	slices.Sort(named)
	if named = slices.Compact(named); !slices.Equal(named, can) || len(can) != 19 {
		t.Errorf("a run makes the calls %q, and could make %q", named, can)
	}
}

func TestARunWhereNothingMovesReadsEverything(t *testing.T) {
	for _, page := range []int{1, 100} {
		starts := map[string]facts{"nothing denied": nothingDenied()}
		for _, m := range moves() {
			starts[m.name] = m.start
		}
		for name, start := range starts {
			m := running([]*moment{momentOf(start)}, page)
			was := m.all
			for i, got := range everyLayerRead(readRun(m), runBuckets) {
				if got != was[i] && was[i] != notForUs {
					t.Fatalf("%s, a page of %d: layer %d reads as\n%s\nand is\n%s", name, page, i, got, was[i])
				}
			}
		}
	}
}

// Every move is made before every call of the run in turn, both its steps at
// once. Then moves are drawn between any two places, each step before a call of
// its own.
func TestADenyThatMovesDuringARunIsNeverLost(t *testing.T) {
	pages, all, runs, denied := []int{1}, moves(), 0, 0
	if *everyMove {
		pages = append(pages, 100)
	}
	for _, page := range pages {
		for _, m := range all {
			held := m.moments()
			for on := range askedFor {
				if deniedAllAlong(held, 0, on) {
					denied++
					break
				}
			}
			still := running(held, page)
			readRun(still)
			for at := 1; at <= still.calls; at++ {
				runs++
				if wrong := wrongWith(held, readRun(running(held, page, at, at))); wrong != "" {
					t.Errorf("%s, before call %d of %d: %s", m.name, at, still.calls, wrong)
					break
				}
			}
		}
	}
	if t.Logf("%d runs of %d moves, %d with something denied all along", runs, len(all)*len(pages), denied); denied < len(all)/3 {
		t.Error("too few moves keep a Deny in force")
	}

	pairs, drawnRuns := 400, 0
	if *everyMove {
		pairs *= 20
	}
	random, every := rand.New(rand.NewPCG(3, 4)), places()
	for range pairs {
		from := random.IntN(len(every))
		m := moved(every[from], every[(from+1+random.IntN(len(every)-1))%len(every)])
		held, page := m.moments(), 1+random.IntN(3)
		still := running(held, page)
		readRun(still)
		for range 30 {
			drawnRuns++
			put := 1 + random.IntN(still.calls)
			taken := put + random.IntN(still.calls-put+1)
			if wrong := wrongWith(held, readRun(running(held, page, put, taken))); wrong != "" {
				t.Errorf("%s, before calls %d and %d of %d: %s", m.name, put, taken, still.calls, wrong)
				break
			}
		}
	}
	if t.Logf("%d runs of %d moves drawn", drawnRuns, pairs); runs+drawnRuns < 20_000 {
		t.Errorf("%d runs in all, want 20,000 or more", runs+drawnRuns)
	}
}

// halfway is one more kind of thing to read, and keeps the moment at which
// every kind was read once and none twice.
type halfway struct {
	of    *movingAWS
	at    *moment
	calls int
}

func (h *halfway) readAll(context.Context)    { h.at, h.calls = h.of.moment, h.of.calls }
func (h *halfway) confirmAll(context.Context) {}

// readRunInHalves is what a run gives, and what was so halfway through it.
func readRunInHalves(m *movingAWS) (PolicyReading, *halfway) {
	reader, half := m.reader(), &halfway{of: m}
	roles, accounts := &rolesRun{reader: &reader.roles, asked: runRoles}, &accountsRun{reader: &reader.accounts, asked: runAccounts}
	resources := &resourcesRun{reader: &reader.resources, buckets: runBuckets, keys: runKeys, secrets: runSecrets}
	readThenConfirm(context.Background(), roles, accounts, resources, half)
	buckets, keys, secrets := resources.facts()
	return PolicyReading{roles.read, accounts.read, buckets, keys, secrets}, half
}

// spares is a policy that allows, first on each list that a Deny can be on,
// and a grant that is first on its key: taken off between two pages, it hides
// the one that comes next.
func spares() []place {
	return []place{
		{"an inline policy", facts{"inline/one/a-spare": allows}, facts{"inline/one/a-spare": ""}},
		attachedAt("an attached policy", "attached/one/"+spareARN),
		attachedAt("the account's SCPs", "on/"+account+onSCP+"p-a-spare"),
		attachedAt("the other account's RCPs", "on/"+neighbour+onRCP+"p-a-spare"),
		{"a grant", facts{grantOn + "a-spare": decrypts}, facts{grantOn + "a-spare": ""}},
	}
}

// The Deny goes from the boundary into a list too late for the first reading
// to see it there, and a policy before it is taken off that list while the
// second reading goes through its pages. A grant is put on a key in the same way
// as the Deny leaves a secret, which is read after it.
func TestADenyThatIsHiddenBetweenTwoPagesIsNotLost(t *testing.T) {
	boundary := place{"the boundary", facts{"boundary/one": denyARN}, facts{"boundary/one": boundaryARN}}
	secret := place{"a secret", facts{"secret/" + secretRead: denies}, facts{"secret/" + secretRead: allows}}
	for i, c := range []struct {
		list string
		put  facts
		from place
	}{
		{"iam:ListRolePolicies", facts{"inline/one/deny": denies}, boundary},
		{"iam:ListAttachedRolePolicies", facts{"attached/one/" + denyARN: "yes"}, boundary},
		{"organizations:ListPoliciesForTarget", facts{"on/" + account + onSCP + "p-deny": "yes"}, boundary},
		{"organizations:ListPoliciesForTarget", facts{"on/" + neighbour + onRCP + "p-deny": "yes"}, boundary},
		{"kms:ListGrants", facts{grantOn + "between": decrypts}, secret},
	} {
		spare, start := spares()[i], nothingDenied()
		start.change(spare.with)
		start.change(c.from.with)
		held := move{start: start, steps: []facts{c.put, c.from.without, spare.without}}.moments()
		_, still := readRunInHalves(running(held[:1], 1))
		t.Run(spare.name, func(t *testing.T) {
			for first := 1; first <= still.calls; first++ {
				listed := running(held, 1, first, first) // with the spare left on
				_, half := readRunInHalves(listed)
				for then := half.calls + 1; then <= listed.calls; then++ {
					if listed.made[then-1] != c.list {
						continue
					}
					if wrong := wrongWith(held, readRun(running(held, 1, first, first, then))); wrong != "" {
						t.Fatalf("before calls %d and %d of %d: %s", first, then, listed.calls, wrong)
					}
				}
			}
		})
	}
}

// What moves between the two readings of everything loses the layers it is
// in, and no other role, account or type of policy.
func TestWhatMovedLosesOnlyItself(t *testing.T) {
	for _, m := range moves() {
		held := m.moments()
		before, after := held[0], held[len(held)-1]
		if before.facts["in"] != after.facts["in"] || before.facts["features"] != after.facts["features"] {
			continue // every account of the run is in that Organization
		}
		_, half := readRunInHalves(running(held[:1], 1))
		for i, got := range everyLayerRead(readRun(running(held, 1, half.calls+1, half.calls+1)), runBuckets) {
			changed := before.all[i] != after.all[i]
			for j, b := range runBuckets {
				if i == firstResource+3*j+2 {
					changed = restrictionLost(before, after, b)
				}
			}
			if changed != (got == "") {
				t.Errorf("%s: layer %d changed: %v, and reads as %q", m.name, i, changed, got)
			}
		}
	}
}

// restrictionLost is whether a move leaves nothing that says if a bucket
// restricts public buckets. One level that is on and stays so says it, the
// account's only when the bucket's own was off, since it is not asked for
// otherwise. That both are off takes both.
func restrictionLost(before, after *moment, b Bucket) bool {
	own, accounts := "block/"+b.Name, "block/"+b.Account
	ownMoved, accountsMoved := before.facts[own] != after.facts[own], before.facts[accounts] != after.facts[accounts]
	if before.facts[own] == "on" {
		return ownMoved
	}
	return accountsMoved || ownMoved && before.facts[accounts] != "on"
}

// Public buckets are restricted by the account, then by nobody, then by the
// bucket's own setting. Both readings can find it restricted, and halfway
// through the run it was not. Another bucket is read after it, so that the
// change can come between the first reading of it and that moment.
func TestARestrictionThatWasOffBetweenItsTwoLevelsIsNotReadAsOn(t *testing.T) {
	start := nothingDenied()
	start.change(facts{"block/" + neighbour: "on"})
	held := move{start: start, steps: []facts{{"block/" + neighbour: ""}, {"block/ledger": "on"}}}.moments()
	run := func(at ...int) (Fact, *halfway) {
		m := running(held, 1, at...)
		resources, half := &resourcesRun{reader: &m.reader().resources, buckets: []Bucket{ledger, ordersBucket}}, &halfway{of: m}
		readThenConfirm(context.Background(), resources, half)
		buckets, _, _ := resources.facts()
		return buckets[0].RestrictsPublicBuckets, half
	}
	_, still := run()
	for off := 1; off <= 2*still.calls; off++ {
		for on := off; on <= 2*still.calls; on++ {
			got, half := run(off, on)
			if was := half.at.all[firstResource+5]; factDrawn(got) != "" && factDrawn(got) != was {
				t.Errorf("off before call %d and on again before call %d: read as %q, and halfway it was %q", off, on, factDrawn(got), was)
			}
		}
	}
}

// A call of the second reading that fails, whichever it is and however it
// fails, leaves something not read, which names it. The first reading is not
// taken for an answer.
func TestACallThatFailsTheSecondTimeLeavesSomethingNotRead(t *testing.T) {
	was := momentOf(nothingDenied())
	still := running([]*moment{was}, 1)
	_, half := readRunInHalves(still)
	for name, fails := range map[string]struct {
		with  error
		lasts bool
	}{
		"refused":                      {with: errDenied},
		"throttled from then on":       {with: &smithy.GenericAPIError{Code: "Throttling", Message: "Rate exceeded"}, lasts: true},
		"stopped":                      {},
		"an answer that is not quoted": {with: &smithy.DeserializationError{Err: errors.New(keptOut)}},
	} {
		for at := half.calls + 1; at <= still.calls; at++ {
			ctx, stop := context.WithCancel(context.Background())
			m, failed := running([]*moment{was}, 1), ""
			m.fails = func(call int) error {
				if call == at {
					failed = m.made[call-1]
					if fails.with == nil {
						stop()
					}
				}
				if call == at || call > at && fails.lasts {
					return fails.with
				}
				return nil
			}
			got := readRunIn(ctx, m)
			stop()

			lost := 0
			for i, layer := range everyLayerRead(got, runBuckets) {
				if layer == "" {
					lost++
				} else if layer != was.all[i] {
					t.Errorf("%s, call %d (%s): layer %d reads as %s", name, at, failed, i, layer)
				}
			}
			var reasons []string
			lines := 0
			for _, r := range got.Roles {
				reasons = append(reasons, r.Identity.Reason(), r.Boundary.Reason())
				lines += len(r.Refused) + len(r.Limits)
			}
			// A fact has its reason in the lines alone.
			said := func(refused []Refused, limits []string) {
				for _, r := range refused {
					reasons = append(reasons, r.Call+", "+r.Code+": "+r.Message)
				}
				reasons = append(reasons, limits...)
				lines += len(refused) + len(limits)
			}
			for _, b := range got.Buckets {
				said(b.Refused, b.Limits)
			}
			for _, k := range got.Keys {
				said(k.Refused, k.Limits)
			}
			for _, s := range got.Secrets {
				said(s.Refused, s.Limits)
			}
			for _, a := range got.Accounts {
				reasons = append(reasons, a.ServiceControl.Reason(), a.ResourceControl.Reason())
				lines += len(a.Refused) + len(a.Limits)
			}
			if said := strings.Join(reasons, "\n"); lost == 0 || lines == 0 || !strings.Contains(said, failed+",") {
				t.Errorf("%s, call %d (%s): %d layers lost, %d lines, for the reasons\n%s", name, at, failed, lost, lines, said)
			}
			if said := fmt.Sprintf("%+v %q", got, reasons); strings.Contains(said, keptOut) || strings.Contains(said, holder) || strings.Contains(said, "Effect") {
				t.Errorf("%s, call %d (%s): the answer is quoted: %s", name, at, failed, said)
			}
		}
	}
}

// Two moves, and a policy taken off a list beside them, each step on its own
// and at any call, leave a run with what was so halfway through it. Only a fact
// that was changed before that and changed back after it can be missed.
func TestWhatARunReadsIsWhatWasSoHalfwayThroughIt(t *testing.T) {
	pairs, checked, left := 2000, 0, 0
	if *everyMove {
		pairs *= 100
	}
	random, every := rand.New(rand.NewPCG(1, 2)), places()
	still := running([]*moment{momentOf(nothingDenied())}, 1)
	readRun(still)
	one := func() place { return every[random.IntN(len(every))] }
	for range pairs {
		from, over, to := one(), one(), one()
		next := over
		if random.IntN(2) == 0 {
			next = one()
		}
		start := nothingDenied()
		for _, step := range []facts{to.without, over.without, next.without, from.with} {
			start.change(step)
		}
		if next.name != over.name {
			start.change(next.with)
		}
		steps, spare := []facts{over.with, from.without, to.with, next.without}, spares()[random.IntN(len(spares()))]
		start.change(spare.with)
		held := move{start: start, steps: slices.Insert(steps, random.IntN(len(steps)+1), spare.without)}.moments()
		if returned(held, "managed/") || returned(held, "role/") {
			continue // AWS gives no id a second time
		}
		var at []int
		for range len(held) - 1 {
			at = append(at, 1+random.IntN(still.calls))
		}
		slices.Sort(at)

		m := running(held, 1+random.IntN(3), at...)
		read, half := readRunInHalves(m)
		if at[0] <= half.calls && at[len(at)-1] > half.calls && returned(held, "") {
			left++
			continue
		}
		checked++
		if wrong := wrongWith([]*moment{half.at}, read); wrong != "" {
			t.Fatalf("%s -> %s, then %s -> %s, and one taken off %s, before calls %v of %d, %d of them the first reading: %s",
				from.name, over.name, next.name, to.name, spare.name, at, m.calls, half.calls, wrong)
		}
	}
	if t.Logf("%d runs held to what was so, %d with a fact changed and changed back", checked, left); checked < pairs/4 {
		t.Error("too few runs were looked at")
	}
}

// An answer that is not about what was asked for, or does not say what it is
// about, is no answer, in either half of a run.
func TestAnAnswerAboutSomethingElseIsNotTaken(t *testing.T) {
	const elsewhere = "another"
	start := nothingDenied()
	start.change(facts{grantOn + "other": decrypts}) // so that a key has two
	was := momentOf(start)
	for name, c := range map[string]struct {
		call, says string
		other      func(answer any, as *string) bool // false for another call's answer
	}{
		"another role's inline policy": {"iam:GetRolePolicy", "the names of that role and that policy", func(answer any, as *string) bool {
			out, is := answer.(*iam.GetRolePolicyOutput)
			if is {
				out.RoleName = as
			}
			return is
		}},
		"another inline policy": {"iam:GetRolePolicy", "the names of that role and that policy", func(answer any, as *string) bool {
			out, is := answer.(*iam.GetRolePolicyOutput)
			if is {
				out.PolicyName = as
			}
			return is
		}},
		"another managed policy": {"iam:GetPolicy", "that policy's ARN", func(answer any, as *string) bool {
			out, is := answer.(*iam.GetPolicyOutput)
			if is {
				out.Policy.Arn = as
			}
			return is
		}},
		"another version": {"iam:GetPolicyVersion", "the version", func(answer any, as *string) bool {
			out, is := answer.(*iam.GetPolicyVersionOutput)
			if is {
				out.PolicyVersion.VersionId = as
			}
			return is
		}},
		"another policy of the key": {"kms:GetKeyPolicy", "the name of that policy", func(answer any, as *string) bool {
			out, is := answer.(*kms.GetKeyPolicyOutput)
			if is {
				out.PolicyName = as
			}
			return is
		}},
		"another key's grant": {"kms:ListGrants", "that key on each grant it lists", func(answer any, as *string) bool {
			out, is := answer.(*kms.ListGrantsOutput)
			if is = is && len(out.Grants) > 0; is {
				out.Grants[0].KeyId = as
			}
			return is
		}},
		"another key": {"kms:DescribeKey", "the ARN of that key", func(answer any, as *string) bool {
			out, is := answer.(*kms.DescribeKeyOutput)
			if is {
				out.KeyMetadata.Arn = as
			}
			return is
		}},
	} {
		for _, as := range []*string{sdk.String(elsewhere), nil} {
			for at := 1; ; at++ { // the answer of the call that is crossed
				m, n := running([]*moment{was}, 1), 0
				m.crosses = func(answer any) {
					if n++; n == at && !c.other(answer, as) {
						n-- // not one of these
					}
				}
				got := readRun(m)
				if n < at {
					if at < 3 {
						t.Errorf("%s: the call was made %d times", name, at-1)
					}
					break
				}
				if said := everythingSaid(got); !strings.Contains(said, c.call) || !strings.Contains(said, "AWS answered without "+c.says) {
					t.Errorf("%s, %v, time %d: nothing says that %s was answered without %s", name, as, at, c.call, c.says)
				}
				if !slices.Contains(everyLayerRead(got, runBuckets), "") {
					t.Errorf("%s, %v, time %d: everything was read", name, as, at)
				}
			}
		}
	}
}

// KMS calls a key by its ARN or by its id.
func TestAGrantThatHasItsKeyByIDIsOnTheKey(t *testing.T) {
	m := running([]*moment{momentOf(nothingDenied())}, 1)
	m.crosses = func(answer any) {
		if out, is := answer.(*kms.ListGrantsOutput); is {
			for i, grant := range out.Grants {
				_, id, _ := strings.Cut(*grant.KeyId, ":key/")
				out.Grants[i].KeyId = &id
			}
		}
	}
	if slices.Contains(everyLayerRead(readRun(m), runBuckets), "") {
		t.Error("a layer was not read")
	}
}

// A call that hangs, whichever it is, is given up, and the rest is read.
func TestACallThatHangsCostsItselfAndNotTheRun(t *testing.T) {
	was := momentOf(nothingDenied())
	still := running([]*moment{was}, 1)
	readRun(still)
	for at := 1; at <= still.calls; at++ {
		// Only a run that waits for ever comes to its own end.
		ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
		m := running([]*moment{was}, 1)
		m.hangs = func(call int) bool { return call == at }
		reader := m.reader()
		reader.roles.naming.within = 20 * time.Millisecond
		got := reader.Read(ctx, runRoles, runAccounts, runBuckets, runKeys, runSecrets)
		ended := ctx.Err() != nil
		stop()
		if ended {
			t.Fatalf("call %d (%s) hung, and the run with it", at, m.made[at-1])
		}
		read := 0
		for _, layer := range everyLayerRead(got, runBuckets) {
			if layer != "" {
				read++
			}
		}
		if said := everythingSaid(got); read == 0 || !strings.Contains(said, m.made[at-1]+"\n"+unanswered+"\nno whole answer came in the time a call has") {
			t.Errorf("call %d (%s) hung, %d layers were read, and it is said\n%s", at, m.made[at-1], read, said)
		}
	}
	if within := still.reader().roles.naming.within; within != time.Minute {
		t.Errorf("a call has %s", within)
	}
}

// What AWS did answer is kept, however late.
func TestARefusalThatComesTooLateIsARefusal(t *testing.T) {
	s := deployRole()
	s.inlineNames = func(int, string) (*iam.ListRolePoliciesOutput, error) {
		time.Sleep(20 * time.Millisecond)
		return nil, errDenied
	}
	reader := NewPolicyReader(s, nil, nil, nil, nil, nil, Caller{Account: account}, nil)
	reader.roles.naming.within = time.Millisecond
	if got := policiesRead(reader, []Role{deploy}, nil).Roles[0]; len(got.Refused) == 0 || got.Refused[0].Code != "AccessDenied" {
		t.Errorf("refused %+v", got.Refused)
	}
}

// A run that is stopped says so in the words of whatever stopped it.
func TestARunThatIsStoppedIsNotACallThatTookTooLong(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	m := running([]*moment{momentOf(nothingDenied())}, 1)
	m.hangs = func(int) bool { return true }
	said := everythingSaid(readRunIn(ctx, m))
	if strings.Contains(said, "no whole answer") || !strings.Contains(said, context.DeadlineExceeded.Error()) {
		t.Errorf("it is said\n%s", said)
	}
}

// 500 accounts in the lowest of five units, or each fifty in units of their
// own: a parent is asked for once in each half, whoever is under it.
func TestTheParentOfAUnitIsAskedForOnceInEachHalf(t *testing.T) {
	for branches, want := range map[int]int{1: 2 * (500 + 5), 10: 2 * (500 + 50)} {
		s := organized()
		above := map[string]string{}
		var accounts []string
		for i := range 500 {
			of, branch := fmt.Sprintf("1111%08d", i), i%branches
			accounts = append(accounts, of)
			child := of
			for depth := range 5 {
				unit := fmt.Sprintf("ou-abcd-%04d%04d", branch, depth)
				above[child] = unit
				child = unit
			}
			above[child] = rootID
		}
		s.parents = func(_ int, child, _ string) (*organizations.ListParentsOutput, error) {
			return parentIs(above[child]), nil
		}
		s.attached = func(_ int, _ string, kind orgtypes.PolicyType, _ string) (*organizations.ListPoliciesForTargetOutput, error) {
			if kind == orgtypes.PolicyTypeServiceControlPolicy {
				return attachedPolicies(fullSCP), nil
			}
			return attachedPolicies(fullRCP), nil
		}
		reader := guardrailsBy(s, manager, nil)
		for i, got := range accountsOf(reader, accounts...) {
			if levels := got.ServiceControl.Levels(); len(levels) != 7 || levels[6].Target != accounts[i] || len(got.Refused)+len(got.Limits) != 0 {
				t.Fatalf("the account %s has %d levels, refused %v, limits %q", accounts[i], len(levels), got.Refused, got.Limits)
			}
		}
		if asked := s.calls("ListParents"); asked != want {
			t.Errorf("%d branches: asked for a parent %d times, want %d", branches, asked, want)
		}
	}
}

// estate is how much a run is asked to read. Every account is two units deep.
type estate struct {
	accounts, units, guardrails, roles, managed, buckets, keys, secrets int
}

// facts is an estate where each list fits one page: a role has one inline
// policy and two managed ones, and a boundary, and a key has one grant.
func (e estate) facts() (facts, []Role, []string, []Bucket, []string, []string) {
	f := facts{"in": "yes", "features": "ALL", theSCPType: "on", theRCPType: "on"}
	guardrail := func(n int) string { return fmt.Sprintf("p-%d", n%e.guardrails) }
	on := func(n int, target string) {
		f["on/"+target+onSCP+guardrail(2*n)], f["on/"+target+onRCP+guardrail(2*n+1)] = "yes", "yes"
	}
	for i := range e.guardrails {
		f["text/"+guardrail(i)] = allows
	}
	on(0, rootID)
	unit := func(n int) string { return fmt.Sprintf("ou-abcd-%08d", n%e.units) }
	for i := range e.units {
		on(i+1, unit(i))
		if f["parent/"+unit(i)] = rootID; i > 0 {
			f["parent/"+unit(i)] = unit(0)
		}
	}
	var accounts []string
	for i := range e.accounts {
		of := account
		if i > 0 {
			of = fmt.Sprintf("1111%08d", i)
		}
		accounts = append(accounts, of)
		f["parent/"+of] = unit(1 + i%(e.units-1))
		on(i, of)
	}
	managed := func(n int) string { return fmt.Sprintf("arn:aws:iam::%s:policy/%d", account, n%e.managed) }
	for i := range e.managed {
		f["managed/"+managed(i)], f[fmt.Sprintf("version/%d/v1", i)] = fmt.Sprintf("%d/v1", i), allows
	}
	var roles []Role
	for i := range e.roles {
		name := fmt.Sprintf("role-%d", i)
		roles = append(roles, Role{RoleName: name, RoleId: name})
		f["role/"+name], f["boundary/"+name], f["inline/"+name+"/own"] = name, managed(0), allows
		f["attached/"+name+"/"+managed(i)], f["attached/"+name+"/"+managed(i+1)] = "yes", "yes"
	}
	var buckets []Bucket
	for i := range e.buckets {
		b := Bucket{Name: fmt.Sprintf("bucket-%d", i), Account: accounts[i%len(accounts)], Region: "eu-west-1"}
		buckets = append(buckets, b)
		f["policy/"+b.Name], f["owns/"+b.Name] = allows, "BucketOwnerEnforced"
	}
	var keys, secrets []string
	for i := range e.keys {
		arn := fmt.Sprintf("arn:aws:kms:eu-west-1:%s:key/%d", account, i)
		keys = append(keys, arn)
		f["key/"+arn+"/default"], f["grant/"+arn+"/own"], f["manager/"+arn] = allows, decrypts, "CUSTOMER"
	}
	for i := range e.secrets {
		arn := fmt.Sprintf("arn:aws:secretsmanager:eu-west-1:%s:secret:%d-a1b2c3", account, i)
		secrets = append(secrets, arn)
		f["secret/"+arn] = allows
	}
	return f, roles, accounts, buckets, keys, secrets
}

// The times are computed and not measured: a call is taken to last aCall, one
// is made after another, and those to Organizations keep the reader's own
// pace, all on the test's clock.
func TestWhatARunAsksAndHowLongItsPaceMakesIt(t *testing.T) {
	small := estate{accounts: 1, units: 2, guardrails: 5, roles: 100, managed: 30}
	large := estate{accounts: 50, units: 15, guardrails: 20, roles: 1000, managed: 200}
	withResources := func(e estate, buckets, keys, secrets int) estate {
		e.buckets, e.keys, e.secrets = buckets, keys, secrets
		return e
	}
	for _, c := range []struct {
		name  string
		of    estate
		calls map[string]int
		takes time.Duration
	}{
		{"100 roles in 1 account", small, map[string]int{"iam": 890, "organizations": 36}, 100*time.Second + 600*time.Millisecond},
		{"with its resources", withResources(small, 100, 30, 50), map[string]int{"iam": 890, "organizations": 36, "s3": 600, "s3control": 2, "kms": 240, "secretsmanager": 100}, 194*time.Second + 800*time.Millisecond},
		{"1,000 roles in 50 accounts", large, map[string]int{"iam": 8600, "organizations": 438}, 980 * time.Second},
		{"with their resources", withResources(large, 1000, 300, 500), map[string]int{"iam": 8600, "organizations": 438, "s3": 6000, "s3control": 100, "kms": 2400, "secretsmanager": 1000}, 1930 * time.Second},
	} {
		start, roles, accounts, buckets, keys, secrets := c.of.facts()
		m := &movingAWS{moment: &moment{facts: start, lists: map[string][]string{}}, page: 100, clock: &steppedClock{at: stamp}}
		read := m.reader().Read(context.Background(), roles, accounts, buckets, keys, secrets)
		if slices.Contains(everyLayerRead(read, buckets), "") {
			t.Errorf("%s: a layer was not read", c.name)
		}
		calls := map[string]int{}
		for _, call := range m.made {
			service, _, _ := strings.Cut(call, ":")
			calls[service]++
		}
		if took := m.clock.now().Sub(stamp); !maps.Equal(calls, c.calls) || took != c.takes {
			t.Errorf("%s: %d calls, %v, take %s, want %v and %s", c.name, len(m.made), calls, took, c.calls, c.takes)
		}
	}
}
