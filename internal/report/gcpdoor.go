//go:build !tinygo

package report

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/CloudArq-net/cloudarq/internal/eval"
	"github.com/CloudArq-net/cloudarq/internal/parse/aws"
	"github.com/CloudArq-net/cloudarq/internal/parse/gcp"
	"github.com/CloudArq-net/cloudarq/internal/ring"
	"github.com/CloudArq-net/cloudarq/internal/trust"
)

// A Google Cloud service account as a door: who can act as it through
// workload identity federation, the counterpart of who can assume an AWS
// role or sign in as an Entra application. Google's model, on its page on
// Workload Identity Federation
// (https://docs.cloud.google.com/iam/docs/workload-identity-federation,
// read 2026-10-09): a workload exchanges its credential for a federated
// token, and "As an alternative, you can use service account
// impersonation"; to impersonate one, "You must grant your service account
// the role Workload Identity User ( roles/iam.workloadIdentityUser )".
//
// So the account's door is every binding of an allow policy that applies
// to it, its own and those of its project, folders and organisation, since
// "granting a principal a role on a container resource gives the principal
// access to both the container resource and the resources in that
// container" (https://docs.cloud.google.com/iam/docs/overview, read
// 2026-10-09). A binding opens the door by what its role lets a member do,
// never by the role's name (openingPermissions), and each member of it that
// is a workload identity pool's principal admits whoever each provider of
// that pool admits and the member selects: internal/parse/gcp's
// Provider.Bind, once for each provider, deleted and disabled ones too,
// whose sets the parser keeps as upper bounds. What the engine cannot
// read is read as everything: a member of a pool the bundle does not hold,
// or whose providers were not read whole, and a binding whose role's
// permissions were not read. A member that names anyone is placed with
// anyone. Every other member, a person, a group, another service account,
// a domain, is no federation, and is counted by kind beside the rings and
// never placed in them.
//
// The parts of the door's answer are those members, each where the bundle
// writes it: the answer's document is the bundle, its statements the
// members, and each grant one member met with one provider, or one member
// alone where no provider is read. No fix is proven: what a removed member
// leaves is the answer read again, which this answer does not do.

// serviceAccountWords are the words of a service account's door. Its parts
// are the members of the bindings that let them act as it, and getting in
// is acting as it, through workload identity federation, which a member
// who is a person, a group or another service account is not; those are
// counted on a line of their own. A grant's sentence opens on the
// provider the member was met with, and Google may still refuse a
// credential an upper bound does not exclude.
var serviceAccountWords = doorWords{
	noun:       "service account",
	verb:       "act as this service account",
	through:    "workload identity federation",
	part:       "member",
	parts:      "members",
	admitter:   "Through this provider, this member",
	upperBound: "The set shown is an upper bound, not the set: a credential not excluded here may still be refused by Google.",
	unread:     "a member names anyone, or a workload identity pool or a provider whose issuer was not read.",
	kind:       "serviceAccount",
	accepts:    "the providers read accept",
	narrows:    "who acts as this service account",
	bounds:     []doorBound{denyPoliciesNarrow, accessBoundariesNarrow},
	line:       serviceAccountBoundsWords,
}

// The bounds of a service account's door. Deny policies and Principal
// Access Boundary policies can name a workload identity pool's principals
// (https://docs.cloud.google.com/iam/docs/principal-identifiers, read
// 2026-10-09), and so deny them what a binding grants, or keep them from
// a resource, this account among them; neither is read. A pool's state is
// read, and Google says of a disabled pool, on the pool's page
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools,
// read 2026-10-09), "You cannot use a disabled pool to exchange tokens, or
// use existing tokens to access resources", and of a deleted one the same;
// but a state is a setting its owner changes, not a proof that nobody gets
// in, so the engine reads no narrowing from it, and names it where it could
// narrow: a pool a member names that is not active, or whose state was not
// read.
var (
	denyPoliciesNarrow = doorBound{
		id:       denyPoliciesBound,
		sentence: "Deny policies can name a workload identity pool's principals and deny them the permissions a binding here grants, and were not read.",
		name:     "deny policies",
	}
	accessBoundariesNarrow = doorBound{
		id:       accessBoundaryBound,
		sentence: "Principal Access Boundary policies can name a workload identity pool's principals and keep them from resources, this service account among them, and were not read.",
		name:     "Principal Access Boundary policies",
	}
	poolStateNarrows = doorBound{
		id:       poolStateBound,
		sentence: "Whether a workload identity pool a member names is disabled or deleted can narrow who acts as this service account through it: Google says a pool in either state exchanges no token, and lets no token it exchanged reach a resource. A pool here is not active, or its state was not read, and the engine reads no narrowing from a pool's state, a setting its owner can change rather than a proof that nobody gets in.",
		name:     "whether a pool a member names is disabled or deleted",
	}
	// accountStateNarrows is the service account's own state, named where
	// the bundle says it is disabled: the engine reads no narrowing from it,
	// and says no grant of the door is certain.
	accountStateNarrows = doorBound{
		id:       accountStateBound,
		sentence: "This service account is disabled, which can keep anyone from acting as it; the engine reads no narrowing from a setting its owner can change.",
		name:     "that this service account is disabled",
	}
)

// providerStateBoundOf is the bound a provider's state is in a door's
// answer, named where a provider a member is met with is disabled or
// deleted.
func providerStateBoundOf(d door) doorBound {
	return doorBound{
		id:       providerStateBound,
		sentence: "A provider a member is met with here is disabled or deleted, which can narrow " + d.words().narrows + ": the engine reads no narrowing from a provider's state, a setting its owner can change rather than a proof that nobody gets in.",
		name:     "whether a provider a member is met with is disabled or deleted",
	}
}

// serviceAccountBoundsWords names every bound of a service account's
// answer on one line. A pool's state is read, where it is, so the line
// says the answer narrows by none of them, which is true of all.
func serviceAccountBoundsWords(names []string) string {
	return "Each of these can narrow who can act as this service account through workload identity federation, and the answer reads none of them as narrowing it: " + prose(names) + "."
}

// openingPermissions are the permissions that let a member act as a
// service account, or make itself one that can. A role is judged by these,
// so that a custom role, a basic one or any other that holds one opens the
// door as the roles Google names do.
//
// Google lists the two roles that let a member act as the account on its
// page of IAM's roles
// (https://docs.cloud.google.com/iam/docs/roles-permissions/iam, read
// 2026-10-09): roles/iam.workloadIdentityUser, "Impersonate service
// accounts from federated workloads", holds getAccessToken and
// getOpenIdToken; roles/iam.serviceAccountTokenCreator adds
// implicitDelegation, signBlob and signJwt. Each lets a member get the
// account's access token or its identity token, sign a JWT or a blob as
// the account, or do these through a chain of accounts.
//
// A key is a credential of the account's own. Google's page on service
// account permissions
// (https://docs.cloud.google.com/iam/docs/service-account-permissions, last
// updated 2026-10-07, read 2026-10-10) says of iam.serviceAccountKeys.create
// that a holder "can generate external private key material (RSA) that can
// be used to authenticate directly to Google as the service account", and
// "Any person who gains access to the key material will then have full
// access to all resources to which the service account has access".
//
// An HMAC key is another: Google says it is "a type of credential
// associated with an account, typically a service account", and
// "Signatures show that a given request is authorized by the account
// associated with the HMAC key"
// (https://docs.cloud.google.com/storage/docs/authentication/hmackeys, read
// 2026-11-25), so a holder of storage.hmacKeys.create makes a key that
// signs Cloud Storage requests as the account.
//
// A member that can write the allow policy the door reads can bind itself
// to a role above. Google lists iam.serviceAccounts.setIamPolicy after
// "The following permissions are required to manage access to a service
// account"
// (https://docs.cloud.google.com/iam/docs/manage-access-service-accounts,
// last updated 2026-10-07, read 2026-10-10), and Google says of the method
// it allows, "Use this method to grant or revoke access to the service
// account. For example, you could grant a principal the ability to
// impersonate the service account"
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/setIamPolicy,
// last updated 2025-05-21, read 2026-10-10). The setIamPolicy permissions
// of a project, a folder and an organisation are the ones Google names as
// "required to manage access to a project, folder, or organization", and
// "When you grant access to projects, folders, and organizations, you also
// grant access to the resources inside them"
// (https://docs.cloud.google.com/iam/docs/granting-changing-revoking-access,
// last updated 2026-10-08, read 2026-10-10): a holder can grant itself a
// role on the container, which the account inherits. The engine counts
// each wherever the binding is, the account's own policy among them, on
// which a container's permission grants nothing, which errs toward more
// access.
var openingPermissions = []string{
	"iam.serviceAccounts.getAccessToken",
	"iam.serviceAccounts.getOpenIdToken",
	"iam.serviceAccounts.implicitDelegation",
	"iam.serviceAccounts.signBlob",
	"iam.serviceAccounts.signJwt",
	keysPermission,
	hmacKeysPermission,
	"iam.serviceAccounts.setIamPolicy",
	"resourcemanager.projects.setIamPolicy",
	"resourcemanager.folders.setIamPolicy",
	"resourcemanager.organizations.setIamPolicy",
}

// attachPermission lets a member attach a service account to a resource,
// and is not one of openingPermissions: Google's page on service account
// permissions (https://docs.cloud.google.com/iam/docs/service-account-permissions,
// last updated 2026-10-07, read 2026-10-10) says "To create a resource and
// attach a service account, you need permissions to create that resource
// and permission to attach the service account to resources. Permission to
// attach service accounts to resources is provided by any role that
// includes the iam.serviceAccounts.actAs permission", and that a job on
// the resource "runs as the service account that is attached to the
// resource". What a member can create is not read, so a role that holds
// it, and none of openingPermissions, may let the member act as the
// account and may not (roleAttaches).
const attachPermission = "iam.serviceAccounts.actAs"

// changingPermissions let a member change who can act as a service
// account, itself among them, and so may let it act as one: by a pool or a
// provider it adds or whose acceptance it changes, by a pool's own policy,
// by what a custom role holds, by an API key bound to the account, by the
// container a project is in, or by a deployment made with the credentials
// of the Google APIs Service Agent. Whether a member can turn one into
// acting as the account rests on what it does with it, which is not read,
// so a role that holds one, and none of openingPermissions, may let the
// member act as the account and may not (roleChanges).
//
// Four are in the list on these pages of Google's, read 2026-11-25:
//
//   - iam.workloadIdentityPools.setIamPolicy is a permission, spelt
//     iam.googleapis.com/workloadIdentityPools.setIamPolicy
//     (https://docs.cloud.google.com/iam/docs/roles-permissions/iam, last
//     updated 2026-11-18), and the method of its name "Sets the IAM
//     policies on a WorkloadIdentityPool"
//     (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools,
//     last updated 2026-10-21). The engine reads it as changing who can
//     act, as a role a pool's own policy gives may let its member change
//     the pool's providers, which errs toward more access.
//   - resourcemanager.projects.move: to move a project Google requires it
//     "on the source folder and the destination", or on the organisation,
//     beside resourcemanager.projects.update on the project, and "the
//     project inherits identity and organization policies from its new
//     parent"
//     (https://docs.cloud.google.com/resource-manager/docs/moving-projects-folders,
//     last updated 2026-11-10). The engine counts it on any of the
//     policies, and without the update, which errs toward more access.
//   - deploymentmanager.deployments.create and update are in
//     roles/deploymentmanager.editor, which "Provides the permissions
//     necessary to create and manage deployments", and "To create other
//     Google Cloud resources, Deployment Manager uses the credentials of
//     the Google APIs Service Agent", which "is automatically granted the
//     Editor role at the project level"
//     (https://docs.cloud.google.com/deployment-manager/docs/access-control,
//     last updated 2026-11-10). Editor holds iam.serviceAccountKeys.create
//     (the first page above), and a deployment can make a key,
//     iam.v1.serviceAccounts.key
//     (https://docs.cloud.google.com/deployment-manager/docs/configuration/supported-resource-types,
//     last updated 2026-11-10). Deployment Manager "will remain running for
//     all existing customers" until 2027-06-30
//     (https://docs.cloud.google.com/deployment-manager/docs/deprecations,
//     last updated 2026-11-10).
//
// Seven more are in it because a page read settles that their use changes
// who can act, or settles neither way, and then the engine says it is not
// known, never that it does not (each page read 2026-11-25):
//
//   - resourcemanager.folders.move: the Folder Admin role "grants the user
//     permission to create, edit, delete, move, and change IAM permissions
//     on folders"
//     (https://docs.cloud.google.com/resource-manager/docs/creating-managing-folders).
//     The engine reads it as a project's move is read: it may change which
//     policies the projects in the folder inherit, which errs toward more
//     access.
//   - iam.workloadIdentityPools.undelete and
//     iam.workloadIdentityPoolProviders.undelete: "You can recover a deleted
//     workload identity pool provider for up to 30 days after you delete
//     it", and of a pool restored, "The pool and its providers are
//     restored"
//     (https://docs.cloud.google.com/iam/docs/manage-workload-identity-pools-providers).
//   - iam.roles.undelete: bindings of a deleted role "remain in your allow
//     policies, but they have no effect", and "Undeleting a role returns it
//     to its previous state"
//     (https://docs.cloud.google.com/iam/docs/creating-custom-roles).
//   - iam.workloadIdentityPoolManagedIdentities.update: the methods on a
//     managed identity "Set all AttestationRule on a
//     WorkloadIdentityPoolManagedIdentity"
//     (https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.locations.workloadIdentityPools.namespaces.managedIdentities).
//     The engine reads the permission as one that may set such a rule, and
//     the rule as one that may admit a workload, which errs toward more
//     access.
//   - iam.workforcePoolProviders.create: its method "Creates a new
//     WorkforcePoolProvider in a WorkforcePool", "A configuration for an
//     external identity provider"
//     (https://docs.cloud.google.com/iam/docs/reference/rest/v1/locations.workforcePools.providers).
//     The engine reads whoever creates one as possibly able to sign in as a
//     subject a binding names, which errs toward more access.
//   - deploymentmanager.deployments.setIamPolicy is in
//     roles/deploymentmanager.admin
//     (https://docs.cloud.google.com/deployment-manager/docs/access-control).
//     The engine reads its holder as possibly able to give itself the
//     deployments.update above, which errs toward more access.
//
// iam.serviceAccounts.enable is left out: the answer reads no narrowing
// from a disabled account (accountStateNarrows), so it says now what it
// would say of the account enabled. A permission to run code on a resource
// the account is already attached to is left out too: which resources it
// is attached to is in no policy read, and a door nobody enters says so
// (attachedNotRead).
var changingPermissions = []string{
	"iam.workloadIdentityPools.create",
	"iam.workloadIdentityPools.update",
	"iam.workloadIdentityPools.setIamPolicy",
	"iam.workloadIdentityPools.undelete",
	"iam.workloadIdentityPoolProviders.create",
	"iam.workloadIdentityPoolProviders.update",
	"iam.workloadIdentityPoolProviders.undelete",
	"iam.workloadIdentityPoolManagedIdentities.update",
	"iam.workforcePoolProviders.create",
	"iam.roles.update",
	"iam.roles.undelete",
	"iam.serviceAccountApiKeyBindings.create",
	"resourcemanager.projects.move",
	"resourcemanager.folders.move",
	"deploymentmanager.deployments.create",
	"deploymentmanager.deployments.update",
	"deploymentmanager.deployments.setIamPolicy",
}

// permissionOf is a permission as the lists here spell it. Google spells
// one with its service's name, iam.googleapis.com/roles.update, beside the
// short spelling, iam.roles.update, and a role may hold either; the engine
// folds every service's, Resource Manager's to the name its permissions
// have.
func permissionOf(written string) string {
	host, rest, ok := strings.Cut(written, "/")
	service, google := strings.CutSuffix(host, ".googleapis.com")
	switch {
	case !ok || !google:
		return written
	case host == gcpHostResourceManager:
		service = "resourcemanager"
	}
	return service + "." + rest
}

// anyoneMembers are the members that name no one in particular and so
// stand for anyone, each as Google spells it among an allow policy's
// members (https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy,
// read 2026-10-09). Google says there of allAuthenticatedUsers, "A special
// identifier that represents anyone who is authenticated with a Google
// account or a service account", and that it "Does not include identities
// that come from external identity providers (IdPs) through identity
// federation"; anyone can hold a Google account, so the member is placed
// with anyone all the same, and said to get in outside workload identity
// federation (googleAccountsSaid). The ring of anyone is never exact: who
// such a member lets act as the account is the engine's reading, not a
// sentence of Google's.
var anyoneMembers = []string{"allUsers", googleAccountsMember, "principalSet://goog/public:all"}

// googleAccountsMember is the member that names anyone with a Google
// account.
const googleAccountsMember = "allAuthenticatedUsers"

// The calls a bundle names, as internal/collect/gcp's collect.go writes
// them, by which the answer finds the refusals and the limits that say
// why something it rests on was not read whole.
const (
	gcpHostResourceManager   = "cloudresourcemanager.googleapis.com"
	gcpHostIAM               = "iam.googleapis.com"
	callProject              = "GET " + gcpHostResourceManager + "/v3/projects/{project}"
	callFolder               = "GET " + gcpHostResourceManager + "/v3/folders/{folder}"
	callProjectPolicy        = "POST " + gcpHostResourceManager + "/v3/projects/{project}:getIamPolicy"
	callFolderPolicy         = "POST " + gcpHostResourceManager + "/v3/folders/{folder}:getIamPolicy"
	callOrganizationPolicy   = "POST " + gcpHostResourceManager + "/v3/organizations/{organization}:getIamPolicy"
	callPools                = "GET " + gcpHostIAM + "/v1/projects/{project}/locations/global/workloadIdentityPools"
	callProviders            = "GET " + gcpHostIAM + "/v1/projects/{project}/locations/{location}/workloadIdentityPools/{pool}/providers"
	callServiceAccountPolicy = "POST " + gcpHostIAM + "/v1/projects/{project}/serviceAccounts/{account}:getIamPolicy"
	callRole                 = "GET " + gcpHostIAM + "/v1/roles/{role}"
	callProjectRole          = "GET " + gcpHostIAM + "/v1/projects/{project}/roles/{role}"
	callOrganizationRole     = "GET " + gcpHostIAM + "/v1/organizations/{organization}/roles/{role}"
	// rolesUnasked opens the line the collector writes of roles in none of
	// the forms roles.get reads, which it does not ask for.
	rolesUnasked = "the policies read bind "
)

// unboundMember is the kind of the fact stated on the grant of a member
// whose pool's providers were not read, spelt as internal/parse/terraform
// spells the same fact, so that a reporter switching on the kind treats
// one fact one way.
const unboundMember = "unbound-member"

// roleReading is what a binding's role says of whether its members can act
// as a service account: its permissions, as the bundle lists them, hold
// one of openingPermissions; they hold attachPermission and none of those;
// they hold one of changingPermissions and none of either; they hold none;
// or the bundle lists none for it.
type roleReading int

const (
	roleNotRead roleReading = iota
	roleOpens
	roleAttaches
	roleChanges
	roleCloses
)

// roleRead is a role as the bundle lists its permissions: its reading, and
// the permissions, as the bundle spells them, of changingPermissions it
// holds, and of those whose use outlives a removal of its member
// (leavesBehind).
type roleRead struct {
	reading          roleReading
	changing, leaves []string
}

// role reads a binding's role. A role whose name hides its condition
// (gcp.HidesCondition) is not read, whatever the bundle lists under it:
// Google writes it so for a binding with a condition read at version 1,
// "The condition itself is not present", and the role named is not the
// binding's own.
func (p *gcpProject) role(name string) roleReading { return p.roleOf(name).reading }

// roleCalls are the calls that read a role's permissions.
var roleCalls = []string{callRole, callProjectRole, callOrganizationRole}

// roleOf is the role as read, each read once. A role the bundle lists and
// names a refusal or a limit of the call that reads it was not read: which
// of the two holds is not known.
func (p *gcpProject) roleOf(name string) roleRead {
	if read, ok := p.rolesRead[name]; ok {
		return read
	}
	var read roleRead
	permissions, listed := p.roles[name]
	if listed && !gcp.HidesCondition(name) && len(p.refusedOf(name, roleCalls...)) == 0 && len(p.limitsAbout([]string{name}, roleCalls...)) == 0 {
		read = readRole(permissions)
	}
	if p.rolesRead == nil {
		p.rolesRead = map[string]roleRead{}
	}
	p.rolesRead[name] = read
	return read
}

func readRole(permissions []string) roleRead {
	read := roleRead{reading: roleCloses}
	opens, attaches := false, false
	for _, written := range permissions {
		permission := permissionOf(written)
		opens = opens || slices.Contains(openingPermissions, permission)
		attaches = attaches || permission == attachPermission
		if slices.Contains(changingPermissions, permission) {
			read.changing = append(read.changing, written)
		}
		if leavesBehind(permission) {
			read.leaves = append(read.leaves, written)
		}
	}
	slices.Sort(read.changing)
	slices.Sort(read.leaves)
	switch {
	case opens:
		read.reading = roleOpens
	case attaches:
		read.reading = roleAttaches
	case len(read.changing) > 0:
		read.reading = roleChanges
	}
	return read
}

// grantKind is what one grant of a service account's answer is: a member
// met with one provider of its pool; a member that names anyone; or a
// member whose pool's providers were not read, which admits everything.
type grantKind int

const (
	providerGrant grantKind = iota
	anyoneGrant
	unboundGrant
)

// doorPart is one part of a door's answer: a member of a binding that
// opens the door, or may, which is a workload identity pool's principal or
// names anyone; the policy it is in, and the kind of container that policy
// is set on, "" for none; and how the binding's role was read.
type doorPart struct {
	member    memberRead
	policy    *policyRead
	container string
	role      roleReading
}

// doorGrant is one grant of a door's answer: the part it is of, what it
// is, the grant, and the provider and the pool it is through, or for a
// member whose pool's providers were not read, the pool it names and why
// its providers were not read; and, for a member met with a provider,
// whether the parser binds it to that provider only on a reading that
// leaves undecided whether the binding applies at all
// (gcp.Provider.Undecided), and whether its pool or its provider is not
// active, or the pool's state was not read.
type doorGrant struct {
	part      int
	kind      grantKind
	grant     trust.Grant
	provider  *providerRead
	pool      string
	why       string
	undecided bool
	inactive  bool
}

// outsideMember is one member of a binding that opens the door, or may,
// that is neither a workload identity pool's principal nor anyone: its
// kind, its value where the answer names it, what it is counted by
// (outsideBy), and what it can stand for (standingOf).
type outsideMember struct {
	kind, value, by string
	standing        standing
}

// outsideMembers are the members outside federation of one kind, counted by
// one reason, that can stand for the same: how many they are, and the
// values the answer names, each once in byte order, no more than one past
// the most it names.
type outsideMembers struct {
	kind, by string
	standing standing
	count    int
	values   []string
}

// outsideTally counts the members outside federation of one policy set.
type outsideTally struct {
	order  []outsideMember
	counts map[outsideMember]int
	values map[outsideMember]map[string]bool
}

func (t *outsideTally) add(o outsideMember) {
	if t.counts == nil {
		t.counts, t.values = map[outsideMember]int{}, map[outsideMember]map[string]bool{}
	}
	of := outsideMember{kind: o.kind, by: o.by, standing: o.standing}
	if t.counts[of] == 0 {
		t.order = append(t.order, of)
		t.values[of] = map[string]bool{}
	}
	t.counts[of]++
	if o.value != "" {
		t.values[of][o.value] = true
	}
}

func (t *outsideTally) members() []outsideMembers {
	var out []outsideMembers
	for _, of := range t.order {
		values := slices.Sorted(maps.Keys(t.values[of]))
		out = append(out, outsideMembers{kind: of.kind, by: of.by, standing: of.standing, count: t.counts[of], values: slices.Clone(values[:min(len(values), maxOutsideNamed+1)])})
	}
	return out
}

// outsideOfSets are the members outside federation that sets read give a
// door, those of a kind counted by one reason together.
func outsideOfSets(reads []*setRead) []outsideMembers {
	var out []outsideMembers
	for _, read := range reads {
		for _, o := range read.outside {
			at := slices.IndexFunc(out, func(m outsideMembers) bool { return m.kind == o.kind && m.by == o.by && m.standing == o.standing })
			if at < 0 {
				out = append(out, o)
				continue
			}
			out[at].count += o.count
			out[at].values = valuesOf(out[at].values, o.values)
		}
	}
	return out
}

// valuesOf are the values of two lists, each in byte order, each value
// once, no more than one past the most the answer names.
func valuesOf(x, y []string) []string {
	both := slices.Concat(x, y)
	slices.Sort(both)
	both = slices.Compact(both)
	return both[:min(len(both), maxOutsideNamed+1)]
}

// maxOutsideNamed bounds the members outside federation one door's answer
// names by value, every one of which it counts: they are written again for
// each door a container's policy applies to.
const maxOutsideNamed = maxDoorGrants

// bindingsRead is everything one door's answer rests on, a service
// account's or a resource's (gcpresource.go): which door it is, the
// project's bundle, the target its grants are filed under, its parts and
// their grants, the members outside federation, what was not read whole,
// and whether a pool's state can narrow it.
type bindingsRead struct {
	of        door
	project   *gcpProject
	target    trust.TargetRef
	parts     []doorPart
	grants    []doorGrant
	outside   []outsideMembers
	listed    bindingsListed
	poolState bool
	// providerState and accountState are whether a provider a part is met
	// with is disabled or deleted, and whether the account is disabled.
	providerState, accountState bool
	// own is the resource's own policy, and ownFederated how many of its
	// members make it a door (federates); neither is set for a service
	// account, which is one whatever its policy holds.
	own          *policyRead
	ownFederated int
}

// read reads the door: every policy that applies to it, in the order its
// answer numbers them, the account's own first, then its project's, then
// those above, each binding by binding and member by member.
func (d GCPDoor) read() (bindingsRead, error) {
	p := d.project
	r := bindingsRead{of: serviceAccount, project: p, target: trust.TargetRef{Kind: serviceAccountWords.kind, ID: d.Email}, accountState: d.Disabled}
	reads, roles, named, err := r.collect(slices.Concat([]policySet{d.set()}, p.containerSets()), p.role)
	if err != nil {
		return bindingsRead{}, err
	}
	if err := r.bind(named); err != nil {
		return bindingsRead{}, err
	}
	r.outside = outsideOfSets(reads)
	r.listed = d.unread(roles, named)
	r.accountsNotFollowed()
	r.membersNotRead()
	return r, nil
}

// set is the service account's own allow policy as the bundle holds it:
// what getIamPolicy read, and each of Cloud Asset's results that names the
// account.
func (d GCPDoor) set() policySet {
	return policySet{direct: &d.own, searched: d.searched}
}

// partRoles are the roles of a door's parts that it is not read whole by,
// each once in the order met: those whose permissions were not read, and
// those that let a member act as the account only by attaching it to a
// resource (roleAttaches); and those that let it change who can act as it
// (roleOf's changing).
type partRoles struct {
	unread, attaching, changing []string
}

// setKey names what a container's policy gives a door: the policy, and
// whether the door is a service account, which alone reads what a role
// lets its member do.
type setKey struct {
	policy  *policyRead
	account bool
}

// setRead is what one policy set gives a door that rests on it: the parts
// it adds, how many grants they place, up to one past the most the engine
// places for one door; the roles of the parts the door is not read whole
// by, and the pools the parts name, each once in the order met; and the
// members outside federation. A policy the parser did not read is the
// error.
type setRead struct {
	parts   []doorPart
	places  int
	roles   partRoles
	named   []string
	outside []outsideMembers
	err     error
}

// readSet is what set gives a door of, by role's reading of its roles: each
// member of a binding whose role opens the door or may, that is a workload
// identity pool's principal or names anyone, is a part, and every other
// such member is counted outside federation. A container's policy is the
// same of every door it applies to, so it is read once for the service
// accounts and once for the resources.
func (p *gcpProject) readSet(set policySet, of door, role func(name string) roleReading) *setRead {
	key := setKey{policy: set.direct, account: of == serviceAccount}
	if set.container != "" {
		if read, ok := p.setsRead[key]; ok {
			return read
		}
	}
	read := &setRead{}
	if set.container != "" {
		if p.setsRead == nil {
			p.setsRead = map[setKey]*setRead{}
		}
		p.setsRead[key] = read
	}
	members, err := membersOfSet(set)
	if err != nil {
		read.err = err
		return read
	}
	met, pools := map[string]bool{}, map[string]bool{}
	var outside outsideTally
	for _, m := range members {
		reading := role(m.Role)
		if reading == roleCloses {
			continue
		}
		federated, anyone := m.Pool != "", slices.Contains(anyoneMembers, m.Text)
		if !federated && !anyone {
			outside.add(outsideOf(m.Text, outsideBy(m, of, reading)))
			continue
		}
		if !met[m.Role] {
			met[m.Role] = true
			read.roles.add(m.Role, reading, p)
		}
		part := doorPart{member: m.memberRead, policy: m.policy, container: set.container, role: reading}
		read.parts = append(read.parts, part)
		if read.places <= maxDoorGrants {
			read.places += p.placesOf(part)
		}
		if !anyone && !pools[m.Pool] {
			pools[m.Pool] = true
			read.named = append(read.named, m.Pool)
		}
	}
	read.outside = outside.members()
	return read
}

// collect reads the parts of a door from the policies of each set, in the
// order given, the door's own first, and gives what each set gives it, with
// the roles of the parts the door is not read whole by, and the pools the
// parts name, each once in the order met. A policy the parser did not read
// is no answer for the door, and nor is one whose answer would place more
// grants than the engine places for one door, of which nothing further is
// read.
func (r *bindingsRead) collect(sets []policySet, role func(name string) roleReading) (reads []*setRead, roles partRoles, named []string, err error) {
	places := 0
	for _, set := range sets {
		read := r.project.readSet(set, r.of, role)
		if read.err != nil {
			return nil, partRoles{}, nil, read.err
		}
		reads, places = append(reads, read), places+read.places
	}
	if places > maxDoorGrants {
		return nil, partRoles{}, nil, r.pastGrants()
	}
	once := func(list, more []string) []string {
		for _, s := range more {
			if !slices.Contains(list, s) {
				list = append(list, s)
			}
		}
		return list
	}
	for _, read := range reads {
		r.parts = append(r.parts, read.parts...)
		named = once(named, read.named)
		roles.unread = once(roles.unread, read.roles.unread)
		roles.attaching = once(roles.attaching, read.roles.attaching)
		roles.changing = once(roles.changing, read.roles.changing)
	}
	return reads, roles, named, nil
}

// add takes a role first met in a part, read as reading.
func (l *partRoles) add(role string, reading roleReading, p *gcpProject) {
	switch reading {
	case roleNotRead:
		l.unread = append(l.unread, role)
	case roleAttaches:
		l.attaching = append(l.attaching, role)
	}
	if (reading == roleAttaches || reading == roleChanges) && len(p.roleOf(role).changing) > 0 {
		l.changing = append(l.changing, role)
	}
}

// outsideBy is what a member outside federation is counted by: that it is
// deleted, which gives it no access whatever its role; that its binding is
// conditioned, which this engine does not evaluate, so that it may hold
// nothing; and otherwise its role. Every member of a resource's binding
// holds its role on the resource, so each is counted by a role that opens
// the door, a role whose name hides its condition among them; a service
// account's is counted by what its role lets it do, as role reads it.
func outsideBy(m setMember, of door, reading roleReading) string {
	opens := of != serviceAccount || reading == roleOpens
	switch {
	case strings.HasPrefix(m.Text, deletedMark):
		return byDeletedMember
	case opens && m.Conditioned():
		return byCondition
	case opens:
		return byOpeningRole
	case reading == roleAttaches:
		return byAttachingRole
	case reading == roleChanges:
		return byChangingRole
	}
	return byUnreadRole
}

// bind meets each part with the providers of the pools it may name, and
// reads whether the state of a pool a part names can narrow the door. A
// door whose answer would place more grants than the engine places for
// one door is the error, and no grant past the bound is bound (place).
func (r *bindingsRead) bind(named []string) error {
	for i := range r.parts {
		if err := r.placeGrantsOf(i, r.project); err != nil {
			return err
		}
	}
	for _, pool := range named {
		r.poolState = r.poolState || r.project.stateUnsure(pool)
	}
	return nil
}

// maxDoorGrants bounds the grants one door's answer places. Each grant the
// parser binds takes its whole binding's bytes, which the engine does not
// keep (unsourced), and the proof of the door's fixes binds each again and
// places the rest again for each it tries: answered alone, with one
// provider, a door of 400 grants of one binding took 0.04 s and 86 MB of
// allocations, one of 512 took 0.06 s and 121 MB, and one of 500 in a
// binding of 100,000 members more took 0.7 s and 7,576 MB. Every service
// account of a project takes the members bound above it, so a project of
// many accounts multiplies that again. Past the bound, the door is not
// answered, in words saying so, never one nobody gets in through.
const maxDoorGrants = 512

// place adds grant g to the door's answer, unless it holds the most grants
// the engine places for one door already (maxDoorGrants): the door is then
// no answer, in a sentence saying why.
func (r *bindingsRead) place(g doorGrant) error {
	if len(r.grants) == maxDoorGrants {
		return r.pastGrants()
	}
	r.grants = append(r.grants, g)
	return nil
}

// pastGrants is why a door whose answer would place more grants than the
// engine places for one is not answered.
func (r *bindingsRead) pastGrants() error {
	return bounded{fmt.Errorf("answering it would place more than %d grants, the most the engine places for one door, so who can %s is not answered", maxDoorGrants, r.of.enter())}
}

// placesOf is how many grants part places (placeGrantsOf), counted without
// binding one: past the most the engine places for one door, one more than
// that. A pool the parser binds the member to no provider of counts one,
// as its part is no answer either way.
func (p *gcpProject) placesOf(part doorPart) int {
	m := part.member.Member
	if m.Pool == "" {
		return 1
	}
	if n, ok := p.placesRead[m.Pool]; ok {
		return n
	}
	pools := p.poolsOf(m.Pool)
	places := 0
	for _, pool := range pools {
		bound := 0
		if p.providersWhole(pool) {
			for k := range pool.providers {
				if bound <= maxDoorGrants && pool.providers[k].provider.Binds(m) {
					bound++
				}
			}
		}
		if places += max(bound, 1); places > maxDoorGrants {
			break
		}
	}
	places = min(max(places, 1), maxDoorGrants+1)
	if p.placesRead == nil {
		p.placesRead = map[string]int{}
	}
	p.placesRead[m.Pool] = places
	return places
}

// setMember is one member of a resource's policy and the policy it is read
// from.
type setMember struct {
	memberRead
	policy *policyRead
}

// membersOfSet are the members of one resource's policy as the bundle
// holds it, each with the policy it is read from: those of the policy
// getIamPolicy read, binding by binding and member by member, then those of
// each of Cloud Asset's results that no policy before it writes in the
// same binding, the same member under the same role and condition. The two
// reads are of one policy, and a member written in both is one member: a
// union of the two only widens what the door rests on, and a member taken
// twice would be two ways in where the policy holds one. Each member is
// read as a pool's principal where it links a Kubernetes ServiceAccount
// to the account (gkeLinked). A policy the parser did not read is the
// error.
func membersOfSet(set policySet) ([]setMember, error) {
	// A binding's role and condition are one for all its members, so they
	// are compared once for the binding and not once for each.
	type bound struct {
		role, condition string
		conditioned     bool
	}
	type written struct {
		text    string
		binding int
	}
	var out []setMember
	seen := map[written]bool{}
	spelt, bindings := map[bound]int{}, map[*node]int{}
	bindingOf := func(m memberRead) int {
		if id, ok := bindings[m.binding]; ok {
			return id
		}
		b := bound{role: m.Role, condition: m.Condition, conditioned: m.Conditioned()}
		id, ok := spelt[b]
		if !ok {
			id = len(spelt)
			spelt[b] = id
		}
		bindings[m.binding] = id
		return id
	}
	policies := set.searched
	if set.direct != nil {
		policies = slices.Concat([]*policyRead{set.direct}, policies)
	}
	for _, policy := range policies {
		if policy.unread != nil {
			if policy.searched {
				return nil, fmt.Errorf("Cloud Asset's result at %s, for %+q, was not read: %v", policy.path, policy.resource, policy.unread)
			}
			return nil, fmt.Errorf("the allow policy of %+q was not read: %v", policy.resource, policy.unread)
		}
		for _, m := range policy.members {
			if len(set.searched) > 0 {
				binding := written{text: m.Text, binding: bindingOf(m)}
				if policy.searched && seen[binding] {
					continue
				}
				seen[binding] = true
			}
			m.Member = gkeLinked(m.Member)
			out = append(out, setMember{memberRead: m, policy: policy})
		}
	}
	return out, nil
}

// gkeLinked is m, read as a principal of its project's GKE pool where it
// links a Kubernetes ServiceAccount to the account in the form Google's
// page on Workload Identity Federation for GKE gives
// (https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity,
// last updated 2026-10-06, read 2026-10-10): "Create an IAM allow policy
// that gives the Kubernetes ServiceAccount access to impersonate the IAM
// service account", binding roles/iam.workloadIdentityUser to
// "serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]"; the same
// page names the project's pool PROJECT_ID.svc.id.goog, in
// --workload-pool=PROJECT_ID.svc.id.goog and in the principal identifier
// principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/PROJECT_ID.svc.id.goog/subject/ns/NAMESPACE/sa/KSA_NAME.
// Google's reference of an allow policy's members gives the same form,
// "serviceAccount:{projectid}.svc.id.goog[{namespace}/{kubernetes-sa}]:
// An identifier for a Kubernetes service account"
// (https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy, last
// updated 2025-05-21, read 2026-10-10). So such a member gets in through
// federation, and is read as a principal of that pool, its project spelt
// by the ID it names, that selects nothing further: where the bundle does
// not hold the pool, as for any pool a member names that it does not, the
// member is read as letting anyone in (placeGrantsOf), and never as a
// service account counted outside federation.
// A member is of the form where its text is serviceAccount:, a project
// that is not empty and holds no "/", "[" or "]", .svc.id.goog[, and
// anything up to a closing "]" at its end; any other is read as written.
func gkeLinked(m gcp.Member) gcp.Member {
	const kind, pool = "serviceAccount:", ".svc.id.goog"
	account, ok := strings.CutPrefix(m.Text, kind)
	if !ok || !strings.HasSuffix(account, "]") {
		return m
	}
	name, _, _ := strings.Cut(account, "[")
	project, ok := strings.CutSuffix(name, pool)
	if !ok || project == "" || strings.ContainsAny(project, "/[]") {
		return m
	}
	m.Pool = "projects/" + project + "/locations/global/workloadIdentityPools/" + name
	return m
}

// placeGrantsOf places the grants of part i: one that admits everything
// for a member that names anyone; and for a pool's principal, the member
// met with each provider of each pool of the bundle it may name, or one
// that admits everything where a pool's providers were not read whole, or
// the pool lists none, or the bundle holds no pool it may name. A member
// the engine places in a pool whose providers the parser binds it to none
// of is an error: the two readings disagree, and neither is quoted.
func (r *bindingsRead) placeGrantsOf(i int, p *gcpProject) error {
	part := r.parts[i]
	m := part.member
	if m.Pool == "" {
		return r.place(doorGrant{part: i, kind: anyoneGrant, grant: r.everything(part, nil)})
	}
	pools := p.poolsOf(m.Pool)
	unbound := func(pool, why string) error {
		reason := "the member " + m.said() + " names the pool " + m.Pool + ", " + why + "; what the pool admits is not stated and the grant is read as admitting everything"
		return r.place(doorGrant{part: i, kind: unboundGrant, grant: r.everything(part, &reason), pool: pool, why: why})
	}
	for _, pool := range pools {
		var err error
		switch {
		case !p.providersWhole(pool):
			err = unbound(pool.name, "whose providers were not read whole")
		case len(pool.providers) == 0:
			err = unbound(pool.name, "which lists no provider")
		default:
			bound := 0
			for k := range pool.providers {
				g, ok := pool.providers[k].provider.Bind(m.Member, r.target)
				if !ok {
					continue
				}
				bound++
				provider := &pool.providers[k]
				undecided, inactive := provider.provider.Undecided(m.Member), provider.inactive()
				r.providerState = r.providerState || inactive
				if err := r.place(doorGrant{part: i, kind: providerGrant, grant: r.withRole(part, unsourced(g), true), provider: provider, pool: pool.name, undecided: undecided, inactive: inactive || pool.unsure()}); err != nil {
					return err
				}
			}
			if bound == 0 {
				err = fmt.Errorf("the member %s, at %s, names the pool %s, and the parser binds it to none of that pool's providers", strconv.QuoteToASCII(m.said()), m.path, strconv.QuoteToASCII(pool.name))
			}
		}
		if err != nil {
			return err
		}
	}
	if len(pools) == 0 {
		return unbound(m.Pool, "which this bundle does not hold")
	}
	return nil
}

// unsourced is a grant the parser bound without the bytes it stands on,
// which hold its whole binding: a door's answer quotes the bundle instead,
// and a binding of many members would be held once for each of its grants.
func unsourced(g trust.Grant) trust.Grant {
	g.Source = nil
	return g
}

// everything is the grant of a member the engine reads as admitting
// everything: one that names anyone, exactly, or one whose pool's
// providers were not read, as reason says, upper bound. Its bytes are the
// member's in the bundle.
func (r *bindingsRead) everything(part doorPart, reason *string) trust.Grant {
	m := part.member
	g := trust.Grant{Target: r.target, Admits: eval.Everything(), Effect: trust.Allow, Source: r.project.raw[m.at.start:m.at.end]}
	if reason != nil {
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Reason: *reason, Source: m.path})
		g.Anomalies = []trust.Anomaly{{Kind: unboundMember, Construct: m.said(), Message: *reason, Source: m.path}}
	}
	// A member Bind does not bind states its binding's condition in the
	// parser's words (gcp.Member.UnevaluatedCondition), as Bind states them
	// on the grant of a member it bound, here at the path where the bundle
	// writes the condition, so that every grant of the binding says it.
	if condition, ok := m.UnevaluatedCondition(); ok {
		condition.Source = bindingPath(m.path) + ".condition"
		g.Anomalies = append(g.Anomalies, condition)
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Reason: condition.Message, Source: condition.Source})
	}
	return r.withRole(part, g, false)
}

// withRole is a grant of a part whose role was not read, read as one that
// opens the door, with the doubt stated on its set. A role whose name hides
// its condition is read as holding unconditionally on either door, in the
// parser's words (gcp.Member.HiddenCondition): Bind states them on the
// grant of a member it bound, and they are stated here on the grant of one
// it did not, a member that names anyone or whose pool's providers were not
// read, so that each grant says it once. For a service account, a role
// whose permissions were not read, that one among them, is read as letting
// the member act as it, and so is a role that lets the member act as it
// only by attaching it to a resource, in Google's words (attachPermission);
// a resource's door every role opens.
func (r *bindingsRead) withRole(part doorPart, g trust.Grant, bound bool) trust.Grant {
	m := part.member
	if part.role == roleAttaches {
		reason := "the binding's role " + m.Role + " holds " + attachPermission + " and no permission that lets the member act as this service account itself; Google says " +
			`"To create a resource and attach a service account, you need permissions to create that resource and permission to attach the service account to resources", and that a job on the resource "runs as the service account that is attached to the resource"` +
			"; what the member can create was not read, so it is read as letting the member act as this service account"
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Reason: reason, Source: rolePath(m.path)})
	}
	if part.role == roleAttaches || part.role == roleChanges {
		if changing := r.project.roleOf(m.Role).changing; len(changing) > 0 {
			reason := "the binding's role " + m.Role + " holds " + prose(changing) + " and no permission that lets the member act as this service account itself; a member that holds one may make itself able to, and what the member does with it was not read, so it is read as letting the member act as this service account"
			g.Admits = g.Admits.WithCaveat(eval.Caveat{Reason: reason, Source: rolePath(m.path)})
		}
		return g
	}
	if part.role != roleNotRead {
		return g
	}
	if hidden, ok := m.HiddenCondition(); ok && !bound {
		hidden.Source = rolePath(m.path)
		g.Anomalies = append(g.Anomalies, hidden)
		g.Admits = g.Admits.WithCaveat(eval.Caveat{Claim: hidden.Claim, Reason: hidden.Message, Source: hidden.Source})
	}
	if r.of != serviceAccount {
		return g
	}
	reason := "the binding's role " + m.Role + " is not among the roles whose permissions this bundle holds, so whether it lets the member act as this service account is not known; it is read as letting it"
	if gcp.HidesCondition(m.Role) {
		reason = "the binding's role is written " + m.Role + ", the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the role's permissions were not read; it is read as letting the member act as this service account"
	}
	g.Admits = g.Admits.WithCaveat(eval.Caveat{Reason: reason, Source: rolePath(m.path)})
	return g
}

// rolePath is where the bundle writes the role of the binding a member is
// in.
func rolePath(member string) string { return bindingPath(member) + ".role" }

// bindingPath is where the bundle writes the binding a member is in: the
// member's path, ...bindings[i].members[j], without the member.
func bindingPath(member string) string {
	binding, _, _ := strings.Cut(member, ".members[")
	return binding
}

// poolKey is what the pools of a bundle are looked up by: the segments of
// a name, "" for one a member may spell any way, or, where the project's
// own spellings are not all known, its location and pool beside whether its
// project is spelt by number.
type poolKey struct {
	poolSegments
	spelling int
}

// The spellings of a project a poolKey can stand for in place of it.
const (
	spelledAsIs = iota
	spelledByNumber
	spelledByID
)

// spelling is how a project is spelt, by its number or its ID.
func spelling(project string) int {
	if digits(project) {
		return spelledByNumber
	}
	return spelledByID
}

// poolsOf are the pools of the bundle the pool a member names may be. The
// member's pool is compared segment by segment, as internal/parse/gcp
// compares it with a provider's, a segment holding a percent escape
// matching any, since whether Google decodes one is not documented; and
// the project, which the member may spell by ID and the pool by number,
// is the bundle's own when both spell it as the bundle's project is spelt,
// and is read as the same where projects.get was refused and only one of
// its spellings is known. Each name is looked up once, in the order the
// bundle lists the pools; more than the engine places grants for one door
// are not given, as each would place one.
func (p *gcpProject) poolsOf(name string) []*poolRead {
	if read, ok := p.poolsRead[name]; ok {
		return read
	}
	var out []*poolRead
	if member, ok := poolNameOf(name); ok {
		for _, i := range p.poolsAt(member) {
			out = append(out, &p.pools[i])
		}
	}
	if p.poolsRead == nil {
		p.poolsRead = map[string][]*poolRead{}
	}
	p.poolsRead[name] = out
	return out
}

// poolsAt are the places of the pools a name's segments may be, in order.
func (p *gcpProject) poolsAt(member poolSegments) []int {
	// any are the segments the member holds a percent escape in.
	any := 0
	for at, segment := range []string{member.project, member.location, member.pool} {
		if strings.Contains(segment, "%") {
			any |= 1 << at
		}
	}
	// keys are what a name is found by: its segments, but for those of any;
	// and where the project's spellings are not all known, its location and
	// pool beside how its project is spelt.
	keys := func(name poolSegments) []poolKey {
		out := []poolKey{{poolSegments: name}}
		if p.project.Status == listRead && (name.project == p.project.ID || name.project == p.project.Number) {
			out[0].project = p.project.ID
		}
		if any&2 != 0 {
			out[0].location = ""
		}
		if any&4 != 0 {
			out[0].pool = ""
		}
		switch {
		case any&1 != 0:
			out[0].project = ""
		case p.project.Status != listRead:
			other := out[0]
			other.project, other.spelling = "", spelling(name.project)
			out = append(out, other)
		}
		return out
	}
	if p.poolsBy[any] == nil {
		p.poolsBy[any] = map[poolKey][]int{}
		for i := range p.pools {
			name, _ := poolNameOf(p.pools[i].name)
			for _, key := range keys(name) {
				p.poolsBy[any][key] = append(p.poolsBy[any][key], i)
			}
		}
	}
	var out []int
	for _, key := range keys(member) {
		// A project spelt one way may be one spelt the other.
		switch key.spelling {
		case spelledByNumber:
			key.spelling = spelledByID
		case spelledByID:
			key.spelling = spelledByNumber
		}
		held := p.poolsBy[any][key]
		out = append(out, held[:min(len(held), maxDoorGrants+1)]...)
	}
	slices.Sort(out)
	return out[:min(len(out), maxDoorGrants+1)]
}

// providersWhole is whether a pool's providers were read whole: the list
// read in full, every provider of it read by the parser, and no refusal or
// limit of the bundle naming it, since every limit line makes what it
// names partial.
func (p *gcpProject) providersWhole(pool *poolRead) bool {
	if whole, ok := p.wholeRead[pool]; ok {
		return whole
	}
	if p.wholeRead == nil {
		p.wholeRead = map[*poolRead]bool{}
	}
	whole := pool.status == listRead && pool.unread == nil && len(p.refusedOf(pool.name, callProviders)) == 0 && len(p.limitsOf(callProviders+" for "+pool.name)) == 0
	p.wholeRead[pool] = whole
	return whole
}

// stateUnsure is whether the state of the pool a member names can narrow
// who gets in: the bundle holds no pool it may be, or one it may be is not
// written active, or is disabled.
func (p *gcpProject) stateUnsure(name string) bool {
	pools := p.poolsOf(name)
	if len(pools) == 0 {
		return true
	}
	return slices.ContainsFunc(pools, (*poolRead).unsure)
}

// activeState is the state Google gives a pool or a provider in use.
const activeState = "ACTIVE"

// unsure is whether a pool's state may keep a member out: it is not
// written active, or is disabled.
func (pool *poolRead) unsure() bool {
	return pool.state == nil || *pool.state != activeState || pool.disabled != nil && *pool.disabled
}

// inactive is whether a provider is written disabled, or in a state that
// is not the active one.
func (p *providerRead) inactive() bool {
	return p.provider.Disabled || p.provider.State != "" && p.provider.State != activeState
}

// refusalKey is what a refusal, or a limit, is found by: the call, and what
// it was about, each in ASCII lower case, so that a bundle that spells
// either in another case is not read as holding none.
type refusalKey struct{ call, on string }

// refusedOf are the bundle's refusals of any of calls made about on, ""
// for the project's own reads, in the bundle's order.
func (p *gcpProject) refusedOf(on string, calls ...string) []GCPRefusal {
	return p.refusedAbout([]string{on}, calls...)
}

// refusedAbout are the bundle's refusals of any of calls made about a
// thing, each way to spell which is in ons, in the bundle's order.
func (p *gcpProject) refusedAbout(ons []string, calls ...string) []GCPRefusal {
	if p.refusedAt == nil {
		p.refusedAt = map[refusalKey][]int{}
		for i, r := range p.refused {
			key := refusalKey{foldASCII(r.Call), foldASCII(r.On)}
			p.refusedAt[key] = append(p.refusedAt[key], i)
		}
	}
	var out []GCPRefusal
	for _, i := range placesAt(p.refusedAt, ons, calls) {
		out = append(out, p.refused[i])
	}
	return out
}

// limitsAbout are the bundle's limit lines of any of calls about a thing,
// each way to spell which is in ons, in the bundle's order: a line that
// opens on the call, and on the thing after it, "<call> for <thing> ...",
// where it names one.
func (p *gcpProject) limitsAbout(ons []string, calls ...string) []string {
	if p.limitsAt == nil {
		p.limitsAt = map[refusalKey][]int{}
		for i, line := range p.limits {
			method, rest, _ := strings.Cut(line, " ")
			target, rest, _ := strings.Cut(rest, " ")
			key := refusalKey{call: foldASCII(method + " " + target)}
			if about, ok := strings.CutPrefix(rest, "for "); ok {
				on, _, _ := strings.Cut(about, " ")
				key.on = foldASCII(on)
			}
			p.limitsAt[key] = append(p.limitsAt[key], i)
		}
	}
	var out []string
	for _, i := range placesAt(p.limitsAt, append([]string{""}, ons...), calls) {
		out = append(out, p.limits[i])
	}
	return out
}

// placesAt are the places at holds of any of calls about any of ons, each
// once, in order.
func placesAt(at map[refusalKey][]int, ons, calls []string) []int {
	var out []int
	for _, call := range calls {
		for _, on := range ons {
			out = append(out, at[refusalKey{foldASCII(call), foldASCII(on)}]...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// readFully is whether the bundle says the policy on is of was read, and
// names no refusal and no limit of the call that reads it: one that names
// either beside says both, and which holds is not known.
func (p *gcpProject) readFully(status string, ons []string, calls ...string) bool {
	return status == listRead && len(p.refusedAbout(ons, calls...)) == 0 && len(p.limitsAbout(ons, calls...)) == 0
}

// notWhollyRead is the clause of a policy that was not read, or not whole:
// what the bundle names it in, its refusals and its limits.
func (p *gcpProject) notWhollyRead(lead, status string, ons []string, calls ...string) []Span {
	if status == listRead {
		lead += " whole"
	}
	return gcpWhy(lead, p.refusedAbout(ons, calls...), p.limitsAbout(ons, calls...))
}

// readOf is how a policy of the project, a folder or the organisation is
// read: the calls that may read it, and each way a refusal may spell what
// it is of.
func (p *gcpProject) readOf(policy *policyRead) (ons, calls []string) {
	if policy == &p.policy {
		return []string{"", policy.resource, containerProject + "s/" + p.project.Number}, []string{callProjectPolicy}
	}
	return []string{policy.resource}, []string{callFolderPolicy, callOrganizationPolicy}
}

// foldedLimit is a limit line in ASCII lower case, and where it is.
type foldedLimit struct {
	line string
	at   int
}

// limitsOf are the bundle's limit lines that open on lead followed by a
// space, in any ASCII case, in the bundle's order: the collector opens a line about a call
// with the call and what it was about.
func (p *gcpProject) limitsOf(lead string) []string {
	if p.limitsSorted == nil {
		p.limitsSorted = make([]foldedLimit, len(p.limits))
		for i, line := range p.limits {
			p.limitsSorted[i] = foldedLimit{foldASCII(line), i}
		}
		slices.SortFunc(p.limitsSorted, func(a, b foldedLimit) int { return strings.Compare(a.line, b.line) })
	}
	opening := foldASCII(lead) + " "
	first, _ := slices.BinarySearchFunc(p.limitsSorted, opening, func(l foldedLimit, opening string) int { return strings.Compare(l.line, opening) })
	var at []int
	for _, l := range p.limitsSorted[first:] {
		if !strings.HasPrefix(l.line, opening) {
			break
		}
		at = append(at, l.at)
	}
	slices.Sort(at)
	var out []string
	for _, i := range at {
		out = append(out, p.limits[i])
	}
	return out
}

// unread is what the door rests on and was not read whole, each with why,
// in the order its answer names them: the account's own policy; the
// project, what stands above it, and the policy of each; the roles of the
// bindings that name a pool's principal or anyone, whose permissions were
// not read; the project's list of pools; and the providers of each pool a
// member names. Every limit line about any of them makes it partial,
// whatever its status says.
func (d GCPDoor) unread(roles partRoles, pools []string) bindingsListed {
	p := d.project
	var l bindingsListed
	if ons := []string{d.UniqueID, d.Email, d.Name}; !p.readFully(d.own.status, ons, callServiceAccountPolicy) {
		l.add(p.notWhollyRead("its own allow policy was not read", d.own.status, ons, callServiceAccountPolicy))
	}
	p.aboveProjectUnread(&l)
	p.policiesUnread(&l, p.containerPolicies())
	p.rolesUnread(&l, roles.unread, serviceAccount)
	rolesAttaching(&l, roles.attaching)
	p.rolesChanging(&l, roles.changing)
	p.poolsUnread(&l, pools)
	return l
}

// containerPolicies are the policies getIamPolicy read of the project and
// of each folder and the organisation above it, in the order a door's
// answer numbers them.
func (p *gcpProject) containerPolicies() []*policyRead {
	out := []*policyRead{&p.policy}
	for i := range p.above {
		out = append(out, &p.above[i])
	}
	return out
}

// aboveProjectUnread says, where it was not read whole, what stands above
// the project: nothing above it, where Resource Manager did not answer for
// the project, or not every folder up to the organisation. The list is
// read whole only where the parents the bundle names, from the project's
// up, are each one it holds and end where nothing stands above them
// (chainAbove): a list said read that does not hold its project's parent,
// which a bundle written by hand can say, leaves out a policy that applies.
func (p *gcpProject) aboveProjectUnread(l *bindingsListed) {
	_, chained := p.chainAbove(p.project.Parent)
	switch {
	case p.project.Status != listRead:
		l.add(gcpWhy("Resource Manager did not answer for the project, so what stands above it was not read", p.refusedOf("", callProject), nil))
	case p.ancestry != listRead || len(p.limitsOf(callFolder)) > 0 || p.project.Parent != "" && !chained:
		var refused []GCPRefusal
		for _, a := range p.above {
			refused = append(refused, p.refusedOf(a.resource, callFolder)...)
		}
		l.add(gcpWhy("not everything above the project was read", refused, p.limitsOf(callFolder)))
		p.chainPastBound(l, p.project.Parent, "the project")
	}
}

// policiesUnread says each of the policies of the project, a folder or the
// organisation that getIamPolicy did not read whole, with Google's refusal.
func (p *gcpProject) policiesUnread(l *bindingsListed, policies []*policyRead) {
	for _, policy := range policies {
		if ons, calls := p.readOf(policy); !p.readFully(policy.status, ons, calls...) {
			l.add(p.notWhollyRead("the allow policy of "+policy.resource+" was not read", policy.status, ons, calls...))
		}
	}
}

// rolesUnread says each role of a part that was not read: for a service
// account, one whose permissions the bundle does not hold, or whose name
// hides a condition; for a resource, one whose name hides a condition.
func (p *gcpProject) rolesUnread(l *bindingsListed, roles []string, d door) {
	slices.Sort(roles)
	for _, role := range roles {
		limits := p.limitsAbout([]string{role}, roleCalls...)
		if _, asked := roleCall(role); !asked {
			limits = p.limitsOf(strings.TrimSuffix(rolesUnasked, " "))
		}
		lead := "the permissions of the role " + role + " were not read"
		switch {
		case d != serviceAccount:
			lead = "the role " + role + " is the name Google gives a role whose binding has a condition that a version 1 read leaves out, so the condition was not read"
			limits = nil
		case gcp.HidesCondition(role):
			lead = "the role " + role + " is the name Google gives a role whose binding has a condition that a version 1 read leaves out, so neither the condition nor the role's permissions were read"
		}
		l.add(gcpWhy(lead, p.refusedOf(role, roleCalls...), limits))
	}
}

// rolesAttaching says each role of a part that lets a member act as the
// service account only by attaching it to a resource (roleAttaches): what
// a member can create, which Google says attaching takes beside the role,
// is not read.
func rolesAttaching(l *bindingsListed, roles []string) {
	slices.Sort(roles)
	for _, role := range roles {
		l.add(spans(Span{Text: "the role " + role + " holds " + attachPermission + ", which lets a member attach this service account to a resource it creates, and what a member it binds can create was not read"}))
	}
}

// rolesChanging says each role of a part that lets a member change who can
// act as the service account (changingPermissions), with the permissions
// it holds.
func (p *gcpProject) rolesChanging(l *bindingsListed, roles []string) {
	slices.Sort(roles)
	for _, role := range roles {
		changing := p.roleOf(role).changing
		them := "it"
		if len(changing) > 1 {
			them = "them"
		}
		l.add(spans(Span{Text: "the role " + role + " holds " + prose(changing) + ", by which a member may make itself able to act as this service account, and what a member it binds does with " + them + " was not read"}))
	}
}

// poolsUnread says, where it was not read whole, the project's list of
// pools, and the providers of each pool a part names.
func (p *gcpProject) poolsUnread(l *bindingsListed, pools []string) {
	if p.poolList != listRead || len(p.refusedOf("", callPools)) > 0 || len(p.limitsOf(callPools)) > 0 {
		l.add(gcpWhy("the project's list of workload identity pools was not read whole", p.refusedOf("", callPools), p.limitsOf(callPools)))
	}
	slices.Sort(pools)
	for _, name := range pools {
		held := p.poolsOf(name)
		if len(held) == 0 {
			l.add(spans(Span{Text: "the providers of the pool "}, Span{Text: name, Mark: "code"}, Span{Text: ", which a member names and this bundle does not hold, were not read"}))
			continue
		}
		for _, pool := range held {
			if p.providersWhole(pool) {
				continue
			}
			lead := "the providers of the pool " + pool.name + " were not read whole"
			why := gcpWhy(lead, p.refusedOf(pool.name, callProviders), p.limitsOf(callProviders+" for "+pool.name))
			if pool.unread != nil {
				why = append(why, Span{Text: ", and " + pool.unread.Error()})
			}
			l.add(why)
		}
	}
}

// roleCall is the call the collector reads a role's permissions with, and
// whether the role is in one of the forms it reads: roles/<role>,
// projects/<project>/roles/<role> and organizations/<number>/roles/<role>.
func roleCall(role string) (string, bool) {
	parts := strings.Split(role, "/")
	switch {
	case len(parts) == 2 && parts[0] == "roles" && parts[1] != "":
		return callRole, true
	case len(parts) == 4 && parts[0] == "projects" && parts[2] == "roles" && parts[1] != "" && parts[3] != "":
		return callProjectRole, true
	case len(parts) == 4 && parts[0] == "organizations" && parts[2] == "roles" && digits(parts[1]) && parts[3] != "":
		return callOrganizationRole, true
	}
	return "", false
}

// gcpWhy is what was not read, then the refusals and limits the bundle
// names it in, each in Google's or the collector's words, or that the
// bundle names none. A refusal Google answered carries a why only where
// the collector knows more than Google's status says, as for a deleted
// pool's providers, and the why follows Google's words, quoted, as the
// collector prints it.
func gcpWhy(lead string, refused []GCPRefusal, limits []string) []Span {
	if len(refused) == 0 && len(limits) == 0 {
		return spans(Span{Text: lead + ", and the bundle does not say why"})
	}
	s := spans(Span{Text: lead + ", as "})
	reasons := 0
	add := func(reason ...Span) {
		if reasons > 0 {
			s = append(s, Span{Text: ", and "})
		}
		s = append(s, reason...)
		reasons++
	}
	for _, r := range refused {
		if r.Status == "" {
			add(Span{Text: "the collector did not read "}, Span{Text: r.Call, Mark: "code"}, Span{Text: ": " + quote(r.Why)})
			continue
		}
		add(Span{Text: "Google refused "}, Span{Text: r.Call, Mark: "code"}, Span{Text: " with "}, Span{Text: r.Said(), Mark: "code"})
		if r.Why != "" {
			s = append(s, Span{Text: "; " + quote(r.Why)})
		}
	}
	for _, limit := range limits {
		add(Span{Text: "the collector says " + quote(limit)})
	}
	return s
}

// Said is what Google answered of a refusal: its code and status, then its
// reason, service and permission, each where Google gave one.
func (r GCPRefusal) Said() string {
	said := []string{strconv.Itoa(r.Code) + " " + r.Status}
	for _, part := range []string{r.Reason, r.Service, r.Permission} {
		if part != "" {
			said = append(said, part)
		}
	}
	return strings.Join(said, ", ")
}

// bindingsListed is what was not read whole of what a door's answer rests
// on, a clause each.
type bindingsListed struct {
	clauses [][]Span
}

func (l *bindingsListed) add(clause []Span) { l.clauses = append(l.clauses, clause) }

func (l *bindingsListed) incomplete() bool { return len(l.clauses) > 0 }

// notKnownWords is the headline of a door not read whole of which the
// answer can say nothing further.
func (l *bindingsListed) notKnownWords(d door) []Span {
	s := spans(Span{Text: "Who can " + d.enter() + " is not known", Mark: "unknown"}, Span{Text: ": "})
	return append(append(s, l.unreadWords()...), Span{Text: "."})
}

func (l *bindingsListed) unreadWords() []Span {
	var s []Span
	for i, clause := range l.clauses {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		s = append(s, clause...)
	}
	return s
}

// noneWords is the headline of a service account read whole on which no
// binding that lets a member act as it names a pool's principal or
// anyone; and of a resource once the one member that made it a door is
// removed, every role on which opens it. A resource read is never such a
// door: it is one only where its own policy binds a pool's principal or
// anyone (bindsFederation), and each such member is a part.
func (l *bindingsListed) noneWords(d door) []Span {
	nobody := Span{Text: "Nobody", Mark: "exact"}
	if d != serviceAccount {
		return spans(nobody, Span{Text: " can " + d.enter() + ": no binding read names a workload identity pool's principal or anyone."})
	}
	return spans(nobody, Span{Text: " can " + d.enter() + ": no binding read whose role lets a member act as it names a workload identity pool's principal or anyone. " + attachedNotRead})
}

// attachedNotRead ends the headline of a door nobody enters by a binding.
// Google says of an application on a resource that "it uses the service
// account attached to the resource as its identity"
// (https://docs.cloud.google.com/iam/docs/attach-service-accounts, read
// 2026-11-25), so who can run one there acts as the account with no
// permission on it, and the answer reads neither which resources those are
// nor who can.
const attachedNotRead = "Who can run code on a resource this service account is attached to, which acts as it, was not read."

// The kinds of member counted outside federation, each as Google spells
// the text before a member's value, longest first where one opens
// another.
var outsideKinds = []string{
	"deleted:serviceAccount:", "deleted:user:", "deleted:group:",
	"serviceAccount:", "user:", "group:", "domain:", "projectOwner:", "projectEditor:", "projectViewer:",
	"principalSet://", "principal://",
}

// unreadKinds are the kinds of member not read (standsUnread) whose kind
// alone the answer names, each as the collector's strip keeps it, longest
// first where one opens another. Every other is said to be of a kind the
// engine does not read.
var unreadKinds = []string{"deleted:principal://", "deleted:principalSet://", "principal://goog/subject/", "principalSet://goog/group/"}

// standing is what a member outside federation can stand for, as far as
// the engine reads it. The zero value is a member not read, so that a kind
// no list here holds, one Google adds later among them, is never taken for
// one that lets no workload in.
type standing int

const (
	standsUnread standing = iota
	standsForNone
	standsForAnAccount
)

// deletedMark opens the members of a deleted principal.
const deletedMark = "deleted:"

// noneKinds are the kinds of member that stand for no workload, the closed
// list beside which every kind is not read. A Google account is a person,
// and a deleted Google account, group or service account has no access
// (Policy's reference of members,
// https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy, read
// 2026-10-09, names each kind); a workforce identity pool's principals are
// an organisation's people, as the collector's strip reads them
// (googlePersonKinds). A deleted pool's principal is not of them: the
// collector keeps of it no more than deleted:principal:// or
// deleted:principalSet://, and whose pool it was of, a workforce's or a
// workload's, is not known.
var noneKinds = []string{
	"user:", "deleted:user:", "deleted:group:", "deleted:serviceAccount:",
	"principal://iam.googleapis.com/locations/global/workforcePools/",
	"principalSet://iam.googleapis.com/locations/global/workforcePools/",
}

// accountKinds are the kinds of member outside federation that can stand
// for a service account, as Google spells them, besides Resource Manager's
// set of a container's service accounts (standsForAccount). A service
// account is one. Google's page on principals
// (https://docs.cloud.google.com/iam/docs/principals-overview, last updated
// 2026-10-07, read 2026-10-10) says a Google group is a "Principal set that
// can contain" service accounts, and of a domain, "The group can contain
// both human users and service accounts". A role granted to projectOwner:,
// projectEditor: or projectViewer: "is, in effect, also granted to all
// principals of the specified basic role for the specified project ID"
// (https://docs.cloud.google.com/storage/docs/access-control/iam, last
// updated 2026-10-07, read 2026-10-10), and a service account can hold a
// basic role: "Service accounts can be made owners of a project directly
// without any restrictions"
// (https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/setIamPolicy,
// last updated 2025-06-11, read 2026-10-10). A deleted principal is none of
// these kinds.
var accountKinds = []string{"serviceAccount:", "group:", "domain:", "projectOwner:", "projectEditor:", "projectViewer:"}

// standingOf is what a member outside federation can stand for: a service
// account, where it is of one of accountKinds, or Resource Manager's set
// of "All service accounts in a project, folder, or organization"
// (https://docs.cloud.google.com/iam/docs/principal-identifiers,
// last updated 2026-10-07, read 2026-10-10); none, where it is of one of
// noneKinds, or that set's ServiceAgent, of Google-managed service
// accounts, of which Google's page on principals says allow policies do
// not support it; and otherwise a member not read. A member the collector
// wrote whole as (removed) is not read: it writes one in place of
// projectOwner: and its two fellows, which can stand for a service
// account, and of every kind it does not know.
func standingOf(member string) standing {
	of := func(kinds []string) bool {
		return slices.ContainsFunc(kinds, func(kind string) bool { return strings.HasPrefix(member, kind) })
	}
	switch {
	case of(accountKinds), googleResourceManagerSet(member) && strings.HasSuffix(member, "/type/ServiceAccount"):
		return standsForAnAccount
	case of(noneKinds), googleResourceManagerSet(member):
		return standsForNone
	}
	return standsUnread
}

// membersNotRead says, where a member is of a kind not read, that the door
// is not read whole, once for each kind it names, in byte order, with how
// many members it holds; then how many the bundle writes (removed). Such a
// member is counted nowhere else: whether it gets in outside federation
// or through it is what is not known.
func (r *bindingsRead) membersNotRead() {
	const other = ""
	held := map[string]int{}
	for _, o := range r.outside {
		if o.standing == standsUnread {
			held[o.kind] += o.count
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(held)) {
		n := held[kind]
		lead, are, names, them := "a member ", "is", "names", "it"
		if n > 1 {
			lead, are, names, them = strconv.Itoa(n)+" members ", "are", "name", "them"
		}
		switch kind {
		case googleRemoved:
		case other:
			r.listed.add(spans(Span{Text: lead + are + " of a kind the engine does not read, and who gets in through " + them + " is not known"}))
		default:
			r.listed.add(spans(Span{Text: lead + "of the kind "}, Span{Text: kind, Mark: "code"}, Span{Text: " " + names + " no workload identity pool as the engine reads one, and who gets in through " + them + " is not known"}))
		}
	}
	if n := held[googleRemoved]; n > 0 {
		lead, stood := "a member ", "it"
		if n > 1 {
			lead, stood = strconv.Itoa(n)+" members ", "they"
		}
		r.listed.add(spans(Span{Text: lead + "the bundle writes "}, Span{Text: googleRemoved, Mark: "code"}, Span{Text: ", of which neither the kind nor the value was kept, so what " + stood + " stood for is not known"}))
	}
}

// accountsNotFollowed says, where a member counted outside federation can
// stand for a service account, that the door is not read whole: a
// workload identity pool's principal may act as that account through a
// door of its own, and so act here, and who can act as it is not followed.
// It names each kind of such member once, in byte order.
func (r *bindingsRead) accountsNotFollowed() {
	var kinds []string
	for _, o := range r.outside {
		if o.standing == standsForAnAccount && !slices.Contains(kinds, o.kind) {
			kinds = append(kinds, o.kind)
		}
	}
	if len(kinds) == 0 {
		return
	}
	slices.Sort(kinds)
	s := spans(Span{Text: "a member counted outside federation, of the kind "})
	for i, kind := range kinds {
		switch {
		case i > 0 && i == len(kinds)-1:
			s = append(s, Span{Text: " or "})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, Span{Text: kind, Mark: "code"})
	}
	r.listed.add(append(s, Span{Text: ", can stand for a service account, and who can act as one through workload identity federation is not followed"}))
}

// outsideOf is one member outside federation: what it can stand for; its
// kind; and its value where it is of a kind the answer names by value, a
// service account or a domain, which the collector's strip keeps whole
// because neither names a person; every other member is counted and never
// said. The value is written through that strip all the same, so that the
// rule the answer says a member by is the one the collector keeps it by.
// A member not read has the kind the answer names it by, "" for none: one
// the bundle writes (removed) whole is of that kind, and a kind it names
// is one the strip keeps.
func outsideOf(member, by string) outsideMember {
	o := outsideMember{by: by, standing: standingOf(member)}
	if o.standing == standsUnread {
		switch {
		case member == googleRemoved:
			o.kind = member
		case googleTrustDomainPrincipal(member):
			o.kind = "principal://"
		default:
			o.kind = kindIn(unreadKinds, member)
		}
		return o
	}
	o.kind = kindIn(outsideKinds, member)
	if (o.kind == "serviceAccount:" || o.kind == "domain:") && googleNamesNoOne(member) {
		o.value = withoutGooglePeople(member)
	}
	return o
}

// kindIn is the first of kinds a member opens with, "" for none.
func kindIn(kinds []string, member string) string {
	if at := slices.IndexFunc(kinds, func(kind string) bool { return strings.HasPrefix(member, kind) }); at >= 0 {
		return kinds[at]
	}
	return ""
}

// ---- the answer ----

// Answer is the service account's answer with the owners declared, one a
// line: who can act as it through workload identity federation, from the
// bindings that let a member act as it, each member met with its pool's
// providers; and, for a door not read whole, what was not and why, in the
// bundle's own refusals and limits. A policy the parser does not read, or
// a member the two readings place apart, is a sentence in Error.
func (d GCPDoor) Answer(owners []byte) GCPAnswer {
	r, err := d.read()
	return bindingsAnswer(serviceAccount, r, err, owners)
}

// bindingsAnswer is the answer of the door of, read as r, with the owners
// declared, one a line, or err, why it was not read, as a sentence in
// Error: the grants, each placed, with its ways in and how to shut each
// out; the rings; the bounds, a pool's state among them where it can
// narrow the door; and the members outside federation.
func bindingsAnswer(of door, r bindingsRead, err error, owners []byte) GCPAnswer {
	out := GCPAnswer{Answer: Answer{V: gcpVersion, Grants: []Grant{}}, Dialect: gcpDialect, of: of}
	if err != nil {
		out.Error, out.beyondABound = err.Error(), beyondABound(err)
		return out
	}
	declared := ring.ReadDeclarations(string(owners))
	if declared.Overrun != nil {
		out.Error, out.beyondABound = overrunWords(*declared.Overrun), true
		return out
	}
	a := &out.Answer
	a.Document = r.document()
	grants := make([]trust.Grant, len(r.grants))
	for k, g := range r.grants {
		grants[k] = g.grant
	}
	placed := placeParts(grants, numbered(len(grants)), declared.Owners, nil)
	r.unsettle(placed, numbered(len(grants)))
	for k := range r.grants {
		grant, err := r.grant(k, placed[k].placement)
		if err != nil {
			return GCPAnswer{Answer: Answer{V: gcpVersion, Error: fmt.Sprintf("grant %d: %v", k+1, err), Grants: []Grant{}}, Dialect: gcpDialect, of: of}
		}
		grant.Placement, grant.PlacementState, grant.Populations = placed[k].landed()
		st := a.Document.Statements[r.grants[k].part]
		partWays(placed[k], &grant, st, r.writesAConstraint(k), of)
		r.ways(k, &grant, st)
		a.Grants = append(a.Grants, grant)
		out.Bindings = append(out.Bindings, r.binding(k))
	}
	a.bindingFixes(placed, &r, declared)
	a.doorRingsListed(placed, declared, of, &r.listed)
	a.googleAccountsSaid(placed, r.googleAccounts(), of, &r.listed)
	if own := r.stateBounds(); a.Bounds != nil && len(own) > 0 {
		a.Bounds = doorBoundsOwn(placed, of, slices.Concat(own, of.words().bounds))
	}
	out.Outside = r.outsideSaid()
	return out
}

// stateBounds are the bounds the door has of its own: the state of a pool,
// of a provider, and of the account, each where it may narrow the door.
func (r *bindingsRead) stateBounds() []doorBound {
	var own []doorBound
	if r.accountState {
		own = append(own, accountStateNarrows)
	}
	if r.poolState {
		own = append(own, poolStateBoundOf(r.of))
	}
	if r.providerState {
		own = append(own, providerStateBoundOf(r.of))
	}
	return own
}

// unsettle makes uncertain the placement of each grant of placed, numbered
// as numbers says, that rests on what was not read or not settled
// (doubted). The door's
// answer places its grants through it, and so does the proof of a removal
// when it places the grants left, so that the headline after a removal
// never says can of a grant the door's own headline says could of.
func (r *bindingsRead) unsettle(placed []placed, numbers []int) {
	for m, n := range numbers {
		if r.doubted(n - 1) {
			placed[m].placement = uncertain(placed[m].placement)
		}
	}
}

// doubted reports whether grant k rests on what was not read or not
// settled: its part does (doorPart.unread), or the parser binds its member
// to its provider only on a reading that leaves undecided whether the
// binding applies at all, or its pool, its provider or the account is not
// active. Either way the member may not get in at all.
func (r *bindingsRead) doubted(k int) bool {
	g := r.grants[k]
	return r.accountState || g.inactive || g.undecided || r.parts[g.part].unread()
}

// unread reports whether a part is counted on something that was not read:
// its binding's role, whose permissions the bundle does not hold or whose
// name hides the binding's condition, or which lets the member act as the
// account only through a resource it may not be able to create; or the
// binding's condition, which the parser does not evaluate. The role may
// not let the member in, and the condition may hold for no request, so the
// member may not get in at all.
func (part doorPart) unread() bool {
	return part.role == roleNotRead || part.role == roleAttaches || part.role == roleChanges || part.member.Conditioned()
}

// uncertain is a placement whose populations, and so the placement, are not
// established, for a grant of a part counted on something that was not read
// (doorPart.unread). The classifier reads the grant alone, which holds the
// member's set whatever the binding says, and would place it as certain;
// the places are kept, since the member may still reach each of them, and
// only the certainty goes. A grant that admits nobody has no population
// and no place, and its state is never said.
func uncertain(p ring.Placement) ring.Placement {
	p.State = ring.StateUnknown
	p.Populations = slices.Clone(p.Populations)
	for i := range p.Populations {
		p.Populations[i].State = ring.StateUnknown
	}
	return p
}

// googleAccounts are the numbers of the grants of members that name
// anyone with a Google account.
func (r *bindingsRead) googleAccounts() []int {
	var out []int
	for k, g := range r.grants {
		if r.parts[g.part].member.Text == googleAccountsMember {
			out = append(out, k+1)
		}
	}
	return out
}

// googleAccountsSaid says, where the ring of anyone holds a grant of a
// member that names anyone with a Google account (google, by number), that
// anyone with a Google account gets in outside workload identity
// federation: Google says the member does not include identities that come
// through identity federation (anyoneMembers), and the ring's words, and
// the headline's, say every member there gets in through it. The ring says
// it after what it says of the other grants there, in their own words; the
// headline, which names the outermost reach once, says it where no other
// grant is there, and otherwise keeps the words those grants are said by.
// Only the words change: the member is placed with anyone, as before, and
// every state and number is the rings'. No population placed with anyone
// is certain, so the ring's state as rowOf reads it is the answer's.
func (a *Answer) googleAccountsSaid(placed []placed, google []int, d door, listed partsListed) {
	if len(google) == 0 {
		return
	}
	rows, lines := rowsAndLines(placed)
	anyone := rows[ring.Anyone]
	held, rest := anyone, anyone
	held.grants, rest.grants = nil, nil
	for _, p := range anyone.grants {
		if slices.Contains(google, p.number) {
			held.grants = append(held.grants, p)
		} else {
			rest.grants = append(rest.grants, p)
		}
	}
	_, sure := held.leading()
	words := append(googleAccountsWords(held, d, verbOf(sure)), Span{Text: "."})
	if len(rest.grants) > 0 {
		words = slices.Concat(doorAnyoneWords(rest, d), spans(Span{Text: " "}), words)
	}
	said := stripped(words)
	a.Rings[ring.Anyone].Sentence, a.Rings[ring.Anyone].Spans = plain(said), said
	if len(rest.grants) > 0 {
		return
	}
	headline := slices.Concat(googleAccountsWords(held, d, can(held)), doorLines(lines))
	if notWhole(listed) {
		headline = incompleteHeadline(listed, headline, rows, lines, d)
	}
	a.Headline = sentence(headline)
}

// googleAccountsWords says that anyone with a Google account gets in
// through the door outside workload identity federation, with the verb
// given and no full stop.
func googleAccountsWords(r row, d door, verb string) []Span {
	enter := strings.TrimSuffix(d.words().verb, ",")
	return spans(Span{Text: "Anyone with a Google account", Mark: populationMark(r)}, Span{Text: " ("}, Span{Text: googleAccountsMember, Mark: "code"}, Span{Text: ") " + verb + " " + enter + ", outside workload identity federation"})
}

// document is the document block of the answer: the bundle, which holds
// every part, and each part located as a statement is, by its place among
// the parts, the member as written, its bytes and its lines. The bundle
// carries no version, and the parser states every fact about a binding on
// its grant, so the document has no version and no anomaly of its own. The
// bundle's digest and its lines are the reader's, taken once for every
// door.
func (r *bindingsRead) document() *Document {
	p := r.project
	doc := &Document{
		Bytes:      len(p.raw),
		Lines:      p.lines,
		SHA256:     p.sha256,
		Version:    "",
		Statements: []Statement{},
		Anomalies:  []Note{},
	}
	for i, part := range r.parts {
		at := part.member.at
		doc.Statements = append(doc.Statements, Statement{
			Index:     i,
			Sid:       part.member.said(),
			Offset:    at.start,
			Length:    at.end - at.start,
			FirstLine: p.lay.line(at.start),
			LastLine:  p.lay.line(at.end - 1),
			SHA256:    digest(p.raw[at.start:at.end]),
		})
	}
	return doc
}

// grant is the answer's Grant for grant k, in the words of the service
// account's door: as a part's grant is said, from its member, with the
// provider's issuer where it writes one, and, through a provider of AWS,
// why no token is shown, as an answer about providers says it; a member
// that names anyone says so in its own sentence.
func (r *bindingsRead) grant(k int, placement ring.Placement) (Grant, error) {
	g := r.grants[k]
	part := r.parts[g.part]
	var issuer *Written
	if g.provider != nil && len(g.provider.lay.issuer) > 0 {
		w := r.written(g.provider, g.provider.lay.issuer[0])
		issuer = &w
	}
	out, err := partGrant(g.grant, placement, k, part.member.said(), issuer, func(claim string) []Written { return r.writtenFor(k, claim) }, r.of)
	if err != nil {
		return Grant{}, err
	}
	out.Statement = g.part
	if g.grant.Issuer == aws.AWSPrincipalIssuer && !out.Empty {
		out.Caption += " " + awsPayloadWords
	}
	if g.kind == anyoneGrant {
		out.Spans = stripped(spans(Span{Text: "This member is "}, Span{Text: part.member.said(), Mark: "code"}, Span{Text: ", which names anyone, so it is read as admitting every identity."}))
		out.Sentence = plain(out.Spans)
	}
	return out, nil
}

// written is a member of a provider as a Written: the line of the bundle
// it is on, and its path in the bundle.
func (r *bindingsRead) written(p *providerRead, m memberAt) Written {
	return Written{Line: r.project.lay.line(m.start), Member: p.path + "." + m.path}
}

// writtenFor lists where grant k writes what it holds of a claim: where
// its provider may state it, as a provider's own answer says
// (providerLayout.writing), with the project's number beside the name of a
// provider the number placed (readProvider), whose default audience it
// spells; and the member, which may select a value of any claim its
// provider's mapping names, wherever it selects a value; in the order the
// bundle writes them.
func (r *bindingsRead) writtenFor(k int, claim string) []Written {
	g := r.grants[k]
	out := []Written{}
	if g.provider == nil {
		return out
	}
	type at struct {
		start int
		w     Written
	}
	var all []at
	for _, m := range g.provider.lay.writing(claim) {
		all = append(all, at{m.start, r.written(g.provider, m)})
	}
	placed := slices.ContainsFunc(g.provider.provider.Anomalies, func(a trust.Anomaly) bool { return a.Kind == gcp.ProjectNumber })
	if claim == "aud" && !g.provider.lay.listsAudiences && placed {
		number := r.project.numberAt
		all = append(all, at{number, Written{Line: r.project.lay.line(number), Member: "project.number"}})
	}
	if m := r.parts[g.part].member; m.Attribute != "" {
		all = append(all, at{m.at.start, Written{Line: r.project.lay.line(m.at.start), Member: m.path}})
	}
	slices.SortStableFunc(all, func(x, y at) int { return x.start - y.start })
	for _, a := range all {
		out = append(out, a.w)
	}
	return out
}

// writesAConstraint reports whether grant k's provider writes a member
// that states a constraint, or its member selects a value.
func (r *bindingsRead) writesAConstraint(k int) bool {
	g := r.grants[k]
	return g.provider != nil && (g.provider.lay.writesAConstraint() || r.parts[g.part].member.Attribute != "")
}

// ways says how grant k lets each population in where it is not a member
// met with a provider: a member that names anyone, and one whose pool's
// providers were not read, in words of their own, since neither trusts an
// issuer.
func (r *bindingsRead) ways(k int, g *Grant, st Statement) {
	dg := r.grants[k]
	var how []Span
	switch dg.kind {
	case anyoneGrant:
		how = slices.Concat(partRef(r.of, dg.part, st, true), spans(Span{Text: " names anyone."}))
	case unboundGrant:
		how = slices.Concat(partRef(r.of, dg.part, st, true), spans(Span{Text: " names the pool "}, Span{Text: dg.pool, Mark: "code"}, Span{Text: ", " + dg.why + ", so it is read as letting anyone in."}))
	default:
		return
	}
	for j := range g.Populations {
		g.Populations[j].Way.How = sentence(how)
	}
}

// binding is where grant k comes from, as the answer's bindings say it.
func (r *bindingsRead) binding(k int) GCPBinding {
	g := r.grants[k]
	part := r.parts[g.part]
	b := GCPBinding{Grant: k + 1, Resource: part.policy.resource, Role: part.member.Role, WorkloadIdentityPool: g.pool}
	if g.provider != nil {
		b.WorkloadIdentityPoolProvider = g.provider.provider.Name
	}
	return b
}

// ---- the members outside federation ----

// The bindings a member outside federation can be counted by.
const (
	byOpeningRole   = "opening-role"
	byUnreadRole    = "unread-role"
	byAttachingRole = "attaching-role"
	byChangingRole  = "changing-role"
	byCondition     = "condition"
	byDeletedMember = "deleted-member"
)

// outsideSaid is what the answer says of the members outside federation:
// how many of each kind, by roles that open the door and by roles that
// were not read, the values of the kinds it names, and a sentence; nil
// when there are none.
func (r *bindingsRead) outsideSaid() *GCPOutside {
	var members []GCPOutsideMembers
	for _, o := range r.outside {
		if o.standing == standsUnread {
			continue
		}
		at := slices.IndexFunc(members, func(m GCPOutsideMembers) bool { return m.Kind == o.kind && m.By == o.by })
		if at < 0 {
			members = append(members, GCPOutsideMembers{Kind: o.kind, By: o.by, Values: []string{}})
			at = len(members) - 1
		}
		members[at].Count += o.count
		if len(o.values) > 0 {
			members[at].Values = valuesOf(members[at].Values, o.values)
		}
	}
	if len(members) == 0 {
		return nil
	}
	slices.SortFunc(members, func(x, y GCPOutsideMembers) int {
		return cmp.Or(strings.Compare(x.By, y.By), strings.Compare(x.Kind, y.Kind))
	})
	left := maxOutsideNamed
	for i := range members {
		m := &members[i]
		if len(m.Values) > left {
			m.Values, m.cut = m.Values[:left], true
		}
		left -= len(m.Values)
	}
	said := sentence(outsideWords(members, r.of))
	return &GCPOutside{Sentence: said.Sentence, Spans: said.Spans, Members: members}
}

// outsideWords says the members outside federation, each kind with its
// count and the values the answer names, and that no ring places them: of
// a service account, those whose role lets them act as it can, and those
// whose role was not read, or lets them attach it to a resource, or whose
// binding is conditioned, may; of a resource, whose door every role opens,
// that they hold a role on it, or may where the binding is conditioned; and
// of each, that a deleted principal has no access while it is deleted.
func outsideWords(members []GCPOutsideMembers, d door) []Span {
	list := func(by string) []Span {
		var groups [][]Span
		for _, m := range members {
			if m.By != by {
				continue
			}
			noun := " member"
			if m.Count != 1 {
				noun = " members"
			}
			g := spans(Span{Text: strconv.Itoa(m.Count) + " "}, Span{Text: m.Kind, Mark: "code"}, Span{Text: noun})
			past := "past the " + strconv.Itoa(maxOutsideNamed) + " the engine names)"
			switch {
			case m.cut && len(m.Values) == 0:
				g = append(g, Span{Text: " (counted here and not named, " + past})
			case len(m.Values) > 0:
				g = append(g, Span{Text: " ("})
				for i, v := range m.Values {
					if i > 0 {
						g = append(g, Span{Text: ", "})
					}
					g = append(g, Span{Text: v, Mark: "code"})
				}
				end := ")"
				if m.cut {
					end = ", and more that are counted here and not named, " + past
				}
				g = append(g, Span{Text: end})
			}
			groups = append(groups, g)
		}
		var s []Span
		for i, g := range groups {
			switch {
			case i > 0 && i == len(groups)-1:
				s = append(s, Span{Text: " and "})
			case i > 0:
				s = append(s, Span{Text: ", "})
			}
			s = append(s, g...)
		}
		return s
	}
	// A clause is the members counted by one reason, with the words that
	// come before them and after them, by how many they are.
	type clauseOf struct {
		by            string
		before, after string
	}
	var of []clauseOf
	one := countedBy(members, byDeletedMember) == 1
	which, while := ", which are deleted, ", " while they are"
	if one {
		which, while = ", which is deleted, ", " while it is"
	}
	if d == serviceAccount {
		access := "have no access"
		if one {
			access = "has no access"
		}
		of = []clauseOf{
			{by: byOpeningRole, after: " can act as this service account by a role that lets them"},
			{by: byCondition, after: " may, under a condition that was not evaluated"},
			{by: byUnreadRole, after: " may, by a role whose permissions were not read"},
			{by: byAttachingRole, after: " may, by a role that lets them attach this service account to a resource they create"},
			{by: byChangingRole, after: " may, by a role that lets them change who can"},
			{by: byDeletedMember, after: which + access + while},
		}
	} else {
		// Every member of a resource's binding holds its role, or may under
		// a condition; the role is said once, in the first clause that is
		// about holding it.
		held := strings.TrimPrefix(d.words().verb, "hold ")
		hold := "hold none"
		if one {
			hold = "holds none"
		}
		may := clauseOf{by: byCondition, before: "may be held, under a condition that was not evaluated, by "}
		if countedBy(members, byOpeningRole) == 0 {
			may.before = held + " " + may.before
		}
		last := clauseOf{by: byDeletedMember, after: which + hold + while}
		if countedBy(members, byOpeningRole)+countedBy(members, byCondition) == 0 {
			last.after = which + strings.Replace(hold, "none", "no role on this "+d.noun(), 1) + while
		}
		of = []clauseOf{{by: byOpeningRole, before: held + " is held by "}, may, last}
	}
	s := spans(Span{Text: "Outside workload identity federation, "})
	var clauses [][]Span
	for _, c := range of {
		if counted := list(c.by); len(counted) > 0 {
			if c.before != "" {
				counted = slices.Concat(spans(Span{Text: c.before}), counted)
			}
			if c.after != "" {
				counted = slices.Concat(counted, spans(Span{Text: c.after}))
			}
			clauses = append(clauses, counted)
		}
	}
	for i, clause := range clauses {
		switch {
		case i > 0 && i == len(clauses)-1:
			s = append(s, Span{Text: ", and "})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, clause...)
	}
	return append(s, Span{Text: "; the rings place none of them."})
}

// countedBy is how many members are counted by by.
func countedBy(members []GCPOutsideMembers, by string) int {
	n := 0
	for _, m := range members {
		if m.By == by {
			n += m.Count
		}
	}
	return n
}

// ---- the findings' words of a door ----

// Policies are the allow policies the door's answer rests on, its own,
// its project's and those above, each by the resource it is set on, with
// its status, as the findings write them under "policies".
func (d GCPDoor) Policies() []GCPPolicyStatus {
	out := []GCPPolicyStatus{{Resource: d.own.resource, Status: d.own.status}, {Resource: d.project.policy.resource, Status: d.project.policy.status}}
	for _, a := range d.project.above {
		out = append(out, GCPPolicyStatus{Resource: a.resource, Status: a.status})
	}
	return out
}

// GCPPolicyStatus is one allow policy a door's answer rests on: the
// resource it is set on, "resource", and its status, "status". Values of
// the status: read, refused, partial; partial is a resource's own policy
// known from Cloud Asset's search alone, which holds only the bindings
// that matched the collector's query.
type GCPPolicyStatus struct {
	Resource, Status string
}

// ExplainWays is what --explain prints of the door's answer, as
// Answer.ExplainWays prints a role's, under a heading that names the door.
func (d GCPDoor) ExplainWays(a GCPAnswer) []string {
	lines := a.ExplainWays("")
	if len(lines) > 0 {
		lines[0] = "cloudarq admits, who and how, for the service account " + strconv.QuoteToASCII(d.Email) + ":"
	}
	return lines
}

// ---- the answer as text ----

// readAsBindings is how the text of a door's answer read from a bundle
// says what its document is: the bindings of the door, a service account's
// or a resource's.
func readAsBindings(d door) string {
	article := "a "
	if strings.ContainsRune("aeiou", rune(d.noun()[0])) {
		article = "an "
	}
	return "read from a google cloud bundle as " + article + d.noun() + "'s bindings"
}

// doorText is the answer of a door read from a bundle as a terminal shows
// it: what was read, the rings, what is said of the members outside
// federation, and a block for each grant, as an Answer is shown, its parts
// named as members, and each grant's evidence naming the provider it is
// through. One blank line stands between blocks wherever the shared pieces
// would leave two.
func (a GCPAnswer) doorText(o Options) string {
	t := &text{colour: o.Colour, dialect: a.Dialect}
	if a.Error != "" {
		t.unreadDocument(a.Error, a.beyondABound)
		return t.String()
	}
	d := a.Document
	t.line(strings.Join([]string{readAsBindings(a.of), counted(d.Bytes, "byte"), counted(d.Lines, "line"), counted(len(d.Statements), "member")}, " · "))
	t.line("sha256 ", d.SHA256)
	t.block()
	t.rings(a.Answer)
	if a.Outside != nil {
		t.line(t.paint(a.Outside.Spans))
		t.block()
	}
	for i := range a.Grants {
		t.memberGrant(&a.Grants[i], d, len(a.Grants), a.Bindings[i])
	}
	rendered := t.String()
	for strings.Contains(rendered, "\n\n\n") {
		rendered = strings.ReplaceAll(rendered, "\n\n\n", "\n\n")
	}
	return rendered
}

// memberGrant is one grant of a service account's answer, as grant shows
// a statement's: its head, sentence and caption; its terms, for a grant
// through a provider, whose claims a table can show, and none for a
// member read as everything; its notes and its token; and where it is
// written: the member, the provider it is through, and the issuer.
func (t *text) memberGrant(g *Grant, d *Document, total int, b GCPBinding) {
	name := partName("member", g.Sid, g.Statement)
	head := []string{"grant " + strconv.Itoa(g.Number) + " of " + strconv.Itoa(total), name, withoutControls(g.Effect)}
	if g.Issuer != "" {
		head = append(head, withoutControls(g.Issuer))
	}
	t.line(strings.Join(append(head, placedAt(g.Placement, g.PlacementState)...), " · "))
	t.line(t.paint(g.Spans))
	if g.Caption != "" {
		t.line(withoutControls(g.Caption))
	}
	t.block()
	if b.WorkloadIdentityPoolProvider != "" {
		for i, term := range g.Terms {
			if len(g.Terms) > 1 {
				t.line("term ", strconv.Itoa(i+1), " of ", strconv.Itoa(len(g.Terms)))
			}
			t.terms(term)
			t.block()
		}
	}
	t.notes("notes", g.Notes)
	t.witness(g)
	s := d.Statements[g.Statement]
	at := []string{name, "offset " + strconv.Itoa(s.Offset), counted(s.Length, "byte"), lineSpan(s.FirstLine, s.LastLine), "bound to " + withoutControls(b.Role) + " on " + withoutControls(b.Resource)}
	if b.WorkloadIdentityPoolProvider != "" {
		at = append(at, "through "+withoutControls(b.WorkloadIdentityPoolProvider))
	}
	if g.IssuerWritten != nil {
		at = append(at, "issuer at "+written([]Written{*g.IssuerWritten}))
	}
	t.line(strings.Join(append(at, "sha256 "+s.SHA256), " · "))
	t.block()
}
