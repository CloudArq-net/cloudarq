package azure

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// The calls that read each subscription's Azure Lighthouse delegations, as
// the bundle names them. A service provider's tenant holds Azure roles on a
// customer's subscription or resource group through two resources in the
// customer's: "A registration definition is created at the subscription
// level for each delegated subscription, or in each subscription that
// contains a delegated resource group", and "A registration assignment is
// created in each delegated scope, so it will either be at the
// subscription group level or the resource group level, depending on what
// was onboarded"
// (https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture,
// read 2026-10-10). The customer's role assignments never show it:
// "customers can't see role assignments for users from the service
// provider tenant who have access through Azure Lighthouse"
// (https://learn.microsoft.com/en-us/azure/lighthouse/how-to/view-manage-service-providers,
// read 2026-10-10). So the delegations are read from those resources.
//
// The registration lists are read at 2022-10-01, the newest stable version
// of specification/managedservices/resource-manager/Microsoft.ManagedServices/ManagedServices/stable/
// in Azure/azure-rest-api-specs at 89affc47d654a9085f354569749f645e55a4cc67,
// whose paths are "/{scope}/providers/Microsoft.ManagedServices/registrationDefinitions"
// and "/{scope}/providers/Microsoft.ManagedServices/registrationAssignments",
// each paged by nextLink. Whether a list at a subscription holds the
// assignments of its resource groups no page says; Microsoft's own Azure
// CLI lists a resource group's at that resource group's scope
// (src/azure-cli/azure/cli/command_modules/managedservices/custom.py at
// azure-cli-2.90.0), so the collector lists the subscription's resource
// groups, at the version of Microsoft's REST reference for that list
// (https://learn.microsoft.com/en-us/rest/api/resources/resource-groups/list?view=rest-resources-2021-04-01,
// read 2026-10-10), and reads the assignments at each one's scope too,
// but in a subscription that holds no registration definition, where no
// resource group can be delegated (noneDelegated).
// Each role an authorization names is named by its role definition, read
// at the subscription at 2022-04-01, the newest stable version of
// specification/authorization/resource-manager/Microsoft.Authorization/stable/
// at that commit, as "GET
// https://management.azure.com/{scope}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}?api-version=2022-04-01"
// (https://learn.microsoft.com/en-us/rest/api/authorization/role-definitions/get?view=rest-authorization-2022-04-01,
// read 2026-10-10).
const (
	callRegistrationDefinitions = "GET " + armHost + "/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions"
	callRegistrationAssignments = "GET " + armHost + "/{scope}/providers/Microsoft.ManagedServices/registrationAssignments"
	callResourceGroups          = "GET " + armHost + "/subscriptions/{subscriptionId}/resourcegroups"
	callRoleDefinition          = "GET " + armHost + "/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}"
)

const (
	managedServicesVersion = "2022-10-01"
	resourceGroupsVersion  = "2021-04-01"
	roleDefinitionsVersion = "2022-04-01"
)

// The bounds of the delegation reads. ARM documents no page size for any
// of the three lists, so their caps are the collector's own, as the
// identities' are. A subscription holds at most 980 resource groups
// ("Resource groups per subscription | 980",
// https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/azure-subscription-service-limits,
// read 2026-10-10), so the collector reads the assignments of at most
// that many in one subscription, the first in the order of their IDs;
// one past it is a limit line and a partial list of resource groups, never
// one read as if it held none.
const (
	definitionPages     = 1000
	assignmentListPages = 1000
	resourceGroupPages  = 1000
	resourceGroupsRead  = 980
)

// ManagedByTenant is one tenant ARM's list of subscriptions names among a
// subscription's managedByTenants, "An array containing the tenants
// managing the subscription"
// (https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/list,
// read 2026-10-10). It is kept as a cross-check of the delegations read,
// never as their census: no page says it names a tenant whose delegation
// is at a resource group alone.
type ManagedByTenant struct {
	TenantID string `json:"tenantId"`
}

// RegistrationDefinitions is a subscription's registration definitions as
// ARM listed them at the subscription, each kept without a person in it.
// Items are sorted by ID, each once in any ASCII case.
type RegistrationDefinitions struct {
	Status string                   `json:"status"`
	Items  []RegistrationDefinition `json:"items"`
}

// RegistrationDefinition is one registration definition: its resource ID
// as ARM wrote it, in the subscription it was listed in; the managing
// tenant, by its GUID and its name, null where ARM wrote none; and its
// authorizations and eligible authorizations.
//
// "Each authorization includes a principalId (a Microsoft Entra user,
// group, or service principal in the managing tenant)"
// (https://learn.microsoft.com/en-us/azure/lighthouse/concepts/tenants-users-roles,
// read 2026-10-10), and nothing the definition holds says which kind each
// is, so any principalId may be a person's object ID; an approver is a
// user or a group, and so may be one too. None of them is kept, nor a
// principalIdDisplayName, an approver, the definition's description, its
// registrationDefinitionName or anything else written as free text. The
// collector numbers the definition's distinct principalIds, those of its
// authorizations and of its eligible authorizations together, 1 to k in
// their sorted order, and writes only the number: two authorizations of
// one principal hold one number, and whether two numbers of two
// definitions are one principal is not said. Two principalIds are one
// principal only where they are the same bytes, or the same GUID in
// another case, which a GUID's hexadecimal digits do not tell apart:
// numbering one principal twice says there are more than there are,
// while numbering two as one would say there are fewer.
type RegistrationDefinition struct {
	ID                     string                  `json:"id"`
	ManagedByTenantID      string                  `json:"managedByTenantId"`
	ManagedByTenantName    *string                 `json:"managedByTenantName"`
	Authorizations         []Authorization         `json:"authorizations"`
	EligibleAuthorizations []EligibleAuthorization `json:"eligibleAuthorizations"`
}

// Authorization is one authorization of a registration definition: the
// role it gives, as ARM wrote its roleDefinitionId, the roles a User
// Access Administrator may assign under it, as ARM wrote each, and the
// number the definition's principal holds. Items are sorted by principal,
// then by role.
type Authorization struct {
	RoleDefinitionID           string   `json:"roleDefinitionId"`
	DelegatedRoleDefinitionIDs []string `json:"delegatedRoleDefinitionIds"`
	Principal                  int      `json:"principal"`
}

// EligibleAuthorization is one eligible authorization: the role, the
// number of its principal, and its just-in-time access policy as ARM wrote
// it, its multiFactorAuthProvider and maximumActivationDuration each null
// where ARM wrote none, and how many approvers its managedByTenantApprovers
// lists, 0 where it lists none. "If you don't include any approvers, the
// user can activate the eligible role whenever they choose"
// (https://learn.microsoft.com/en-us/azure/lighthouse/how-to/create-eligible-authorizations,
// read 2026-10-10).
type EligibleAuthorization struct {
	RoleDefinitionID          string  `json:"roleDefinitionId"`
	Principal                 int     `json:"principal"`
	MultiFactorAuthProvider   *string `json:"multiFactorAuthProvider"`
	MaximumActivationDuration *string `json:"maximumActivationDuration"`
	Approvers                 int     `json:"approvers"`
}

// RegistrationAssignments is every registration assignment found at a
// subscription or at any of its resource groups. Status is the list's at
// the subscription's own scope, but for one refused there while a resource
// group's list gave an assignment, which is partial, since a refused list
// holds nothing; each resource group's list has its status in
// ResourceGroups. Items are sorted by ID, each once in any ASCII case:
// an assignment found at the subscription's scope and at a resource
// group's is one assignment, kept once, which neither list's status
// changes for and no line names, unless its answers assign registration
// definitions that are not one: then a line names it and Status is
// partial.
type RegistrationAssignments struct {
	Status string                   `json:"status"`
	Items  []RegistrationAssignment `json:"items"`
}

// RegistrationAssignment is one registration assignment: its resource ID
// as ARM wrote it; its scope, the subscription or the resource group the
// ID is under, which is the scope its list was read at or, for one ARM
// gave at the subscription's scope, one of the subscription's resource
// groups; and the registration definition it assigns, as ARM wrote its
// registrationDefinitionId. Version 2022-10-01 gives an assignment no
// scope member of its own.
type RegistrationAssignment struct {
	ID                       string `json:"id"`
	Scope                    string `json:"scope"`
	RegistrationDefinitionID string `json:"registrationDefinitionId"`
}

// ResourceGroups is a subscription's resource groups as ARM listed them,
// told apart by what reading the registration assignments at each gave.
// Status is the list of resource groups' own. ReadWhole counts the groups
// whose list of assignments was read whole, and NotAsked those whose list
// was not asked for, in a subscription where no resource group can be
// delegated (noneDelegated); neither is written in Items, which holds
// each group whose list of assignments was refused or partial, with that
// list's status, sorted by ID, each once in any ASCII case. So the groups
// the collector kept of the list number ReadWhole, NotAsked and the items
// together, and an assignment found at a group names that group as its
// scope in RegistrationAssignments. A group read whole is counted rather
// than written because it says nothing an assignment found at it does
// not: a subscription holds up to 980 of them, and a tenant of many
// subscriptions would otherwise write a bundle past the most the engine
// reads of one.
type ResourceGroups struct {
	Status    string          `json:"status"`
	ReadWhole int             `json:"read_whole"`
	NotAsked  int             `json:"not_asked"`
	Items     []ResourceGroup `json:"items"`
}

// ResourceGroup is one resource group: its resource ID as ARM wrote it,
// and what reading the registration assignments at its scope gave.
type ResourceGroup struct {
	ID                      string     `json:"id"`
	RegistrationAssignments ListStatus `json:"registration_assignments"`
}

// ListStatus is a list's status alone, for a list whose items the bundle
// keeps elsewhere.
type ListStatus struct {
	Status string `json:"status"`
}

// RoleDefinition is one role a subscription's registration definitions
// name, read at the subscription: its GUID, the read's status, read or
// refused, and its roleName, null where it was not read. A role whose ID
// is not a GUID is not asked about, and is named by its ID alone.
type RoleDefinition struct {
	ID       string  `json:"id"`
	Status   string  `json:"status"`
	RoleName *string `json:"roleName"`
}

// delegationsRead is what reading one subscription's delegations gave,
// before its resource groups' assignments are read: answeredAtScope is how
// many items ARM's list of assignments at the subscription's own scope
// gave, kept or not, and paths holds the path each of groups' items is
// asked under, in their order.
type delegationsRead struct {
	definitions     RegistrationDefinitions
	assignments     []RegistrationAssignment
	assignsAt       string
	answeredAtScope int
	groups          ResourceGroups
	paths           []string
	listed          []listed
	limits          []string
}

// noneDelegated is whether what a subscription's reads gave says that none
// of its resource groups is delegated, so the assignments at them are not
// asked for. Microsoft says "A registration definition is created at the
// subscription level for each delegated subscription, or in each
// subscription that contains a delegated resource group", and "Each
// registration assignment must reference a valid registration definition
// at the subscription level"
// (https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture,
// read 2026-10-11): a subscription that holds no registration definition
// holds no delegated scope. Only its list of definitions read whole and
// holding none says it holds none; a list refused or partial says nothing
// of the kind. An item answered at the subscription's own scope would be
// an assignment whose definition that list does not hold, against those
// words, so then every group is asked about as well.
func noneDelegated(r delegationsRead) bool {
	return r.definitions.Status == StatusRead && len(r.definitions.Items) == 0 && r.answeredAtScope == 0
}

// delegations reads every listed subscription's Lighthouse delegations:
// its registration definitions and the assignments at its own scope and,
// unless none of them can be delegated, at each of its resource groups',
// then the role each authorization names.
func (c *collection) delegations(ctx context.Context, bundle *Bundle) {
	subs := bundle.Subscriptions.Items
	read := make([]delegationsRead, len(subs))
	c.each(len(subs), func(i int) { read[i] = c.subscriptionDelegations(ctx, subs[i].SubscriptionID) })

	type at struct{ subscription, group int }
	var groups []at
	asked := make([]bool, len(read))
	for i := range read {
		if asked[i] = !noneDelegated(read[i]); !asked[i] {
			continue
		}
		for j := range read[i].groups.Items {
			groups = append(groups, at{i, j})
		}
	}
	got := make([]assignmentList, len(groups))
	c.each(len(groups), func(k int) {
		g := groups[k]
		r := read[g.subscription]
		got[k] = c.assignmentsAt(ctx, subs[g.subscription].SubscriptionID, r.groups.Items[g.group].ID, r.paths[g.group])
	})
	for k, g := range groups {
		r := &read[g.subscription]
		r.groups.Items[g.group].RegistrationAssignments = ListStatus{Status: got[k].status}
		r.assignments = append(r.assignments, got[k].items...)
		r.listed = append(r.listed, got[k].listed)
		r.limits = append(r.limits, got[k].limits...)
	}

	for i := range subs {
		r := read[i]
		assignments := RegistrationAssignments{Status: r.assignsAt}
		var differing []string
		assignments.Items, differing = onceAssigned(r.assignments)
		// A list refused is one refused before answering anything, and
		// the engine refuses a bundle whose refused list holds items. The
		// list at the subscription's scope refused while its resource
		// groups' lists gave assignments is one answered in part: its
		// refusal in Refused still names the subscription's scope.
		if assignments.Status == StatusRefused && len(assignments.Items) > 0 {
			assignments.Status = StatusPartial
		}
		for _, id := range differing {
			assignments.Status = StatusPartial
			r.limits = append(r.limits, fmt.Sprintf("%s for %s answered the registration assignment %s at more than one scope, assigning a different registration definition at each, so one of its answers is kept and the others are not",
				callRegistrationAssignments, subscriptionScope(subs[i].SubscriptionID), id))
		}
		subs[i].RegistrationDefinitions = r.definitions
		subs[i].RegistrationAssignments = assignments
		subs[i].ResourceGroups = groupsWritten(r.groups, asked[i])
		for _, l := range r.listed {
			c.note(bundle, l)
		}
		bundle.Limits = append(bundle.Limits, r.limits...)
	}

	type role struct{ subscription, id string }
	var roles []role
	for _, sub := range subs {
		for _, id := range rolesNamed(sub.RegistrationDefinitions) {
			roles = append(roles, role{sub.SubscriptionID, id})
		}
	}
	named := make([]roleRead, len(roles))
	c.each(len(roles), func(k int) { named[k] = c.roleDefinition(ctx, roles[k].subscription, roles[k].id) })
	k := 0
	for i := range subs {
		subs[i].RoleDefinitions = []RoleDefinition{}
		for ; k < len(roles) && roles[k].subscription == subs[i].SubscriptionID; k++ {
			subs[i].RoleDefinitions = append(subs[i].RoleDefinitions, named[k].role)
			if named[k].refused != nil {
				bundle.Refused = append(bundle.Refused, *named[k].refused)
			}
		}
	}
}

// groupsWritten is a subscription's resource groups as the bundle writes
// them: where asked is false, every group is counted as not asked; where it
// is true, each group whose assignments were read whole is counted, and
// each other one, refused or partial, is an item.
func groupsWritten(listed ResourceGroups, asked bool) ResourceGroups {
	written := ResourceGroups{Status: listed.Status, Items: []ResourceGroup{}}
	for _, g := range listed.Items {
		switch {
		case !asked:
			written.NotAsked++
		case g.RegistrationAssignments.Status == StatusRead:
			written.ReadWhole++
		default:
			written.Items = append(written.Items, g)
		}
	}
	return written
}

// subscriptionScope is the subscription's own scope, which is also the
// path its registration assignments are asked under: the collector reads
// only subscriptions whose ID is a GUID, which escaping leaves as it is.
func subscriptionScope(subscription string) string {
	return "/subscriptions/" + url.PathEscape(subscription)
}

// subscriptionDelegations reads one subscription's registration
// definitions, the assignments at its own scope and its resource groups.
func (c *collection) subscriptionDelegations(ctx context.Context, subscription string) delegationsRead {
	var r delegationsRead
	scope := subscriptionScope(subscription)

	defs := c.list(ctx, listing{
		call: callRegistrationDefinitions, on: subscription, reads: "the Azure Lighthouse registration definitions of subscription " + subscription,
		service: "ARM", session: c.arm, next: "nextLink", pages: definitionPages,
		first: c.ARM + scope + "/providers/Microsoft.ManagedServices/registrationDefinitions?api-version=" + managedServicesVersion,
		why:   "ARM documents no page size for this list, and the collector bounds it",
	})
	r.listed = append(r.listed, defs)
	r.definitions, r.limits = definitionsOf(subscription, defs)

	at := c.assignmentsAt(ctx, subscription, scope, scope)
	r.assignsAt, r.assignments, r.answeredAtScope = at.status, at.items, len(at.listed.items)
	r.listed = append(r.listed, at.listed)
	r.limits = append(r.limits, at.limits...)

	groups := c.list(ctx, listing{
		call: callResourceGroups, on: subscription, reads: "the resource groups of subscription " + subscription + ", to read the Azure Lighthouse registration assignments at each",
		service: "ARM", session: c.arm, next: "nextLink", pages: resourceGroupPages,
		first: c.ARM + scope + "/resourcegroups?api-version=" + resourceGroupsVersion,
		why:   "ARM documents no page size for this list, and the collector bounds it",
	})
	r.listed = append(r.listed, groups)
	var limits []string
	r.groups, r.paths, limits = groupsOf(subscription, groups)
	r.limits = append(r.limits, limits...)
	return r
}

// definitionsOf keeps what a subscription's list of registration
// definitions gave: each definition whose ID is a registration
// definition's in that subscription and whose managing tenant is a GUID,
// without its people, and each of its authorizations whose principalId and
// roleDefinitionId are strings. Anything else is left out, with a line
// naming the subscription, or the definition, after " for ", and the list
// is partial: a definition or an authorization left out is never read as
// one that does not exist.
func definitionsOf(subscription string, got listed) (RegistrationDefinitions, []string) {
	list := RegistrationDefinitions{Status: got.status, Items: []RegistrationDefinition{}}
	var limits []string
	notDefinitions := 0
	for _, raw := range got.items {
		definition, dropped, ok := definitionOf(subscription, raw)
		if !ok {
			notDefinitions++
			continue
		}
		if dropped > 0 {
			list.Status = StatusPartial
			limits = append(limits, fmt.Sprintf("%s for %s answered %s whose principalId or roleDefinitionId is not a string, or whose just-in-time access policy is not one, %s",
				callRegistrationDefinitions, definition.ID, counted(dropped, "authorization", "authorizations"), notKept(dropped)))
		}
		list.Items = append(list.Items, definition)
	}
	if notDefinitions > 0 {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s that is not an object of a registration definition's id in that subscription, a GUID managedByTenantId, a string or null managedByTenantName and a list of authorizations, %s",
			callRegistrationDefinitions, subscription, counted(notDefinitions, "registration definition", "registration definitions"), notKept(notDefinitions)))
	}
	slices.SortStableFunc(list.Items, compareDefinitions)
	var repeated []string
	list.Items, repeated = once(list.Items, func(d RegistrationDefinition) string { return d.ID })
	for _, id := range repeated {
		list.Status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered the registration definition %s more than once, so one of its answers is kept and the others are not", callRegistrationDefinitions, subscription, id))
	}
	return list, limits
}

// listedAuthorization is an authorization or an eligible authorization as
// ARM wrote it, the members the bundle keeps and the principalId it
// numbers.
type listedAuthorization struct {
	PrincipalID                *string         `json:"principalId"`
	RoleDefinitionID           *string         `json:"roleDefinitionId"`
	DelegatedRoleDefinitionIDs []string        `json:"delegatedRoleDefinitionIds"`
	JustInTimeAccessPolicy     json.RawMessage `json:"justInTimeAccessPolicy"`
}

// definitionOf reads one registration definition: false when it is not a
// registration definition's resource in the subscription, names no
// managing tenant by a GUID, names it by something other than a string or
// null, or holds no list of authorizations, which version 2022-10-01
// requires of every definition, so a definition without one is never
// read as one that gives no role; and the number of authorizations not
// kept.
func definitionOf(subscription string, raw json.RawMessage) (RegistrationDefinition, int, bool) {
	var item struct {
		ID         string `json:"id"`
		Properties struct {
			ManagedByTenantID      string             `json:"managedByTenantId"`
			ManagedByTenantName    json.RawMessage    `json:"managedByTenantName"`
			Authorizations         *[]json.RawMessage `json:"authorizations"`
			EligibleAuthorizations []json.RawMessage  `json:"eligibleAuthorizations"`
		} `json:"properties"`
	}
	if !isObject(raw) || json.Unmarshal(raw, &item) != nil || !definitionIn(subscription, item.ID) || !IsGUID(item.Properties.ManagedByTenantID) ||
		item.Properties.Authorizations == nil {
		return RegistrationDefinition{}, 0, false
	}
	name, named := stringOf(item.Properties.ManagedByTenantName)
	if !named {
		return RegistrationDefinition{}, 0, false
	}
	d := RegistrationDefinition{
		ID: item.ID, ManagedByTenantID: item.Properties.ManagedByTenantID, ManagedByTenantName: name,
		Authorizations: []Authorization{}, EligibleAuthorizations: []EligibleAuthorization{},
	}
	dropped := 0
	read := func(raw json.RawMessage) (listedAuthorization, bool) {
		var a listedAuthorization
		if !isObject(raw) || json.Unmarshal(raw, &a) != nil || a.PrincipalID == nil || a.RoleDefinitionID == nil {
			dropped++
			return a, false
		}
		return a, true
	}
	var standing, eligible []listedAuthorization
	for _, raw := range *item.Properties.Authorizations {
		if a, ok := read(raw); ok {
			standing = append(standing, a)
		}
	}
	for _, raw := range item.Properties.EligibleAuthorizations {
		a, ok := read(raw)
		if !ok {
			continue
		}
		if _, ok := policyOf(a.JustInTimeAccessPolicy); !ok {
			dropped++
			continue
		}
		eligible = append(eligible, a)
	}
	number := principalNumbers(append(slices.Clone(standing), eligible...))
	for _, a := range standing {
		delegated := []string{}
		if a.DelegatedRoleDefinitionIDs != nil {
			delegated = slices.Clone(a.DelegatedRoleDefinitionIDs)
		}
		slices.Sort(delegated)
		d.Authorizations = append(d.Authorizations, Authorization{
			RoleDefinitionID: *a.RoleDefinitionID, DelegatedRoleDefinitionIDs: delegated, Principal: number[principalKey(*a.PrincipalID)],
		})
	}
	for _, a := range eligible {
		policy, _ := policyOf(a.JustInTimeAccessPolicy)
		policy.RoleDefinitionID, policy.Principal = *a.RoleDefinitionID, number[principalKey(*a.PrincipalID)]
		d.EligibleAuthorizations = append(d.EligibleAuthorizations, policy)
	}
	slices.SortStableFunc(d.Authorizations, compareAuthorizations)
	slices.SortStableFunc(d.EligibleAuthorizations, compareEligible)
	return d, dropped, true
}

// compareDefinitions orders registration definitions by ID, then by every
// other member the bundle keeps of one, so that of two answers ARM gave of
// one ID the one kept first is the same in whatever order ARM gave them,
// and the same answers give the same bytes. Each definition's
// authorizations are sorted already, and its principals numbered in the
// order of their IDs, so comparing them in turn is comparing what is kept.
func compareDefinitions(a, b RegistrationDefinition) int {
	return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.ManagedByTenantID, b.ManagedByTenantID),
		compareValues(a.ManagedByTenantName, b.ManagedByTenantName),
		slices.CompareFunc(a.Authorizations, b.Authorizations, compareAuthorizations),
		slices.CompareFunc(a.EligibleAuthorizations, b.EligibleAuthorizations, compareEligible))
}

// compareAuthorizations orders authorizations by principal, then role,
// then the roles a User Access Administrator may assign: every member.
func compareAuthorizations(x, y Authorization) int {
	return cmp.Or(cmp.Compare(x.Principal, y.Principal), strings.Compare(x.RoleDefinitionID, y.RoleDefinitionID),
		slices.Compare(x.DelegatedRoleDefinitionIDs, y.DelegatedRoleDefinitionIDs))
}

// compareEligible orders eligible authorizations by principal, then role,
// then the policy's members: every member.
func compareEligible(x, y EligibleAuthorization) int {
	return cmp.Or(cmp.Compare(x.Principal, y.Principal), strings.Compare(x.RoleDefinitionID, y.RoleDefinitionID),
		compareValues(x.MultiFactorAuthProvider, y.MultiFactorAuthProvider), compareValues(x.MaximumActivationDuration, y.MaximumActivationDuration),
		cmp.Compare(x.Approvers, y.Approvers))
}

// principalNumbers numbers the distinct principalIds of a definition's
// authorizations 1 to k in the sorted order of their keys, by key.
func principalNumbers(authorizations []listedAuthorization) map[string]int {
	var ids []string
	for _, a := range authorizations {
		ids = append(ids, principalKey(*a.PrincipalID))
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	number := make(map[string]int, len(ids))
	for i, id := range ids {
		number[id] = i + 1
	}
	return number
}

// principalKey is what tells one principalId from another: a GUID in one
// ASCII case, and anything else as ARM wrote it.
func principalKey(id string) string {
	if IsGUID(id) {
		return foldASCII(id)
	}
	return id
}

// policyOf reads an eligible authorization's just-in-time access policy:
// its multiFactorAuthProvider and maximumActivationDuration where each is
// a string, and how many approvers it lists. A policy absent or null
// gives none of them; one that is not an object, which JSON will not read
// into one, or whose members are not those, is not read, and false says
// so.
func policyOf(raw json.RawMessage) (EligibleAuthorization, bool) {
	var e EligibleAuthorization
	if len(raw) == 0 || string(raw) == "null" {
		return e, true
	}
	var policy struct {
		MultiFactorAuthProvider   json.RawMessage `json:"multiFactorAuthProvider"`
		MaximumActivationDuration json.RawMessage `json:"maximumActivationDuration"`
		Approvers                 json.RawMessage `json:"managedByTenantApprovers"`
	}
	if json.Unmarshal(raw, &policy) != nil {
		return e, false
	}
	mfa, mfaRead := stringOf(policy.MultiFactorAuthProvider)
	duration, durationRead := stringOf(policy.MaximumActivationDuration)
	var approvers []json.RawMessage
	if len(policy.Approvers) > 0 && string(policy.Approvers) != "null" && json.Unmarshal(policy.Approvers, &approvers) != nil {
		return e, false
	}
	if !mfaRead || !durationRead {
		return e, false
	}
	e.MultiFactorAuthProvider, e.MaximumActivationDuration, e.Approvers = mfa, duration, len(approvers)
	return e, true
}

// assignmentList is what reading the registration assignments at one
// scope gave.
type assignmentList struct {
	status string
	items  []RegistrationAssignment
	listed listed
	limits []string
}

// assignmentsAt reads the registration assignments at scope, the
// subscription's own or one of its resource groups', asked under path,
// keeping each whose ID is an assignment's at that scope or, at the
// subscription's scope, at one of its resource groups', and whose
// registrationDefinitionId is a string. Anything else is left out, with a
// line naming the scope after " for ", and the list is partial.
func (c *collection) assignmentsAt(ctx context.Context, subscription, scope, path string) assignmentList {
	got := c.list(ctx, listing{
		call: callRegistrationAssignments, on: scope, reads: "the Azure Lighthouse registration assignments at " + scope,
		service: "ARM", session: c.arm, next: "nextLink", pages: assignmentListPages,
		first: c.ARM + path + "/providers/Microsoft.ManagedServices/registrationAssignments?api-version=" + managedServicesVersion,
		why:   "ARM documents no page size for this list, and the collector bounds it",
	})
	l := assignmentList{status: got.status, listed: got}
	atSubscription := equalFoldASCII(scope, subscriptionScope(subscription))
	notAssignments := 0
	for _, raw := range got.items {
		var item struct {
			ID         string `json:"id"`
			Properties struct {
				RegistrationDefinitionID *string `json:"registrationDefinitionId"`
			} `json:"properties"`
		}
		if !isObject(raw) || json.Unmarshal(raw, &item) != nil || item.Properties.RegistrationDefinitionID == nil {
			notAssignments++
			continue
		}
		within, ok := assignmentScope(subscription, item.ID)
		if !ok || !equalFoldASCII(within, scope) && !(atSubscription && strings.Count(within, "/") == 4) {
			notAssignments++
			continue
		}
		l.items = append(l.items, RegistrationAssignment{ID: item.ID, Scope: within, RegistrationDefinitionID: *item.Properties.RegistrationDefinitionID})
	}
	if notAssignments > 0 {
		l.status = StatusPartial
		l.limits = append(l.limits, fmt.Sprintf("%s for %s answered %s whose id is not a registration assignment's at that scope or whose registrationDefinitionId is not a string, %s",
			callRegistrationAssignments, scope, counted(notAssignments, "registration assignment", "registration assignments"), notKept(notAssignments)))
	}
	slices.SortStableFunc(l.items, func(a, b RegistrationAssignment) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.RegistrationDefinitionID, b.RegistrationDefinitionID))
	})
	var repeated []string
	l.items, repeated = once(l.items, func(a RegistrationAssignment) string { return a.ID })
	for _, id := range repeated {
		l.status = StatusPartial
		l.limits = append(l.limits, fmt.Sprintf("%s for %s answered the registration assignment %s more than once, so one of its answers is kept and the others are not", callRegistrationAssignments, scope, id))
	}
	return l
}

// onceAssigned is every assignment the subscription's lists gave, each
// once in any ASCII case, sorted by ID: an assignment given at the
// subscription's scope and again at its resource group's is one, and the
// first of its answers in the order of their IDs and definitions is kept.
// Its scope is read from its ID, so two answers of one ID name one scope;
// differing is the ID of each whose answers assign registration
// definitions that are not one in any ASCII case, since keeping one of
// those loses the other's definition from what is assigned.
func onceAssigned(found []RegistrationAssignment) (kept []RegistrationAssignment, differing []string) {
	slices.SortStableFunc(found, func(a, b RegistrationAssignment) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(a.RegistrationDefinitionID, b.RegistrationDefinitionID), strings.Compare(a.Scope, b.Scope))
	})
	definition := map[string]string{}
	named := map[string]bool{}
	for _, a := range found {
		id, assigns := foldASCII(a.ID), foldASCII(a.RegistrationDefinitionID)
		first, seen := definition[id]
		if !seen {
			definition[id] = assigns
			continue
		}
		if first != assigns && !named[id] {
			named[id] = true
			differing = append(differing, a.ID)
		}
	}
	kept, _ = once(found, func(a RegistrationAssignment) string { return a.ID })
	return kept, differing
}

// groupsOf keeps what a subscription's list of resource groups gave: each
// whose ID is a resource group's in that subscription, once in any ASCII
// case, the first resourceGroupsRead of them in the order of their IDs,
// and the path each one's registration assignments are asked under.
// Anything else is left out, with a line naming the subscription after
// " for ", and the list is partial.
func groupsOf(subscription string, got listed) (ResourceGroups, []string, []string) {
	type groupAt struct{ id, path string }
	var found []groupAt
	var limits []string
	status := got.status
	notGroups := 0
	for _, raw := range got.items {
		var item struct {
			ID string `json:"id"`
		}
		if !isObject(raw) || json.Unmarshal(raw, &item) != nil {
			notGroups++
			continue
		}
		path, ok := scopePath(subscription, item.ID)
		if !ok || strings.Count(item.ID, "/") != 4 {
			notGroups++
			continue
		}
		found = append(found, groupAt{item.ID, path})
	}
	if notGroups > 0 {
		status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %s whose id is not a resource group's in that subscription, %s",
			callResourceGroups, subscription, counted(notGroups, "resource group", "resource groups"), notKept(notGroups)))
	}
	slices.SortStableFunc(found, func(a, b groupAt) int { return strings.Compare(a.id, b.id) })
	var repeated []string
	found, repeated = once(found, func(g groupAt) string { return g.id })
	for _, id := range repeated {
		status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered the resource group %s more than once, so it is read once", callResourceGroups, subscription, id))
	}
	if len(found) > resourceGroupsRead {
		status = StatusPartial
		limits = append(limits, fmt.Sprintf("%s for %s answered %d resource groups, and a subscription holds at most %d, so the registration assignments of the %d from %s on, in the order of their IDs, are not read",
			callResourceGroups, subscription, len(found), resourceGroupsRead, len(found)-resourceGroupsRead, found[resourceGroupsRead].id))
		found = found[:resourceGroupsRead]
	}
	groups := ResourceGroups{Status: status, Items: make([]ResourceGroup, 0, len(found))}
	paths := make([]string, 0, len(found))
	for _, g := range found {
		groups.Items = append(groups.Items, ResourceGroup{ID: g.id})
		paths = append(paths, g.path)
	}
	return groups, paths, limits
}

// scopePath is the path to ask a scope's registration assignments under:
// the subscription, /subscriptions/{subscription}, or one of its resource
// groups, /subscriptions/{subscription}/resourceGroups/{group}, ARM's
// fixed words in any ASCII case, each segment percent-escaped and none
// empty, "." or "..". Any other scope is not asked about.
func scopePath(subscription, scope string) (string, bool) {
	segments := strings.Split(scope, "/")
	if (len(segments) != 3 && len(segments) != 5) || segments[0] != "" || !equalFoldASCII(segments[1], "subscriptions") || !equalFoldASCII(segments[2], subscription) {
		return "", false
	}
	if len(segments) == 5 && !equalFoldASCII(segments[3], "resourcegroups") {
		return "", false
	}
	var path strings.Builder
	for _, segment := range segments[1:] {
		if segment == "" || segment == "." || segment == ".." {
			return "", false
		}
		path.WriteString("/" + url.PathEscape(segment))
	}
	return path.String(), true
}

// assignmentScope is the scope a registration assignment's ID names,
// {scope}/providers/Microsoft.ManagedServices/registrationAssignments/{name}
// with the scope the subscription or one of its resource groups, ARM's
// fixed words in any ASCII case and the name neither empty, "." nor "..".
func assignmentScope(subscription, id string) (string, bool) {
	return scopedResource(subscription, id, "registrationassignments", true)
}

// definitionIn is whether id is a registration definition's resource ID
// in the subscription:
// /subscriptions/{subscription}/providers/Microsoft.ManagedServices/registrationDefinitions/{name}.
func definitionIn(subscription, id string) bool {
	_, ok := scopedResource(subscription, id, "registrationdefinitions", false)
	return ok
}

// scopedResource reads id as a ManagedServices resource of the type named
// kind, in lower case, under the subscription or, where groups allows,
// under one of its resource groups, and gives that scope as id writes it.
func scopedResource(subscription, id, kind string, groups bool) (string, bool) {
	at := strings.Index(foldASCII(id), "/providers/microsoft.managedservices/"+kind+"/")
	if at < 0 {
		return "", false
	}
	scope, name := id[:at], id[at+len("/providers/microsoft.managedservices/"+kind+"/"):]
	if _, ok := scopePath(subscription, scope); !ok || !groups && strings.Count(scope, "/") != 2 {
		return "", false
	}
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return "", false
	}
	return scope, true
}

// rolesNamed is every role a subscription's definitions name, by an
// authorization, an eligible one or as a role a User Access Administrator
// may assign, each GUID once in any ASCII case, sorted: the roles the
// collector asks the names of.
func rolesNamed(definitions RegistrationDefinitions) []string {
	var ids []string
	add := func(id string) {
		if IsGUID(id) {
			ids = append(ids, id)
		}
	}
	for _, d := range definitions.Items {
		for _, a := range d.Authorizations {
			add(a.RoleDefinitionID)
			for _, delegated := range a.DelegatedRoleDefinitionIDs {
				add(delegated)
			}
		}
		for _, e := range d.EligibleAuthorizations {
			add(e.RoleDefinitionID)
		}
	}
	slices.Sort(ids)
	ids, _ = once(ids, func(id string) string { return id })
	return ids
}

// roleRead is what reading one role's definition gave.
type roleRead struct {
	role    RoleDefinition
	refused *Refused
}

// roleDefinition gets one role's definition at the subscription and keeps
// its roleName. Reader's one action is */read, "View all resources, but
// does not allow you to make any changes"
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles/general#reader,
// read 2026-10-10), which covers the action
// Microsoft.Authorization/roleDefinitions/read, "Get information about a
// role definition"
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/management-and-governance,
// read 2026-10-10). An answer that is not that role, by its name, with a
// string roleName, is not one the collector asked for, and the role is
// refused in the collector's words.
func (c *collection) roleDefinition(ctx context.Context, subscription, id string) roleRead {
	on := "/subscriptions/" + subscription + "/providers/Microsoft.Authorization/roleDefinitions/" + id
	r := roleRead{role: RoleDefinition{ID: id, Status: StatusRefused}}
	c.explain(callRoleDefinition, "the name of role "+id+", which a registration definition of subscription "+subscription+" gives")
	body, fail := c.get(ctx, c.arm, "ARM", c.ARM+subscriptionScope(subscription)+"/providers/Microsoft.Authorization/roleDefinitions/"+url.PathEscape(id)+"?api-version="+roleDefinitionsVersion)
	if fail != nil {
		r.refused = &Refused{Call: callRoleDefinition, On: on, Code: fail.code, Message: fail.message}
		return r
	}
	var answer struct {
		Name       string `json:"name"`
		Properties struct {
			RoleName *string `json:"roleName"`
		} `json:"properties"`
	}
	if !isObject(body) || json.Unmarshal(body, &answer) != nil || !equalFoldASCII(answer.Name, id) || answer.Properties.RoleName == nil {
		r.refused = &Refused{Call: callRoleDefinition, On: on, Code: unanswered,
			Message: "ARM answered without the role definition asked for: a JSON object of its name and a string roleName"}
		return r
	}
	r.role.Status, r.role.RoleName = StatusRead, answer.Properties.RoleName
	return r
}

// managedByOf reads a subscription's managedByTenants as ARM's list wrote
// them: each tenant whose tenantId is a GUID, once in any ASCII case,
// sorted, and how many entries were not one. Absent or null, it names
// none.
func managedByOf(raw json.RawMessage) ([]ManagedByTenant, int) {
	tenants := []ManagedByTenant{}
	if len(raw) == 0 || string(raw) == "null" {
		return tenants, 0
	}
	var entries []json.RawMessage
	if json.Unmarshal(raw, &entries) != nil {
		return tenants, 1
	}
	malformed := 0
	for _, entry := range entries {
		var t struct {
			TenantID string `json:"tenantId"`
		}
		if !isObject(entry) || json.Unmarshal(entry, &t) != nil || !IsGUID(t.TenantID) {
			malformed++
			continue
		}
		tenants = append(tenants, ManagedByTenant{TenantID: t.TenantID})
	}
	slices.SortFunc(tenants, func(a, b ManagedByTenant) int { return strings.Compare(a.TenantID, b.TenantID) })
	tenants, _ = once(tenants, func(t ManagedByTenant) string { return t.TenantID })
	return tenants, malformed
}
