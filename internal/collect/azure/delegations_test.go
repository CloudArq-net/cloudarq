package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// The managing tenants, roles and principals of the stand's delegations.
// The principals and approvers are object IDs in the managing tenant, any
// of which may be a person's, so no bundle may hold one.
const (
	managingTenant = "fd000000-0000-4000-8000-0000000000d1"
	roleReader     = "7d000000-0000-4000-8000-0000000000d1"
	roleContrib    = "7d000000-0000-4000-8000-0000000000d2"
	roleAccess     = "7d000000-0000-4000-8000-0000000000d3"
	principalOne   = "0d000000-0000-4000-8000-0000000000a1"
	principalTwo   = "0d000000-0000-4000-8000-0000000000a2"
	principalThree = "0d000000-0000-4000-8000-0000000000a3"
	approverOne    = "0d000000-0000-4000-8000-0000000000b1"
	approverTwo    = "0d000000-0000-4000-8000-0000000000b2"
)

// The people a delegation's answers name, each planted where ARM writes
// free text or a person's object ID.
var delegationPeople = []string{
	principalOne, principalTwo, principalThree, approverOne, approverTwo,
	"Jane Doe", "jane@fabrikam.com", "Omar Haddad", "Approver Lee", "lee@fabrikam.com", "ops@contoso.com",
}

func definitionID(sub, name string) string {
	return "/subscriptions/" + sub + "/providers/Microsoft.ManagedServices/registrationDefinitions/" + name
}

func assignmentID(scope, name string) string {
	return scope + "/providers/Microsoft.ManagedServices/registrationAssignments/" + name
}

func groupID(sub, name string) string { return "/subscriptions/" + sub + "/resourceGroups/" + name }

// armDefinition is a registration definition as ARM lists one, its free
// text naming people, and its authorizations and eligible ones written as
// JSON arrays.
func armDefinition(sub, name, managedBy, authorizations, eligible string) string {
	return `{"id":"` + definitionID(sub, name) + `","type":"Microsoft.ManagedServices/registrationDefinitions","name":"` + name + `",` +
		`"systemData":{"createdBy":"ops@contoso.com","createdByType":"User"},` +
		`"properties":{"description":"Managed by jane@fabrikam.com","registrationDefinitionName":"Fabrikam operations for Jane Doe",` +
		`"managedByTenantId":"` + managedBy + `","managedByTenantName":"Fabrikam Ltd","manageeTenantId":"` + tenant + `","manageeTenantName":"Contoso",` +
		`"provisioningState":"Succeeded","authorizations":` + authorizations + `,"eligibleAuthorizations":` + eligible + `}}`
}

// armAuthorization is an authorization, naming its principal's display name.
func armAuthorization(principal, displayName, role string, delegated ...string) string {
	a := `{"principalId":"` + principal + `","principalIdDisplayName":"` + displayName + `","roleDefinitionId":"` + role + `"`
	if len(delegated) > 0 {
		a += `,"delegatedRoleDefinitionIds":["` + strings.Join(delegated, `","`) + `"]`
	}
	return a + "}"
}

// armEligible is an eligible authorization under policy, a JSON value.
func armEligible(principal, displayName, role, policy string) string {
	return `{"principalId":"` + principal + `","principalIdDisplayName":"` + displayName + `","roleDefinitionId":"` + role + `","justInTimeAccessPolicy":` + policy + `}`
}

// armPolicy is a just-in-time access policy naming approvers, each an
// object ID and a display name.
func armPolicy(mfa, duration string, approvers ...[2]string) string {
	var listed []string
	for _, a := range approvers {
		listed = append(listed, `{"principalId":"`+a[0]+`","principalIdDisplayName":"`+a[1]+`"}`)
	}
	return `{"multiFactorAuthProvider":"` + mfa + `","maximumActivationDuration":"` + duration + `","managedByTenantApprovers":[` + strings.Join(listed, ",") + `]}`
}

func armAssignment(scope, name, definition string) string {
	return `{"id":"` + assignmentID(scope, name) + `","type":"Microsoft.ManagedServices/registrationAssignments","name":"` + name + `",` +
		`"systemData":{"createdBy":"ops@contoso.com"},"properties":{"registrationDefinitionId":"` + definition + `","provisioningState":"Succeeded"}}`
}

func armGroup(sub, name string) string {
	return `{"id":"` + groupID(sub, name) + `","name":"` + name + `","type":"Microsoft.Resources/resourceGroups","location":"eastus","tags":{"owner":"ops@contoso.com"},"properties":{"provisioningState":"Succeeded"}}`
}

func armRole(sub, id, name string) string {
	return `{"id":"/subscriptions/` + sub + `/providers/Microsoft.Authorization/roleDefinitions/` + id + `","name":"` + id + `","type":"Microsoft.Authorization/roleDefinitions",` +
		`"properties":{"roleName":"` + name + `","type":"BuiltInRole","description":"` + name + `"}}`
}

// The definitions of the delegated tenant: operations, assigned at the
// subscription, with a standing and an eligible authorization of one
// principal and a User Access Administrator's; data, assigned at the
// resource group data only, eligible on approval; and idle, assigned
// nowhere.
var (
	operations = armDefinition(sub1, "operations", managingTenant,
		`[`+armAuthorization(principalTwo, "Omar Haddad", roleContrib)+`,`+armAuthorization(principalOne, "Jane Doe", roleReader)+`,`+
			armAuthorization(strings.ToUpper(principalOne), "Jane Doe", roleAccess, roleContrib, roleReader)+`]`,
		`[`+armEligible(principalOne, "Jane Doe", roleContrib, armPolicy("None", "PT8H"))+`]`)
	dataDefinition = armDefinition(sub1, "data", managingTenant, `[`+armAuthorization(principalThree, "Omar Haddad", roleReader)+`]`,
		`[`+armEligible(principalThree, "Omar Haddad", roleContrib, armPolicy("Azure", "PT1H", [2]string{approverTwo, "Approver Lee"}, [2]string{approverOne, "lee@fabrikam.com"}))+`]`)
	idle = armDefinition(sub1, "idle", tenant, `[`+armAuthorization(principalOne, "Jane Doe", roleReader)+`]`, `[]`)
)

// delegated scripts the whole tenant with sub1 delegated: the three
// definitions, operations assigned at the subscription, data at the
// resource group data, and two resource groups, ci and data.
func delegated(s *stand) {
	whole(s)
	scope := "/subscriptions/" + sub1
	s.on(definitionsURI(sub1), ok(armPage("", idle, operations, dataDefinition))...)
	s.on(scopeAssignmentsURI(scope), ok(armPage("", armAssignment(scope, "operations-at-sub", definitionID(sub1, "operations"))))...)
	s.on(groupsURI(sub1), ok(armPage("", armGroup(sub1, "data"), armGroup(sub1, "ci")))...)
	s.on(scopeAssignmentsURI(groupID(sub1, "ci")), ok(armPage(""))...)
	s.on(scopeAssignmentsURI(groupID(sub1, "data")), ok(armPage("", armAssignment(groupID(sub1, "data"), "data-at-group", definitionID(sub1, "data"))))...)
	s.on(roleURI(sub1, roleReader), ok(armRole(sub1, roleReader, "Reader"))...)
	s.on(roleURI(sub1, roleContrib), ok(armRole(sub1, roleContrib, "Contributor"))...)
	s.on(roleURI(sub1, roleAccess), ok(armRole(sub1, roleAccess, "User Access Administrator"))...)
}

func delegationURIs() []string {
	return []string{
		definitionsURI(sub1), scopeAssignmentsURI("/subscriptions/" + sub1), groupsURI(sub1),
		scopeAssignmentsURI(groupID(sub1, "ci")), scopeAssignmentsURI(groupID(sub1, "data")),
		roleURI(sub1, roleReader), roleURI(sub1, roleContrib), roleURI(sub1, roleAccess),
	}
}

// TestADelegationIsReadAtEachScopeAndNothingElse: a subscription's
// definitions, the assignments at it and at each of its resource groups,
// and each role a definition names, each asked once with ARM's token and
// named by --explain first; an assignment found only at its resource
// group's scope is kept with that scope, and a definition no list assigns
// is kept all the same.
func TestADelegationIsReadAtEachScopeAndNothingElse(t *testing.T) {
	s := newStand(t)
	delegated(s)
	var explained bytes.Buffer
	r := reader(s, &tokens{}, nil)
	r.Explain = &explained
	bundle, err := r.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := append([]string{
		appsURI, blueprintsURI, agentIdentitiesURI, principalsURI, appCredsURI(app1), appCredsURI(app2), subsURI, identitiesURI(sub1),
		identityCredsURI(id1, "2025-01-31-preview"), identityCredsURI(id2, "2025-01-31-preview"),
	}, delegationURIs()...)
	slices.Sort(want)
	if got := s.uris(); !slices.Equal(got, want) {
		t.Fatalf("the collector asked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range s.asked {
		if strings.HasPrefix(a.uri, "/subscriptions/") && a.uri != subsURI && (a.method != http.MethodGet || a.authorization != "Bearer "+tokenFor(ARM, 1)) {
			t.Errorf("%s %s was asked with %+q", a.method, a.uri, a.authorization)
		}
	}
	for _, line := range []string{
		"calling " + callRegistrationDefinitions + ": the Azure Lighthouse registration definitions of subscription " + sub1 + "\n",
		"calling " + callRegistrationAssignments + ": the Azure Lighthouse registration assignments at /subscriptions/" + sub1 + "\n",
		"calling " + callRegistrationAssignments + ": the Azure Lighthouse registration assignments at " + groupID(sub1, "data") + "\n",
		"calling " + callResourceGroups + ": the resource groups of subscription " + sub1 + ", to read the Azure Lighthouse registration assignments at each\n",
		"calling " + callRoleDefinition + ": the name of role " + roleAccess + ", which a registration definition of subscription " + sub1 + " gives\n",
	} {
		if !strings.Contains(explained.String(), line) {
			t.Errorf("--explain does not say %+q:\n%s", line, explained.String())
		}
	}
	if len(bundle.Refused) != 0 || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) {
		t.Fatalf("refused %+v, limits %q", bundle.Refused, bundle.Limits)
	}
	sub := bundle.Subscriptions.Items[0]
	var ids []string
	for _, d := range sub.RegistrationDefinitions.Items {
		ids = append(ids, d.ID)
	}
	if sub.RegistrationDefinitions.Status != StatusRead ||
		!slices.Equal(ids, []string{definitionID(sub1, "data"), definitionID(sub1, "idle"), definitionID(sub1, "operations")}) {
		t.Errorf("definitions %s %q", sub.RegistrationDefinitions.Status, ids)
	}
	wantAssigned := []RegistrationAssignment{
		{ID: assignmentID("/subscriptions/"+sub1, "operations-at-sub"), Scope: "/subscriptions/" + sub1, RegistrationDefinitionID: definitionID(sub1, "operations")},
		{ID: assignmentID(groupID(sub1, "data"), "data-at-group"), Scope: groupID(sub1, "data"), RegistrationDefinitionID: definitionID(sub1, "data")},
	}
	if sub.RegistrationAssignments.Status != StatusRead || !slices.Equal(sub.RegistrationAssignments.Items, wantAssigned) {
		t.Errorf("assignments %s %+v", sub.RegistrationAssignments.Status, sub.RegistrationAssignments.Items)
	}
	if groups := sub.ResourceGroups; groups.Status != StatusRead || groups.ReadWhole != 2 || groups.NotAsked != 0 || len(groups.Items) != 0 {
		t.Errorf("resource groups %+v", groups)
	}
	var named []string
	for _, role := range sub.RoleDefinitions {
		if role.Status != StatusRead || role.RoleName == nil {
			t.Fatalf("role %+v", role)
		}
		named = append(named, role.ID+" "+*role.RoleName)
	}
	if !slices.Equal(named, []string{roleReader + " Reader", roleContrib + " Contributor", roleAccess + " User Access Administrator"}) {
		t.Errorf("roles %q", named)
	}
}

// TestEachPrincipalIsANumberAndEachPolicyAFact: a definition's distinct
// principalIds, standing and eligible together and in any ASCII case, are
// numbered 1 to k in their sorted order; an eligible authorization keeps
// its recorded MFA, its maximum duration and how many approvers it names;
// and a definition managed by the bundle's own tenant is kept as ARM
// wrote it.
func TestEachPrincipalIsANumberAndEachPolicyAFact(t *testing.T) {
	s := newStand(t)
	delegated(s)
	bundle := collected(t, s)
	text := func(s string) *string { return &s }
	byName := map[string]RegistrationDefinition{}
	for _, d := range bundle.Subscriptions.Items[0].RegistrationDefinitions.Items {
		byName[d.ID[strings.LastIndex(d.ID, "/")+1:]] = d
	}
	ops := byName["operations"]
	wantAuthorizations := []Authorization{
		{RoleDefinitionID: roleReader, DelegatedRoleDefinitionIDs: []string{}, Principal: 1},
		{RoleDefinitionID: roleAccess, DelegatedRoleDefinitionIDs: []string{roleReader, roleContrib}, Principal: 1},
		{RoleDefinitionID: roleContrib, DelegatedRoleDefinitionIDs: []string{}, Principal: 2},
	}
	if !slices.EqualFunc(ops.Authorizations, wantAuthorizations, func(a, b Authorization) bool {
		return a.RoleDefinitionID == b.RoleDefinitionID && a.Principal == b.Principal && slices.Equal(a.DelegatedRoleDefinitionIDs, b.DelegatedRoleDefinitionIDs)
	}) {
		t.Errorf("operations' authorizations %+v", ops.Authorizations)
	}
	if want := []EligibleAuthorization{{RoleDefinitionID: roleContrib, Principal: 1, MultiFactorAuthProvider: text("None"), MaximumActivationDuration: text("PT8H")}}; !eligibleEqual(ops.EligibleAuthorizations, want) {
		t.Errorf("operations' eligible authorizations %+v", ops.EligibleAuthorizations)
	}
	if ops.ManagedByTenantID != managingTenant || ops.ManagedByTenantName == nil || *ops.ManagedByTenantName != "Fabrikam Ltd" {
		t.Errorf("operations' managing tenant %+v", ops)
	}
	data := byName["data"]
	if want := []EligibleAuthorization{{RoleDefinitionID: roleContrib, Principal: 1, MultiFactorAuthProvider: text("Azure"), MaximumActivationDuration: text("PT1H"), Approvers: 2}}; !eligibleEqual(data.EligibleAuthorizations, want) {
		t.Errorf("data's eligible authorizations %+v", data.EligibleAuthorizations)
	}
	if idle := byName["idle"]; idle.ManagedByTenantID != tenant || len(idle.Authorizations) != 1 || idle.Authorizations[0].Principal != 1 {
		t.Errorf("a definition the bundle's own tenant manages is %+v", idle)
	}
}

// TestOnlyAGUIDIsOnePrincipalInAnyCase: principalIds that are one GUID in
// two cases hold one number; two that are not GUIDs and differ only in
// case hold two, since nothing read says they are one principal, and
// numbering them as one would count fewer than the definition names.
func TestOnlyAGUIDIsOnePrincipalInAnyCase(t *testing.T) {
	s := newStand(t)
	whole(s)
	s.on(definitionsURI(sub1), ok(armPage("", armDefinition(sub1, "cases", managingTenant,
		`[`+armAuthorization("Ops-Team", "Jane Doe", roleReader)+`,`+armAuthorization("ops-team", "Omar Haddad", roleReader)+`,`+
			armAuthorization(principalOne, "Jane Doe", roleContrib)+`,`+armAuthorization(strings.ToUpper(principalOne), "Jane Doe", roleReader)+`]`, `[]`)))...)
	s.on(roleURI(sub1, roleReader), ok(armRole(sub1, roleReader, "Reader"))...)
	s.on(roleURI(sub1, roleContrib), ok(armRole(sub1, roleContrib, "Contributor"))...)
	var numbers []int
	for _, a := range collected(t, s).Subscriptions.Items[0].RegistrationDefinitions.Items[0].Authorizations {
		numbers = append(numbers, a.Principal)
	}
	if !slices.Equal(numbers, []int{1, 1, 2, 3}) {
		t.Errorf("principals numbered %v, not 1, 1, 2 and 3", numbers)
	}
}

func eligibleEqual(got, want []EligibleAuthorization) bool {
	return slices.EqualFunc(got, want, func(a, b EligibleAuthorization) bool {
		return a.RoleDefinitionID == b.RoleDefinitionID && a.Principal == b.Principal && compareValues(a.MultiFactorAuthProvider, b.MultiFactorAuthProvider) == 0 &&
			compareValues(a.MaximumActivationDuration, b.MaximumActivationDuration) == 0 && a.Approvers == b.Approvers
	})
}

// TestAnEligibleAuthorizationWithoutAPolicyNamesNoApprover: ARM may write
// no just-in-time access policy, which the collector keeps as no MFA, no
// duration and no approver, the reading that admits the most; a policy
// that is not an object is not read, and its authorization is not kept.
func TestAnEligibleAuthorizationWithoutAPolicyNamesNoApprover(t *testing.T) {
	for _, c := range []struct {
		name, policy string
		kept         bool
	}{
		{"absent", "null", true},
		{"a string", `"Azure"`, false},
		{"approvers not a list", `{"multiFactorAuthProvider":"Azure","managedByTenantApprovers":{"principalId":"` + approverOne + `"}}`, false},
		{"MFA not a string", `{"multiFactorAuthProvider":1}`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(definitionsURI(sub1), ok(armPage("", armDefinition(sub1, "jit", managingTenant, `[]`, `[`+armEligible(principalOne, "Jane Doe", roleContrib, c.policy)+`]`)))...)
			s.on(roleURI(sub1, roleContrib), ok(armRole(sub1, roleContrib, "Contributor"))...)
			bundle := collected(t, s)
			defs := bundle.Subscriptions.Items[0].RegistrationDefinitions
			if len(defs.Items) != 1 {
				t.Fatalf("definitions %+v", defs)
			}
			eligible := defs.Items[0].EligibleAuthorizations
			if !c.kept {
				if len(eligible) != 0 || defs.Status != StatusPartial || !hasLine(bundle.Limits, callRegistrationDefinitions+" for "+definitionID(sub1, "jit")+" answered 1 authorization") {
					t.Errorf("a policy that is not one gave %s %+v, limits %q", defs.Status, eligible, bundle.Limits)
				}
				return
			}
			if defs.Status != StatusRead || !eligibleEqual(eligible, []EligibleAuthorization{{RoleDefinitionID: roleContrib, Principal: 1}}) {
				t.Errorf("no policy gave %s %+v", defs.Status, eligible)
			}
		})
	}
}

func hasLine(lines []string, prefix string) bool {
	return slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, prefix) })
}

// TestNoPersonOfADelegationReachesTheBundle: every principalId, every
// principalIdDisplayName, every approver, the description, the
// definition's name and systemData are planted with people, and a
// refusal's message names one too; none of them is in the bundle.
func TestNoPersonOfADelegationReachesTheBundle(t *testing.T) {
	s := newStand(t)
	delegated(s)
	s.on(scopeAssignmentsURI(groupID(sub1, "ci")), reply{status: 403, body: armError("AuthorizationFailed",
		"The client 'jane@fabrikam.com' with object id '"+principalOne+"' does not have authorization to perform action 'Microsoft.ManagedServices/registrationAssignments/read'.")})
	text := encoded(t, collected(t, s))
	for _, person := range delegationPeople {
		if strings.Contains(strings.ToLower(text), strings.ToLower(person)) {
			t.Errorf("the bundle holds %+q:\n%s", person, text)
		}
	}
	for _, kept := range []string{"Fabrikam Ltd", `"principal": 2`, `"approvers": 2`} {
		if !strings.Contains(text, kept) {
			t.Errorf("the bundle lacks %+q", kept)
		}
	}
}

// TestEachDelegationListHasItsOwnStatus: a refusal of each list is that
// list's alone, named by its scope; a list ARM answered in part is
// partial with a line naming its scope after " for "; and a resource
// group not asked about, beyond the most a subscription holds, makes the
// list of resource groups partial, never one read whole.
func TestEachDelegationListHasItsOwnStatus(t *testing.T) {
	denied := reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")}
	subScope := "/subscriptions/" + sub1
	for _, c := range []struct {
		name   string
		script func(s *stand)
		check  func(t *testing.T, sub Subscription, b Bundle)
	}{
		{"definitions refused", func(s *stand) { s.on(definitionsURI(sub1), denied) }, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationDefinitions.Status != StatusRefused || len(sub.RegistrationDefinitions.Items) != 0 || len(sub.RoleDefinitions) != 0 ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool { return r.Call == callRegistrationDefinitions && r.On == sub1 }) ||
				sub.RegistrationAssignments.Status != StatusRead || len(sub.RegistrationAssignments.Items) != 2 {
				t.Errorf("%+v %+v", sub, b.Refused)
			}
		}},
		{"assignments at the subscription refused", func(s *stand) { s.on(scopeAssignmentsURI(subScope), denied) }, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationAssignments.Status != StatusPartial || len(sub.RegistrationAssignments.Items) != 1 ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool { return r.Call == callRegistrationAssignments && r.On == subScope }) {
				t.Errorf("%+v %+v", sub.RegistrationAssignments, b.Refused)
			}
		}},
		{"assignments at the subscription refused, and found at no resource group", func(s *stand) {
			s.on(scopeAssignmentsURI(subScope), denied)
			s.on(scopeAssignmentsURI(groupID(sub1, "data")), ok(armPage(""))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationAssignments.Status != StatusRefused || len(sub.RegistrationAssignments.Items) != 0 {
				t.Errorf("%+v", sub.RegistrationAssignments)
			}
		}},
		{"resource groups refused", func(s *stand) { s.on(groupsURI(sub1), denied) }, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.ResourceGroups.Status != StatusRefused || len(sub.ResourceGroups.Items) != 0 || len(sub.RegistrationAssignments.Items) != 1 ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool { return r.Call == callResourceGroups && r.On == sub1 }) {
				t.Errorf("%+v %+v", sub.ResourceGroups, b.Refused)
			}
		}},
		{"a resource group's assignments refused", func(s *stand) { s.on(scopeAssignmentsURI(groupID(sub1, "data")), denied) }, func(t *testing.T, sub Subscription, b Bundle) {
			want := []ResourceGroup{{groupID(sub1, "data"), ListStatus{StatusRefused}}}
			if sub.ResourceGroups.Status != StatusRead || sub.ResourceGroups.ReadWhole != 1 || !slices.Equal(sub.ResourceGroups.Items, want) || sub.RegistrationAssignments.Status != StatusRead ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool { return r.Call == callRegistrationAssignments && r.On == groupID(sub1, "data") }) {
				t.Errorf("%+v %+v", sub.ResourceGroups, b.Refused)
			}
		}},
		{"a role refused", func(s *stand) { s.on(roleURI(sub1, roleAccess), denied) }, func(t *testing.T, sub Subscription, b Bundle) {
			on := subScope + "/providers/Microsoft.Authorization/roleDefinitions/" + roleAccess
			if !slices.Contains(sub.RoleDefinitions, RoleDefinition{ID: roleAccess, Status: StatusRefused}) ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool {
					return r.Call == callRoleDefinition && r.On == on && r.Code == "AuthorizationFailed"
				}) {
				t.Errorf("%+v %+v", sub.RoleDefinitions, b.Refused)
			}
		}},
		{"a role answered as another", func(s *stand) { s.on(roleURI(sub1, roleAccess), ok(armRole(sub1, roleReader, "Reader"))...) }, func(t *testing.T, sub Subscription, b Bundle) {
			if !slices.Contains(sub.RoleDefinitions, RoleDefinition{ID: roleAccess, Status: StatusRefused}) ||
				!slices.ContainsFunc(b.Refused, func(r Refused) bool { return r.Call == callRoleDefinition && r.Code == unanswered }) {
				t.Errorf("%+v %+v", sub.RoleDefinitions, b.Refused)
			}
		}},
		{"a definition of another subscription", func(s *stand) {
			s.on(definitionsURI(sub1), ok(armPage("", idle, operations, dataDefinition, armDefinition(sub2, "elsewhere", managingTenant, `[]`, `[]`)))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationDefinitions.Status != StatusPartial || len(sub.RegistrationDefinitions.Items) != 3 ||
				!slices.Contains(b.Limits, callRegistrationDefinitions+" for "+sub1+" answered 1 registration definition that is not an object of a registration definition's id in that subscription, "+
					"a GUID managedByTenantId, a string or null managedByTenantName and a list of authorizations, so it is not kept") {
				t.Errorf("%s %q", sub.RegistrationDefinitions.Status, b.Limits)
			}
		}},
		{"a definition without authorizations", func(s *stand) {
			bare := strings.Replace(armDefinition(sub1, "bare", managingTenant, `[]`, `[]`), `"authorizations":[],`, "", 1)
			s.on(definitionsURI(sub1), ok(armPage("", idle, operations, dataDefinition, bare))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationDefinitions.Status != StatusPartial || len(sub.RegistrationDefinitions.Items) != 3 {
				t.Errorf("%s %+v", sub.RegistrationDefinitions.Status, sub.RegistrationDefinitions.Items)
			}
		}},
		{"a managing tenant's name that is not a string", func(s *stand) {
			numbered := strings.Replace(armDefinition(sub1, "numbered", managingTenant, `[]`, `[]`), `"managedByTenantName":"Fabrikam Ltd"`, `"managedByTenantName":7`, 1)
			s.on(definitionsURI(sub1), ok(armPage("", idle, operations, dataDefinition, numbered))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationDefinitions.Status != StatusPartial || len(sub.RegistrationDefinitions.Items) != 3 {
				t.Errorf("%s %+v", sub.RegistrationDefinitions.Status, sub.RegistrationDefinitions.Items)
			}
		}},
		{"an authorization without a principal", func(s *stand) {
			missing := armDefinition(sub1, "missing", managingTenant, `[{"roleDefinitionId":"`+roleReader+`"},`+armAuthorization(principalTwo, "Omar Haddad", roleReader)+`]`, `[]`)
			s.on(definitionsURI(sub1), ok(armPage("", idle, operations, dataDefinition, missing))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			kept := slices.IndexFunc(sub.RegistrationDefinitions.Items, func(d RegistrationDefinition) bool { return d.ID == definitionID(sub1, "missing") })
			if sub.RegistrationDefinitions.Status != StatusPartial || kept < 0 || len(sub.RegistrationDefinitions.Items[kept].Authorizations) != 1 ||
				!hasLine(b.Limits, callRegistrationDefinitions+" for "+definitionID(sub1, "missing")+" answered 1 authorization whose principalId") {
				t.Errorf("%s %q", sub.RegistrationDefinitions.Status, b.Limits)
			}
		}},
		{"an assignment of another subscription", func(s *stand) {
			other := "/subscriptions/" + sub2
			s.on(scopeAssignmentsURI(subScope), ok(armPage("", armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations")),
				armAssignment(other, "elsewhere", definitionID(sub2, "elsewhere"))))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.RegistrationAssignments.Status != StatusPartial || len(sub.RegistrationAssignments.Items) != 2 ||
				!hasLine(b.Limits, callRegistrationAssignments+" for "+subScope+" answered 1 registration assignment whose id is not") {
				t.Errorf("%s %q", sub.RegistrationAssignments.Status, b.Limits)
			}
		}},
		{"a resource group's list holding another's assignment", func(s *stand) {
			s.on(scopeAssignmentsURI(groupID(sub1, "ci")), ok(armPage("", armAssignment(groupID(sub1, "data"), "data-at-group", definitionID(sub1, "data"))))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			want := []ResourceGroup{{groupID(sub1, "ci"), ListStatus{StatusPartial}}}
			if sub.ResourceGroups.ReadWhole != 1 || !slices.Equal(sub.ResourceGroups.Items, want) || !hasLine(b.Limits, callRegistrationAssignments+" for "+groupID(sub1, "ci")+" answered 1 registration assignment") {
				t.Errorf("%+v %q", sub.ResourceGroups.Items, b.Limits)
			}
		}},
		{"resource groups not of the subscription", func(s *stand) {
			s.on(groupsURI(sub1), ok(armPage("", armGroup(sub1, "data"), armGroup(sub1, "ci"), armGroup(sub2, "elsewhere"), `{"id":"`+subScope+`"}`))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			if sub.ResourceGroups.Status != StatusPartial || sub.ResourceGroups.ReadWhole != 2 || len(sub.ResourceGroups.Items) != 0 ||
				!slices.Contains(b.Limits, callResourceGroups+" for "+sub1+" answered 2 resource groups whose id is not a resource group's in that subscription, so they are not kept") {
				t.Errorf("%+v %q", sub.ResourceGroups, b.Limits)
			}
		}},
		{"more resource groups than a subscription holds", func(s *stand) {
			var groups []string
			for i := range resourceGroupsRead + 1 {
				name := fmt.Sprintf("g%04d", i)
				groups = append(groups, armGroup(sub1, name))
				s.on(scopeAssignmentsURI(groupID(sub1, name)), ok(armPage(""))...)
			}
			s.on(groupsURI(sub1), ok(armPage("", groups...))...)
		}, func(t *testing.T, sub Subscription, b Bundle) {
			last := groupID(sub1, fmt.Sprintf("g%04d", resourceGroupsRead))
			if sub.ResourceGroups.Status != StatusPartial || sub.ResourceGroups.ReadWhole != resourceGroupsRead || len(sub.ResourceGroups.Items) != 0 ||
				!slices.Contains(b.Limits, callResourceGroups+" for "+sub1+" answered 981 resource groups, and a subscription holds at most 980, so the registration assignments of the 1 from "+last+" on, in the order of their IDs, are not read") {
				t.Errorf("%s %d %d %q", sub.ResourceGroups.Status, sub.ResourceGroups.ReadWhole, len(sub.ResourceGroups.Items), b.Limits)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStand(t)
			delegated(s)
			c.script(s)
			bundle := collected(t, s)
			if len(bundle.Subscriptions.Items) != 1 {
				t.Fatalf("subscriptions %+v, refused %+v", bundle.Subscriptions, bundle.Refused)
			}
			sub := bundle.Subscriptions.Items[0]
			c.check(t, sub, bundle)
			// A list refused is one refused before answering anything, so
			// none of a subscription's delegation lists says refused and
			// holds an item.
			for _, list := range []struct {
				name   string
				status string
				held   int
			}{
				{"registration_definitions", sub.RegistrationDefinitions.Status, len(sub.RegistrationDefinitions.Items)},
				{"registration_assignments", sub.RegistrationAssignments.Status, len(sub.RegistrationAssignments.Items)},
				{"resource_groups", sub.ResourceGroups.Status, sub.ResourceGroups.ReadWhole + sub.ResourceGroups.NotAsked + len(sub.ResourceGroups.Items)},
			} {
				if list.status == StatusRefused && list.held > 0 {
					t.Errorf("%s says refused and holds %d", list.name, list.held)
				}
			}
		})
	}
}

// resourceGroupsOf is the resource_groups member of the bundle's first
// subscription as encoded, decoded as any JSON, so that what a test holds
// is the bytes a reader of the bundle reads.
func resourceGroupsOf(t *testing.T, b Bundle) map[string]any {
	t.Helper()
	var decoded struct {
		Subscriptions struct {
			Items []struct {
				ResourceGroups map[string]any `json:"resource_groups"`
			} `json:"items"`
		} `json:"subscriptions"`
	}
	if err := json.Unmarshal([]byte(encoded(t, b)), &decoded); err != nil || len(decoded.Subscriptions.Items) == 0 {
		t.Fatalf("the bundle holds no subscription to read (%v)", err)
	}
	return decoded.Subscriptions.Items[0].ResourceGroups
}

// TestAResourceGroupReadWholeIsCountedAndNotListed: a resource group
// whose registration assignments ARM listed whole, holding none, says
// nothing an assignment found at it does not, so the bundle counts it
// rather than writing it: the most groups a subscription holds, each read
// whole, cost the bundle the digits of their count, not an item each,
// which in a tenant of many subscriptions would carry the bundle past the
// most the engine reads of one. A group whose list was refused or partial
// is still written, with its status.
func TestAResourceGroupReadWholeIsCountedAndNotListed(t *testing.T) {
	collect := func(groups int, refused string) (Bundle, string) {
		s := newStand(t)
		delegated(s)
		var listed []string
		for i := range groups {
			name := fmt.Sprintf("g%04d", i)
			listed = append(listed, armGroup(sub1, name))
			s.on(scopeAssignmentsURI(groupID(sub1, name)), ok(armPage(""))...)
		}
		if refused != "" {
			s.on(scopeAssignmentsURI(groupID(sub1, refused)), reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")})
		}
		s.on(groupsURI(sub1), ok(armPage("", listed...))...)
		b := collected(t, s)
		return b, encoded(t, b)
	}
	_, none := collect(0, "")
	most, all := collect(resourceGroupsRead, "")
	if grown := len(all) - len(none); grown >= 1024 {
		t.Errorf("%d resource groups read whole grew the bundle by %d bytes", resourceGroupsRead, grown)
	}
	if groups := resourceGroupsOf(t, most); groups["status"] != StatusRead || groups["read_whole"] != float64(resourceGroupsRead) ||
		groups["not_asked"] != float64(0) || fmt.Sprint(groups["items"]) != "[]" {
		t.Errorf("resource_groups is %v", groups)
	}
	one, _ := collect(3, "g0001")
	if groups := resourceGroupsOf(t, one); groups["read_whole"] != float64(2) || groups["not_asked"] != float64(0) ||
		fmt.Sprint(groups["items"]) != "[map[id:"+groupID(sub1, "g0001")+" registration_assignments:map[status:refused]]]" {
		t.Errorf("resource_groups is %v", groups)
	}
}

// TestNoResourceGroupIsAskedWhereNoDefinitionIs: Microsoft says "A
// registration definition is created at the subscription level for each
// delegated subscription, or in each subscription that contains a
// delegated resource group", and "Each registration assignment must
// reference a valid registration definition at the subscription level"
// (https://learn.microsoft.com/en-us/azure/lighthouse/concepts/architecture,
// read 2026-10-11). So in a subscription whose list of registration
// definitions was read whole and holds none, and whose list at its own
// scope answered no assignment, no resource group is delegated, and the
// assignments at its resource groups are not asked for: the groups are
// counted as not asked. Each other subscription has every group asked
// about: its definitions refused, or answered in part, or holding one, or
// an assignment answered at its scope against Microsoft's words.
func TestNoResourceGroupIsAskedWhereNoDefinitionIs(t *testing.T) {
	denied := reply{status: 403, body: armError("AuthorizationFailed", "The client has no authorization.")}
	subScope := "/subscriptions/" + sub1
	for _, c := range []struct {
		name   string
		script func(s *stand)
		asked  bool
	}{
		{"definitions read whole holding none", func(s *stand) {}, false},
		{"definitions refused", func(s *stand) { s.on(definitionsURI(sub1), denied) }, true},
		{"definitions answered in part", func(s *stand) {
			s.on(definitionsURI(sub1), ok(armPage("", armDefinition(sub2, "elsewhere", managingTenant, `[]`, `[]`)))...)
		}, true},
		{"a definition", func(s *stand) {
			s.on(definitionsURI(sub1), ok(armPage("", armDefinition(sub1, "idle", managingTenant, `[`+armAuthorization(principalOne, "Jane Doe", roleReader)+`]`, `[]`)))...)
			s.on(roleURI(sub1, roleReader), ok(armRole(sub1, roleReader, "Reader"))...)
		}, true},
		{"an assignment at the subscription's scope", func(s *stand) {
			s.on(scopeAssignmentsURI(subScope), ok(armPage("", armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations"))))...)
		}, true},
		{"an assignment at the subscription's scope that is not kept", func(s *stand) {
			s.on(scopeAssignmentsURI(subScope), ok(armPage("", armAssignment("/subscriptions/"+sub2, "elsewhere", definitionID(sub2, "elsewhere"))))...)
		}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(groupsURI(sub1), ok(armPage("", armGroup(sub1, "data"), armGroup(sub1, "ci")))...)
			if c.asked {
				for _, group := range []string{"ci", "data"} {
					s.on(scopeAssignmentsURI(groupID(sub1, group)), ok(armPage(""))...)
				}
			}
			c.script(s)
			b := collected(t, s)
			want := 0
			if c.asked {
				want = 1
			}
			for _, group := range []string{"ci", "data"} {
				if n := s.count(scopeAssignmentsURI(groupID(sub1, group))); n != want {
					t.Errorf("the assignments at %s were asked %d times, not %d", group, n, want)
				}
			}
			groups := resourceGroupsOf(t, b)
			counts := []any{groups["read_whole"], groups["not_asked"]}
			if wantCounts := []any{float64(0), float64(2)}; c.asked {
				wantCounts = []any{float64(2), float64(0)}
				if !slices.Equal(counts, wantCounts) {
					t.Errorf("read_whole and not_asked are %v, not %v", counts, wantCounts)
				}
			} else if !slices.Equal(counts, wantCounts) || groups["status"] != StatusRead || fmt.Sprint(groups["items"]) != "[]" {
				t.Errorf("resource_groups is %v", groups)
			}
		})
	}
}

// TestDelegationListsArePagedByNextLink: each of the three lists is read
// through every page ARM gives.
func TestDelegationListsArePagedByNextLink(t *testing.T) {
	s := newStand(t)
	delegated(s)
	subScope := "/subscriptions/" + sub1
	page := func(uri string) string { return uri + "&%24skiptoken=2" }
	s.on(definitionsURI(sub1), ok(armPage(s.base+page(definitionsURI(sub1)), idle, operations))...)
	s.on(page(definitionsURI(sub1)), ok(armPage("", dataDefinition))...)
	s.on(scopeAssignmentsURI(subScope), ok(armPage(s.base+page(scopeAssignmentsURI(subScope))))...)
	s.on(page(scopeAssignmentsURI(subScope)), ok(armPage("", armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations"))))...)
	s.on(groupsURI(sub1), ok(armPage(s.base+page(groupsURI(sub1)), armGroup(sub1, "data")))...)
	s.on(page(groupsURI(sub1)), ok(armPage("", armGroup(sub1, "ci")))...)
	sub := collected(t, s).Subscriptions.Items[0]
	if len(sub.RegistrationDefinitions.Items) != 3 || len(sub.RegistrationAssignments.Items) != 2 || sub.ResourceGroups.ReadWhole != 2 || len(sub.ResourceGroups.Items) != 0 ||
		sub.RegistrationDefinitions.Status != StatusRead || sub.RegistrationAssignments.Status != StatusRead || sub.ResourceGroups.Status != StatusRead {
		t.Errorf("paged lists gave %+v", sub)
	}
	for _, uri := range []string{page(definitionsURI(sub1)), page(scopeAssignmentsURI(subScope)), page(groupsURI(sub1))} {
		if n := s.count(uri); n != 1 {
			t.Errorf("%s asked %d times", uri, n)
		}
	}
}

// TestAnAssignmentAtBothScopesIsOneAssignment: ARM may give a resource
// group's assignment at the subscription's scope too; it is kept once,
// with no line and every list read. One ID whose answers assign two
// definitions is a line and a partial list, since keeping either loses
// the other.
func TestAnAssignmentAtBothScopesIsOneAssignment(t *testing.T) {
	subScope := "/subscriptions/" + sub1
	group := groupID(sub1, "data")
	for _, c := range []struct {
		name, assigns string
		differs       bool
	}{
		{"the same definition", definitionID(sub1, "data"), false},
		{"the same definition in another case", strings.ToUpper(definitionID(sub1, "data")), false},
		{"another definition", definitionID(sub1, "idle"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newStand(t)
			delegated(s)
			s.on(scopeAssignmentsURI(subScope), ok(armPage("", armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations")),
				armAssignment(group, "data-at-group", c.assigns)))...)
			bundle := collected(t, s)
			sub := bundle.Subscriptions.Items[0]
			if len(sub.RegistrationAssignments.Items) != 2 || sub.ResourceGroups.ReadWhole != 2 || len(sub.ResourceGroups.Items) != 0 {
				t.Fatalf("assignments %+v, groups %+v", sub.RegistrationAssignments, sub.ResourceGroups)
			}
			line := callRegistrationAssignments + " for " + subScope + " answered the registration assignment " + assignmentID(group, "data-at-group") +
				" at more than one scope, assigning a different registration definition at each, so one of its answers is kept and the others are not"
			if !c.differs {
				if sub.RegistrationAssignments.Status != StatusRead || !slices.Equal(bundle.Limits, []string{seenSubscriptions}) {
					t.Errorf("one assignment at two scopes gave %s, limits %q", sub.RegistrationAssignments.Status, bundle.Limits)
				}
				return
			}
			if sub.RegistrationAssignments.Status != StatusPartial || !slices.Contains(bundle.Limits, line) {
				t.Errorf("two definitions for one assignment gave %s, limits %q", sub.RegistrationAssignments.Status, bundle.Limits)
			}
		})
	}
}

// TestManagedByTenantsIsKeptAsACrossCheck: the tenants ARM's list of
// subscriptions names, once each in any ASCII case and sorted, the first
// spelling in byte order kept, beside any definition; an entry that is not
// a tenant is a line and a partial list.
func TestManagedByTenantsIsKeptAsACrossCheck(t *testing.T) {
	s := newStand(t)
	whole(s)
	managed := strings.Replace(armSubscription(sub1, tenant, "production"), `"managedByTenants":[]`,
		`"managedByTenants":[{"tenantId":"`+managingTenant+`"},{"tenantId":"`+otherTenant+`"},{"tenantId":"`+strings.ToUpper(managingTenant)+`"},{"tenantId":7}]`, 1)
	s.on(subsURI, ok(armPage("", managed))...)
	bundle := collected(t, s)
	if got := bundle.Subscriptions.Items[0].ManagedByTenants; !slices.Equal(got, []ManagedByTenant{{strings.ToUpper(managingTenant)}, {otherTenant}}) {
		t.Errorf("managedByTenants %+v", got)
	}
	if bundle.Subscriptions.Status != StatusPartial || !slices.Contains(bundle.Limits, callSubscriptions+" answered for the subscription "+sub1+
		" managedByTenants holding 1 entry that is not an object of a GUID tenantId, so it is not kept") {
		t.Errorf("%s %q", bundle.Subscriptions.Status, bundle.Limits)
	}
}

// TestTheSameDelegationsGiveTheSameBytes: the delegated tenant answered
// in any order, its calls finishing in any order, gives one bundle.
func TestTheSameDelegationsGiveTheSameBytes(t *testing.T) {
	var first string
	for seed := range uint64(8) {
		s := newStand(t)
		delegated(s)
		random := rand.New(rand.NewPCG(seed, 1))
		shuffle := func(items ...string) []string {
			random.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
			return items
		}
		subScope := "/subscriptions/" + sub1
		s.on(definitionsURI(sub1), ok(armPage("", shuffle(idle, operations, dataDefinition)...))...)
		s.on(scopeAssignmentsURI(subScope), ok(armPage("", shuffle(armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations")),
			armAssignment(groupID(sub1, "data"), "data-at-group", definitionID(sub1, "data")))...))...)
		s.on(groupsURI(sub1), ok(armPage("", shuffle(armGroup(sub1, "data"), armGroup(sub1, "ci"))...))...)
		s.jitter = rand.New(rand.NewPCG(seed, 2))
		text := encoded(t, collected(t, s))
		if seed == 0 {
			first = text
			continue
		}
		if text != first {
			t.Fatalf("seed %d gives other bytes:\n%s\nthan seed 0:\n%s", seed, text, first)
		}
	}
}

// TestARepeatedDefinitionOrSubscriptionKeepsOneAnswerInEitherOrder: ARM
// may answer one registration definition, or one subscription, twice with
// different bodies; one answer is kept, with a line saying the others are
// not, and which one is kept is the same in whichever order ARM gave
// them, so the same answers give the same bytes.
func TestARepeatedDefinitionOrSubscriptionKeepsOneAnswerInEitherOrder(t *testing.T) {
	reads := `[` + armAuthorization(principalOne, "Jane Doe", roleReader) + `]`
	eligible := func(duration string) string {
		return `[` + armEligible(principalOne, "Jane Doe", roleContrib, armPolicy("Azure", duration)) + `]`
	}
	definition := armDefinition(sub1, "twice", managingTenant, reads, eligible("PT1H"))
	unmanaged := armSubscription(sub1, tenant, "production")
	definitions := func(s *stand, first, second string) {
		delegated(s)
		s.on(definitionsURI(sub1), ok(armPage("", first, second))...)
	}
	for _, c := range []struct {
		name   string
		script func(s *stand, first, second string)
		one    string
		two    string
	}{
		{"a definition of another managing tenant", definitions, definition, armDefinition(sub1, "twice", otherTenant, reads, eligible("PT1H"))},
		{"a definition naming its managing tenant otherwise", definitions, definition,
			strings.Replace(definition, `"managedByTenantName":"Fabrikam Ltd"`, `"managedByTenantName":null`, 1)},
		{"a definition of other authorizations", definitions, definition,
			armDefinition(sub1, "twice", managingTenant, `[`+armAuthorization(principalOne, "Jane Doe", roleContrib)+`]`, eligible("PT1H"))},
		{"a definition of other eligible authorizations", definitions, definition, armDefinition(sub1, "twice", managingTenant, reads, eligible("PT8H"))},
		{"a subscription", func(s *stand, first, second string) {
			whole(s)
			s.on(subsURI, ok(armPage("", first, second))...)
		}, unmanaged, strings.Replace(unmanaged, `"managedByTenants":[]`, `"managedByTenants":[{"tenantId":"`+managingTenant+`"}]`, 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			var texts []string
			for _, order := range [][2]string{{c.one, c.two}, {c.two, c.one}} {
				s := newStand(t)
				c.script(s, order[0], order[1])
				b := collected(t, s)
				if !slices.ContainsFunc(b.Limits, func(line string) bool { return strings.Contains(line, "more than once, so one of its answers is kept") }) {
					t.Errorf("no line says an answer was given twice: %q", b.Limits)
				}
				texts = append(texts, encoded(t, b))
			}
			if texts[0] != texts[1] {
				t.Errorf("the same answers in two orders give two bundles:\n%s\nand\n%s", texts[0], texts[1])
			}
		})
	}
}

// TestANameInsideADelegationsIDLeavesItWhole: a person signed in whose
// names stand inside a definition's ID, an assignment's ID, a resource
// group's and the subscription's scope is taken out of Microsoft's words,
// and never out of those in a limit line, since the engine finds the list
// a limit is about by what follows " for ".
func TestANameInsideADelegationsIDLeavesItWhole(t *testing.T) {
	s := newStand(t)
	delegated(s)
	subScope, group := "/subscriptions/"+sub1, groupID(sub1, "data")
	unnamed := strings.Replace(operations, `{"principalId":"`+principalTwo+`",`, `{`, 1)
	s.on(definitionsURI(sub1), ok(armPage("", idle, unnamed, dataDefinition))...)
	twice := armAssignment(subScope, "operations-at-sub", definitionID(sub1, "operations"))
	s.on(scopeAssignmentsURI(subScope), ok(armPage("", twice, twice))...)
	s.on(scopeAssignmentsURI(group), ok(armPage("", armAssignment(group, "data-at-group", definitionID(sub1, "data")),
		armAssignment(groupID(sub1, "ci"), "elsewhere", definitionID(sub1, "data"))))...)
	s.on(groupsURI(sub1), ok(armPage("", armGroup(sub1, "data")))...)
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		person := jwt(map[string]any{"aud": string(resource), "tid": tenant, "name": "data operations", "given_name": "data", "family_name": "operations", "nickname": "scriptions"})
		return Token{AccessToken: person, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	s.on(roleURI(sub1, roleReader), reply{status: 403, body: armError("AuthorizationFailed", "data operations may not read the role.")})
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		callRegistrationDefinitions + " for " + definitionID(sub1, "operations") + " answered 1 authorization whose principalId or roleDefinitionId is not a string, or whose just-in-time access policy is not one, so it is not kept",
		callRegistrationAssignments + " for " + subScope + " answered the registration assignment " + assignmentID(subScope, "operations-at-sub") + " more than once, so one of its answers is kept and the others are not",
		callRegistrationAssignments + " for " + group + " answered 1 registration assignment whose id is not a registration assignment's at that scope or whose registrationDefinitionId is not a string, so it is not kept",
	} {
		if !slices.Contains(bundle.Limits, want) {
			t.Errorf("limits\n%s\nlack\n%s", strings.Join(bundle.Limits, "\n"), want)
		}
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "(removed) may not read the role." {
		t.Errorf("refused %+v", bundle.Refused)
	}
}
