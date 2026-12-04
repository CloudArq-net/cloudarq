package azure

// RoleActions are the actions of the Azure role a read of Azure Resource
// Manager is made with, in the order the README's JSON lists them. Each is
// written as Microsoft's "Azure permissions" pages write it
// (https://learn.microsoft.com/en-us/azure/role-based-access-control/permissions/management-and-governance,
// .../permissions/identity and .../permissions/containers, read
// 2026-10-11), and each is a read, which Microsoft defines as a GET ("read
// | Enables read actions (GET).",
// https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions,
// read 2026-10-11), so the role lets its holder change nothing. It holds no
// NotActions, DataActions or NotDataActions.
//
// Each action is that of a call the collector makes, or is held for a read
// it does not make. role_test.go asks the collector to read a stand-in for
// Microsoft that answers every list, maps every URL it asked to the action
// that lets it, and names, with the read it is held for, each action of the
// role that no call needs; an action that is neither fails it. The README
// gives the role as JSON, which a test holds to this list, and the line a
// partial read ends on names its actions from it.
var RoleActions = []string{
	"Microsoft.Resources/subscriptions/read",
	"Microsoft.Resources/subscriptions/resourceGroups/read",
	"Microsoft.ManagedIdentity/userAssignedIdentities/read",
	"Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read",
	"Microsoft.Authorization/roleDefinitions/read",
	"Microsoft.Authorization/roleAssignments/read",
	"Microsoft.ManagedServices/registrationDefinitions/read",
	"Microsoft.ManagedServices/registrationAssignments/read",
	"Microsoft.Management/managementGroups/descendants/read",
	"Microsoft.ContainerService/managedClusters/read",
}

// GraphPermissions are the Microsoft Graph application permissions a read
// is made with when the collector signs in as an application. Of them, a
// call of the collector needs Application.Read.All,
// AgentIdentityBlueprint.Read.All and AgentIdentity.Read.All, the least
// privileged permission Microsoft's page for each call names, which
// role_test.go holds every Graph call the collector makes to; no call
// needs Policy.Read.All, Policy.Read.PermissionGrant or
// CrossTenantInformation.ReadBasic.All, which the set holds for reads the
// collector does not make. The set also holds one of
// ConsentGrantPermissions.
var GraphPermissions = []string{
	"Application.Read.All",
	"Policy.Read.All",
	"Policy.Read.PermissionGrant",
	"CrossTenantInformation.ReadBasic.All",
	"AgentIdentity.Read.All",
	"AgentIdentityBlueprint.Read.All",
}

// ConsentGrantPermissions are the two permissions one of which the set
// holds for listing a service principal's delegated permission grants;
// which of them is not decided yet. Documented, Directory.Read.All, is the
// least privileged permission Microsoft's page for that list names
// ("Application | Directory.Read.All | DelegatedPermissionGrant.ReadWrite.All, Directory.ReadWrite.All",
// https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-oauth2permissiongrants?view=graph-rest-1.0,
// read 2026-10-11), as it is on the page for listing every grant in the
// tenant
// (https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list?view=graph-rest-1.0,
// read 2026-10-11). Narrower, DelegatedPermissionGrant.Read.All, "Allows
// the app to read all delegated permission grants, without a signed-in
// user." (https://learn.microsoft.com/en-us/graph/permissions-reference,
// read 2026-10-11), and neither page names it; whether it reads those lists
// is being checked.
var ConsentGrantPermissions = struct{ Documented, Narrower string }{
	Documented: "Directory.Read.All",
	Narrower:   "DelegatedPermissionGrant.Read.All",
}
