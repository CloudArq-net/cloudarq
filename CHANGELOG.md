# Changelog

## v0.8.0

AWS: `ForAnyValue:StringEquals` and `ForAnyValue:StringLike` on a condition key AWS documents as
multivalued, as a Cognito identity pool's `amr`, and a pasted token's claim written as a list
where its issuer's tokens may carry several values; what explain says of a grant of another kind
than the caller; each bound named only where it can narrow a grant the rings place, an identity
pool's providers named as its own account's, and resource control policies left out where a
scan's bundle shows they do not apply; and a condition key's name in a pasted token, read as AWS
reads it.

- **ForAnyValue on a multivalued key.** The set is the values one of the request's values must
  take, and a request without the key is outside it, in an Allow and in a Deny: AWS gives both
  operators as "At least one condition key value in the request must match one of the values in
  your policy". The grant's sentence and its way say `amr` includes the value, and the row reads
  "one of its values:" before its words. Any other operator under `ForAnyValue`, `ForAnyValue` on
  a key AWS does not document as multivalued, and two `ForAnyValue` conditions on one claim, each
  of which a different value may meet, stay not evaluated, with a note that says which. A Deny
  that shuts an identity pool's guests out on `amr` is now applied; the role's Allow stays at
  anyone, unknown, since which providers a pool trusts and whether it admits guests is not read.
- **A list in a token.** `--token` reads a claim written as a list of strings, on a claim the
  census records the issuer's tokens may carry with several values, as the values it carries,
  for a key read from `ForAnyValue`: one of them in the set meets the condition, and none misses
  it. A token without the claim fails it, and explain says the grant requires one of its values
  to be the value, as it says for a list that misses. A list on any other claim, an empty list,
  one holding anything but strings, and a list under an operator without a set prefix stay not
  evaluated. The token the admits view prints carries such a claim as a list of its one value,
  as `"amr": ["unauthenticated"]`, and explain recognises it as the grant's own.
- **A grant of another kind.** explain says what a grant trusts where the caller is of another
  kind, and never a claim the caller cannot carry. A token that names its issuer, against a grant
  of an AWS principal, a service or a SAML provider, read "grant 1 rejects it on iss", and reads
  "grant 1 trusts only AWS principals". A token that names no issuer and carries
  `aws:principalaccount`, `aws:principalarn` or `aws:principalorgid`, as the admits view's token
  for an AWS principal's grant does, is read as an AWS principal's, which a grant of an identity
  provider, a service or a SAML provider does not admit: it read "grant 2 rejects it on aud", and
  a grant of a provider or a service with no condition admitted it; it reads "grant 2 trusts only
  tokens from GitHub". The grant's heading says the same, and its sentence through which action
  each assumes a role. A Deny of another kind does not refuse the caller, and no longer may.
  `excludes` stays `iss` for a token, which carries one, and is null for an AWS principal's.
- **Each bound where it can apply.** The line of bounds beside the rings named the organisation's
  resource control policies, the calling accounts' service control policies and this account's
  identity providers whatever the grants were, so a policy trusting only GitHub's provider named
  service control policies, which affect only the principals of an organisation's accounts, and a
  policy trusting only Google named this account's identity providers, which its grant is not read
  through. Each is now named only where it can narrow a grant the rings place. Resource control
  policies stay on every answer to a policy read alone: STS supports them, and they apply to the role an assumption
  authorises. Service control policies, and a new bound, `caller-permissions`, "each caller's own
  policies", are named where a grant may admit an AWS principal: a Deny in a caller's own policies
  refuses it in any account, a permissions boundary or session policy that does not allow it
  refuses a role named as a principal by its ARN, and a caller in another account, or one a grant
  admits by naming its account, must also be allowed by its own identity-based policies, so
  "admitted by grant 1" is true of the trust policy alone. This account's identity providers are
  named where a grant trusts a SAML provider, an OIDC provider written as the account's, a `*` a
  token or a SAML sign-in may be presented through, or a principal the parser does not model; a
  grant of `accounts.google.com`, `graph.facebook.com` or `www.amazon.com`, providers AWS builds
  in, written by its name, is read through none of them. A line of one bound reads "This can
  narrow the rings and was not read:", in an Azure answer too.
- **An identity pool's own account.** A grant of `cognito-identity.amazonaws.com` named this
  account's identity providers, but a pool reads OIDC and SAML sign-ins through the IAM identity
  providers of its own account, and a pool in another account can assume a role whose trust policy
  enforces the `aud` condition: "in basic authentication, where your application composes the
  `AssumeRoleWithWebIdentity` request, your application can request to assume a role in a different
  account. Your cross-account assume role request will fail, though, if the destination role has a
  legacy trust policy that doesn't enforce the `aud` condition"
  (https://docs.aws.amazon.com/cognito/latest/developerguide/iam-roles.html). A pool id names a
  region and no account, so the bound is now `pool-identity-providers`, "the identity providers of
  each identity pool's account", named beside this account's only where another grant needs them
  or the pool is written as an OIDC provider's ARN, which names a provider of the account the ARN
  names.
- **Resource control policies where a bundle shows they apply.** A scan's answer named the
  organisation's resource control policies on every role, though AWS says they do not reach a
  service-linked role ("the service-linked role's trust policy is also not impacted by RCPs"), a
  resource in the management account ("They have no effect on resources in the management
  account") or an account outside the organization (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html).
  Where the bundle records the role as AWS's for one of its services, its account as the
  Organization's management account, or its account as in no Organization, the answer says so in
  a new field, `rcpsDoNotApply` (`service-linked-role`, `management-account`, `not-a-member`), and
  its bounds no longer name them; the three service-linked roles of a scan answer with no line of
  bounds at all. Where the bundle does not read the Organization, was refused it, or lists no path,
  the bound stays. A re-mark says the bound again from the field it keeps, never from the bounds
  kept. It declines an answer whose field is none of the three; one that says
  `service-linked-role` beside a finding, or of grants that are not one service's alone with one
  that admits; and one whose findings say otherwise of where the role is. Where an answer keeps no
  finding, nothing in it shows where its role is, so `management-account` and `not-a-member` are
  taken as kept, as is `service-linked-role` of a role at "/" trusting one service alone.
- **A key's name in a token.** AWS reads a condition key's name without regard to case: "Context
  key names are not case-sensitive". A payload that describes an AWS principal by
  `aws:PrincipalAccount`, as policies write the key, read "Not admitted: one claim short of grant
  1" against a grant to that account, was not refused by a Deny of the account, and was admitted
  by a grant of GitHub's provider with no condition. It is now admitted by the account's grant,
  refused by the Deny, and read as an AWS principal's, which the provider's grant does not admit.
  A token's claim names are case-sensitive, and AWS does not say whether it reads a claim written
  in another case, as `SUB` for `sub`. Such a claim, a key carried twice in two cases, as
  `aws:PrincipalAccount` beside `AWS:principalaccount`, and a name that is the key only if a letter
  outside ASCII folds onto another leave the key not evaluated where their values disagree, and
  settle it where they agree; a key every one of them fails is rejected, and the sentence names
  each. What kind of principal a token describes, and its issuer, are read the same way: a token
  whose issuer is written `Iss`, or `ISS` beside `iss`, or whose `aws:PrincipalAccount` is written
  only with a letter outside ASCII, was admitted, refused or rejected on its issuer or its kind
  where a reading AWS may take decides otherwise. Its iss row is now not evaluated there, so an
  Allow may admit it and a Deny may refuse it.
- **The WebAssembly build** is 400,633 bytes brotli, built by `web/engine/build.sh` from its tag,
  7,791 bytes more than v0.7.0's 392,842; its budget is 410,000 bytes brotli, where it was 400,000.

## v0.7.0

Microsoft Entra: who can sign in as an application or a user-assigned managed identity through
its federated identity credentials, one door at a time or a whole tenant from a bundle, which
applications are agentIdentityBlueprint objects, whose credentials also open every agentIdentity
they created, and, for each application another organisation registered in a tenant, the tenant
that holds its credentials and what it was granted there. Google
Cloud: who can obtain a federated token through one workload identity pool's providers, a
collector for a project, and from its bundle who can act as each of a project's service accounts
and who can hold a role on each of its resources that binds a pool's principal. AWS: `--narrow`,
which narrows a way in of your own to the runs you name and proves it on the policy read again;
the SAML provider an account's IAM Identity Center roles trust, recognised as yours in its bundle;
`remarks` on the owners whose name or id may pass to another; and a named outsider, unknown, where
an owner's name in another letter case, a constraint not read, or an id a grant writes leaves in
doubt whether the owner is yours.

- **One door's credentials.** `cloudarq admits --dialect azure <file>` reads the federated
  identity credentials of one application or user-assigned managed identity, one or a list, as
  Microsoft Graph or Azure Resource Manager returns them, and answers who can sign in as it
  through them, one grant per credential, in the same rings. `--dialect aws`, the default, is
  the command without the flag, byte for byte. The answer is answer `v` 2, with
  `"dialect": "azure"` written last, since its statements, its `sid` and a proven fix mean
  something else than in an AWS answer; an answer with no `dialect` read an AWS trust policy,
  and stays `v` 1. Each of `document.statements` locates a credential, whose name is its `sid`,
  and a claim's `written` names the member that writes it. A credential whose issuer was not
  read is placed with anyone, its principal not modelled. `bounds` gains the value
  `conditional-access`: the Conditional Access policies for workload identities, which can
  refuse an application's token requests and were not read; a managed identity's answer does not
  carry it. The way in through a credential pinned to named owners has a fix that deletes the
  credential, never `proven` for a document handed alone, which is not known to hold every
  credential of its door; it is proven only for a door of a bundle that read every one of its
  credentials whole, when the engine answered the door again without it and every check held,
  and carries no `edit`, since the change is made in Entra. A list that names a next page is
  refused: the credentials on the pages it does not hold could let anyone in. So is one whose
  `@odata.count` is not the number it holds or that carries an annotation the engine does not
  know, and a document that holds a member of an AWS trust policy or of a Google Cloud provider.
  A credential with a member the engine does not know says that who it admits is not known, and
  names the member. `--token` takes no
  `--dialect azure`, and `--bundle` takes no `--dialect`; either is exit code 2.
- **One Google Cloud pool's providers.** `cloudarq admits --dialect gcp <file>` reads the
  providers of one workload identity pool, one, a list, or the page Google's list method returns
  with no `nextPageToken`, and answers who can obtain a federated token through them, one grant
  per provider, in the same rings. The answer is answer `v` 2, as an Azure answer is, with
  `"pool"` and then `"dialect": "gcp"` written last. `pool` holds the pool's `name`, as every
  provider's name spells it, empty when a provider names none, and a sentence saying that any
  other provider of the pool is not in the document, and that a federated token reaches only what
  allow policies grant the pool's principals, less what deny policies and Principal Access
  Boundary policies keep from them, none of which the document holds, so what it reaches is not
  answered. Each of `document.statements` locates a provider, whose name is its `sid`, and a
  claim's `written` names the provider's member that may state it. `bounds` gains the value
  `pool-state`, whether the pool is disabled or deleted, which every such answer with rings names
  as not read; `bounds` names only what can narrow who obtains a token, never what the token
  reaches. No fix is proven: each is named in words, an
  `attributeCondition` that no longer admits the population, and says that disabling or
  soft-deleting a provider is no revocation. A provider of AWS shows no token, since it takes a
  signed GetCallerIdentity request; its sentence says it admits AWS principals. Providers of more
  than one pool, a page that carries a `nextPageToken`, and an allow policy handed alone, as
  `getIamPolicy` returns it or inside Cloud Asset's search results, are refused, exit code 1, the
  policy in words saying that a policy names who is bound to a role, not who a provider admits.
  `--token` takes no `--dialect` but `aws`, and a `--dialect` value the command does not read is
  refused, exit code 2, naming the three it reads: "the dialects read are aws, azure and gcp".
- **A whole Entra tenant.** `cloudarq-collect azure [--tenant <tenant ID>]` reads the tenant
  the Azure CLI is signed in to, with access tokens from that sign-in: its application
  registrations and their federated identity credentials from Microsoft Graph, and the
  user-assigned managed identities of each subscription Azure Resource Manager lists, with
  theirs. It never asks for an application's client secrets or certificates. It writes one
  bundle, `cloudarq.collect/v1` with `"provider": "azure"`. A call Microsoft refuses is written
  with Microsoft's code and message, but for the person who made it, and the list or door it
  was about is marked `refused` or `partial`, never written as empty. What the engine would
  refuse a whole bundle for is left out instead, with a line in `limits` and its list marked
  `partial`: an application or subscription whose ID is not a GUID, an identity whose
  resource ID is not in the subscription that listed it, any of them listed twice, and a
  credential that is not an object or names another identity. Resource Manager lists only the
  subscriptions the sign-in has been granted access to, so a list of subscriptions it answered
  is `partial` too, with a line saying so, and a run that writes a bundle exits 3.
- **agentIdentityBlueprint objects in a tenant's bundle.** `cloudarq-collect azure` also reads
  Graph's list of agentIdentityBlueprint objects
  (`/v1.0/applications/microsoft.graph.agentIdentityBlueprint`) and its list of agentIdentity
  objects (`/v1.0/servicePrincipals/microsoft.graph.agentIdentity`), each under `$select` and
  every page, and writes them as `agent_identity_blueprints` (`status`, and each item's `id` and
  `appId`) and `agent_identities` (`status`, and each item's `id` and
  `agentIdentityBlueprintId`, the appId of the blueprint it was created from, not its object
  ID), between `applications` and `subscriptions`; no display name, which
  is free text, and no sponsor is kept. An application keeps the `@odata.type` Graph wrote on it,
  when it is a string. An application the list of blueprints names, whole or in part, by object
  ID or appId, that an agentIdentity listed names as its blueprint by its appId, or whose type is
  `#microsoft.graph.agentIdentityBlueprint`, has its credentials read at
  `/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials`,
  the path Microsoft documents for a blueprint's; every other application's are read where they
  were, and a refusal on either path is that door's, never a reason to ask at the other. A
  blueprint the list names by neither its object ID nor its appId among the applications Graph
  listed, which Microsoft says that list also returns, is a door not read: `applications` is then
  `partial`, unless it was refused, with a line in `limits` naming the blueprint. An item
  the engine would refuse is left out with a line in `limits`, as for the other lists. The line
  on standard error that counts what was read names the applications known to be blueprints and
  the agentIdentity objects listed, and the line a partial read ends on names
  `AgentIdentityBlueprint.Read.All` and `AgentIdentity.Read.All`, the least privileged
  permissions Microsoft's pages give for the three new calls. `cloudarq admits --bundle` reads
  both lists as strictly as the others, and a bundle without them, an older collector's, as not
  read, never as empty. An application is an agentIdentityBlueprint when the list of them, its
  type or an agentIdentity listed says so, and is known not to be one only when the list of
  blueprints was read whole and none of the three says so. A blueprint is a door of the new kind `agent-identity-blueprint`: who can sign in as
  it is answered from the same credentials by the same rules as an application's, in a
  blueprint's words, with "Conditional Access policies that target this blueprint" as its bound,
  and a proven fix deletes a credential "from this blueprint". Its door adds `agent_identities`
  (`status`: `read`, `refused`, `partial`, or `absent` where the bundle holds no such list; and
  `ids`, always written: those it created where the list was read whole, and `[]` otherwise, so
  `[]` means none only beside `read`) and `reach`, sentences with their
  spans, which the text prints above the answer: that whoever can sign in as it can also obtain
  tokens as each agentIdentity it created, since those hold no credentials of their own; which of
  this tenant's it created, by ID where the list was read whole, "not listed" otherwise, the
  list's why said once in `service_principals` for every door that refers to it; where its
  `signInAudience` is not `AzureADMyOrg`, or was not read, that those it created in other tenants
  are never readable from this one; and that each one's agentUser account is opened too, and
  agentUser objects are not read. An application not known to be a blueprint or not is answered
  as before, with one sentence in `reach` saying so and referring to
  `service_principals`, whose sentences say once, for every such door, why the list of blueprints
  was not read whole; one known not to be is answered byte for byte as before. `reach` moves no
  one in or out of a door's rings.
- **Other organisations' applications in a tenant's bundle.** `cloudarq-collect azure` also
  reads every page of Graph's list of service principals
  (`/v1.0/servicePrincipals?$select=id,appId,appOwnerOrganizationId,servicePrincipalType,displayName,verifiedPublisher`),
  unfiltered, since a `$filter` with `ne` needs advanced query and no page says what it makes of
  a principal with no `appOwnerOrganizationId`. Each principal is placed by its
  `servicePrincipalType`, then, for an `Application`, by `appOwnerOrganizationId`: this tenant's
  and Microsoft's services tenant's (`f8cdef31-a31e-4b4a-93e4-5f571e91255a`), and every
  `ManagedIdentity`, `Legacy`, `ServiceIdentity` and `SocialIdp` principal, are counted in
  `service_principals.counted` (`this_tenant`, `microsoft`, `managed_identity`, `legacy`,
  `service_identity`, `social_idp`) and not kept. Every other is a vendor's, an application
  registered in another tenant, in none Graph gives, or of a type the collector does not know,
  and is kept in `service_principals.vendors`: `id`, `appId`, `displayName`,
  `appOwnerOrganizationId` (null where Graph gave none), `servicePrincipalType` (as written, or
  null), `verifiedPublisher` (`displayName` and `verifiedPublisherId`, each a string or null, or
  null where Graph wrote no such object), the `@odata.type` Graph wrote on it when it is a
  string, as on another tenant's `agentIdentityBlueprintPrincipal`, and two lists with their own
  status: `app_role_assignments` (`/v1.0/servicePrincipals/{id}/appRoleAssignments`, each item's
  `id`, `resourceId` and `appRoleId`), its application permissions, and
  `oauth2_permission_grants` (`/v1.0/servicePrincipals/{id}/oauth2PermissionGrants`), its
  delegated grants, written once for each `consentType`, `resourceId` and `scope`, with `users`
  for `consentType` `Principal`: how many users the grants Graph gave were made for, never fewer
  than theirs, and the least there are where the list's `status` is not `read`. A grant's
  `principalId`, a person's object ID, and its own ID are never written, and who made a grant is
  not read, since Graph says a grant can also be created directly. Each resource those lists name
  is read once (`/v1.0/servicePrincipals/{id}?$select=id,appId,displayName,appRoles`) into
  `resource_principals`, each with its `status`, `appId`, `displayName` and its app roles' `id`
  and `value`; one Graph refuses is `refused` with `appId` and `displayName` null and no app
  role, and its line in `refused` names it in `on`. The two members sit between
  `agent_identities` and `subscriptions`, and are never null. The list of principals is capped
  at 9,000 pages, a vendor's assignments at 1,500 pages and its grants at 9,000, and at most
  10,000 vendors are read in depth, the first in the order of their IDs; the lists of any vendor
  past them are `partial` and empty, with one line in `limits` saying how many and from which ID.
  An item a bundle may not hold, a principal, an assignment, a grant or an app role that is not an
  object of the members it needs or whose IDs are not GUIDs, and a principal, an assignment or an
  app role given twice, is left out with a line in `limits` and its list `partial`; so is every
  application or vendor after the first, in the order of their object IDs, to hold one appId in
  any ASCII case, and a vendor holding the appId of one of the tenant's applications, since an
  application's appId is its alternate key and a vendor's application is registered in another
  tenant. The line on standard error that counts what was read names the service principals Graph
  listed, vendors', Microsoft's, this tenant's and of other types, and the line a partial read ends on
  names `Directory.Read.All`, the least privileged permission Graph's page gives for a service
  principal's delegated grants; the other three calls' is `Application.Read.All`. `cloudarq
  admits --bundle` answers each vendor as a door of its own, as the next item says.
- **Azure Lighthouse delegations in a tenant's bundle.** `cloudarq-collect azure` also reads, for
  each subscription it lists, the delegations through which another tenant holds Azure roles
  there, which the subscription's role assignments never show. Each subscription gains five
  members after `identities`, never null: `managedByTenants`, each `tenantId` ARM's list of
  subscriptions names, kept as a cross-check only; `registration_definitions`
  (`/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions`,
  api-version 2022-10-01), its own `status` and its `items`, each definition's `id`,
  `managedByTenantId`, `managedByTenantName` (null where ARM gave none), `authorizations`
  (`roleDefinitionId`, `delegatedRoleDefinitionIds` and `principal`) and `eligibleAuthorizations`
  (`roleDefinitionId`, `principal`, `multiFactorAuthProvider` and `maximumActivationDuration`,
  each null where ARM gave none, and `approvers`, how many approvers the policy names);
  `registration_assignments`
  (`/{scope}/providers/Microsoft.ManagedServices/registrationAssignments`, 2022-10-01), its
  `status`, the list's at the subscription, but `partial` where that list was refused and a
  resource group's list gave an assignment, since a `refused` list holds nothing, and its `items`,
  each assignment's `id`, `scope` and `registrationDefinitionId`, found at the subscription or at
  any of its resource groups and kept once; `resource_groups`
  (`/subscriptions/{subscriptionId}/resourcegroups`, 2021-04-01), the list's own `status`,
  `read_whole`, how many groups' assignments were read whole, `not_asked`, how many groups'
  assignments were not asked for, and `items`, only the groups whose assignments were refused or
  partial, each its `id` and `registration_assignments`, the `status` alone of the assignments
  listed at it, so that a tenant's groups, up to 980 in each subscription, do not fill the bundle;
  and `role_definitions`, each role a definition names by a GUID, read at the subscription
  (`.../providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}`, 2022-04-01), its
  `id`, `status` and `roleName`, null where it was not read, a role named by anything but a GUID
  being not asked about and named by its ID alone. A `principal` is a number, 1 to k in the sorted
  order of the definition's distinct `principalId` values, one GUID in any case being one
  principal and anything else compared byte for byte, since any of them may be a person's object
  ID; no `principalId`, `principalIdDisplayName`, approver, `description` or other free text is
  written. A refusal names the subscription's ID, the scope, or the role's path under the
  subscription in `on`; an item a bundle may not hold, an item given twice in one list, an
  assignment that assigns two definitions at two scopes, and resource groups past 980, the most a
  subscription holds, are each a line in `limits` and a `partial` list. In a subscription whose
  `registration_definitions` was read whole and holds none, and whose own list of assignments
  answered none, no resource group's assignments are asked for, all its groups being `not_asked`:
  Microsoft says a registration definition is created "in each subscription that contains a
  delegated resource group". The line on standard error that counts what was read ends on the
  definitions and assignments ARM listed; the Azure role the next item names holds all four reads.
  `cloudarq admits --bundle` does not read these members, so every answer is the same with or
  without them.
- **The role and the permissions a tenant is read with.** The README gives the Azure role an
  application reads a tenant with as the JSON `az role definition create --role-definition`
  takes: ten read actions, `Microsoft.Resources/subscriptions/read`,
  `Microsoft.Resources/subscriptions/resourceGroups/read`,
  `Microsoft.ManagedIdentity/userAssignedIdentities/read`,
  `Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read`,
  `Microsoft.Authorization/roleDefinitions/read`, `Microsoft.Authorization/roleAssignments/read`,
  `Microsoft.ManagedServices/registrationDefinitions/read`,
  `Microsoft.ManagedServices/registrationAssignments/read`,
  `Microsoft.Management/managementGroups/descendants/read` and
  `Microsoft.ContainerService/managedClusters/read`, with no `NotActions`, `DataActions` or
  `NotDataActions`, assignable at the tenant's root management group,
  `/providers/Microsoft.Management/managementGroups/{tenantId}`, or, for a tenant that keeps off
  its root, at its subscriptions, and says what each action reads. Seven are the actions of the
  collector's calls; `roleAssignments/read`, `descendants/read` and `managedClusters/read` are
  held for reads it does not make. It names the Microsoft Graph application permissions
  `Application.Read.All`, `Policy.Read.All`, `Policy.Read.PermissionGrant`,
  `CrossTenantInformation.ReadBasic.All`, `AgentIdentity.Read.All` and
  `AgentIdentityBlueprint.Read.All`, and, for a vendor's delegated permission grants,
  `Directory.Read.All`, which Microsoft's pages name as the least privileged permission for
  both lists of grants, or `DelegatedPermissionGrant.Read.All`, which they do not name and which
  is being checked: which of the two is not decided yet. The line a partial Azure read ends on
  names the Azure role the line after it gives, on each subscription, and that last line writes
  out the role's actions, where to assign it, and the Graph permissions. A test runs the
  collector against a stand-in for Microsoft that answers every list, and holds every call it
  makes to an action of the role or a permission of the set, and every action of the role to a
  call or to a read named for it; another holds the README's JSON to the role.
- **Other organisations' applications as doors.** `cloudarq admits --bundle` reads
  `service_principals` and `resource_principals` as strictly as every other list, refusing a bundle
  that writes either, or `agent_identity_blueprints` or `agent_identities`, as null, as it refuses
  `"applications": null` (left out, each is still read as not read), and one
  in words, exit code 1, for a status the collector does not write, a refused list holding a vendor
  or counting principals, a count left out or below zero, an ID, appId, tenant, resource or app role
  that is not a GUID, a vendor, an assignment, a grant group, a resource or an app role given twice,
  a vendor without its two lists, a resource read with no appId or refused with one, one appId
  held by two of its applications and vendors in any ASCII case, and a grant for single users that
  counts no user, or one of another consentType that counts any. Each vendor is a
  door of the new kind `vendor-application`, after the applications and the managed identities, in
  the order of their IDs, writing `door`, `id`, `name`, `appId`, `appOwnerOrganizationId`,
  `servicePrincipalType` and `verifiedPublisher` (`displayName` and `verifiedPublisherId`), each
  null where the bundle writes null, `app_role_assignments` and `oauth2_permission_grants` (each its
  `status`: `read`, `refused` or `partial`), `document_sha256`, `agent_identities` where it is of
  another tenant's agentIdentityBlueprint, `reach` and `answer`, and no `credentials`. Its answer is
  `"v": 2` with `"dialect": "azure"`: its document is the vendor as the bundle writes it, whose one
  statement is the whole principal, `sid` its appId, and its one grant is the credentials on its
  application object, `top` and not `exact`, which no read of the tenant reaches. That grant is
  placed with the tenant the application is registered in, `outsider`, `exact`, basis
  `controlled-tenant`, with an owner of scope `tenant` and no declaration, only where Graph wrote
  `servicePrincipalType` `Application`, as written, and an `appOwnerOrganizationId`; any other type,
  one in another case, none, or no tenant places it with `anyone`, `unknown`, basis
  `principal-not-modelled`. No fix is proven (`unproven`, check `principal`), and no bound is named,
  since Microsoft says Conditional Access for workload identities does not cover multitenant
  applications. `reach`, sentences with their spans that the text prints above the answer, says the
  application's name, appId, tenant and verified publisher, or that Graph gave none; its application
  permissions, which act with no user present, by their app roles' values grouped by the resource
  each is on, or by ID where the resource was refused (as a service principal not read, why said
  once in `service_principals`), is not in the bundle, or names no
  such role, and the default app role as none; the delegated scopes it holds for every user, and
  those granted user by user with how many users each set was granted for, as "at least" that
  many where the list was not read whole, saying who made each
  grant is not read; grants of another consentType as not read; where it is of another tenant's
  agentIdentityBlueprint, by the type Graph wrote or an agentIdentity listed from its appId, every
  agentIdentity it created here, as a blueprint's door says, or, where Graph's list of agentIdentity
  objects was not read whole and nothing says it is one, that whether it is was not read (why
  said once in `service_principals`); and that
  its Azure role assignments, its directory roles, its groups and its service principal's own
  `keyCredentials` and `passwordCredentials` are not read. A list Graph refused or answered in part
  is said not to be known, or to hold at least what was read, in the words of the refusal or the
  limit, never as holding nothing, each door quoting at most eight such reasons, each cut to
  1,024 bytes, and pointing to the findings' `refused` and `limits` for the rest; a vendor past the
  collector's depth cap refers to the one line of `limits` that names the first vendor past it. The findings gain `service_principals` after `subscriptions`: `status` (`read`,
  `refused`, `partial`, or `absent` where the bundle holds no such list, as an older collector's),
  `counted` (the bundle's counts, null where absent) and `sentences`: whether the vendors are known
  whole, how many principals of Microsoft's services tenant Graph listed, with Microsoft's sentence
  that "Microsoft first-party service principals are owned by the Microsoft Services tenant" for why
  they are counted rather than answered one by one, how many of every other kind, and every
  agentIdentity Graph listed whose blueprint's appId is no application's, listed blueprint's or
  vendor's of the bundle, by its ID and that appId, since whoever holds that blueprint's
  credentials can obtain tokens as it and no door answers who, or, where that list was not read
  whole, that such an agentIdentity may exist, and why (beside one, the "none" of the vendors is
  not marked exact), then, where an application's door says whether it is an
  agentIdentityBlueprint was not read, why the list of them was not read whole, and then, in the
  order of their IDs, why each resource principal refused was not read; the text prints them after
  every door, so the text of every Entra tenant gains them. A bundle without the list says the
  vendors were not read, never that there are none, and answers every other door as before. The
  usage text of `--bundle` names these doors.
- **A Google Cloud project.** `cloudarq-collect gcp --project <ID or number>` reads one project
  with an access token from `gcloud auth print-access-token`, and only reads: the project's number
  and parent, the folders above it and the organisation, the allow policy of each, asked for at
  version 3; the project's workload identity pools and their providers, soft-deleted ones
  included, pools at the global location alone, since IAM refused a list at a regional location
  and one at a wildcard location with 400 `INVALID_ARGUMENT`; its service accounts and the allow
  policy of each; the permissions of every role
  those policies grant to a member that can be a workload identity pool's principal, to anyone,
  or to a Kubernetes service account written `serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]`;
  and, where
  Cloud Asset's API is enabled, the policies on the project's resources that name a pool. Cloud
  Asset's search names the project, as given, as its quota project in `X-Goog-User-Project`, so
  Google refuses it where the project has not enabled the API, and the bundle says so; asked
  without one, Google answered such a search as one that found nothing. It
  writes one bundle, `cloudarq.collect/v1` with `"provider": "gcp"`. People's addresses inside
  policies are written `(removed)`, each member in its place, as `user:(removed)`, and counted
  policy by policy in the bundle's `people`; a member that can be a pool's principal, a service
  account, a domain and a trust domain's principal are kept as Google wrote them, audit
  configs, conditions' titles and descriptions, and service accounts' descriptions are not kept,
  and a provider's display name and description are written `(removed)` in their place.
  A refusal keeps Google's status, reason, service and permission, never its message, and the
  refusal of a deleted pool's providers, whose list Google answers 404, adds a `why`, on standard
  error too, saying that Google lists no providers under a deleted pool; `cloudarq admits` says it
  after Google's words, on standard error and in the answer that rests on the list. Every read
  is partial, with a line in `limits` saying why: not all asset types are searchable by Cloud
  Asset, whose query was observed to find a pool's `principal://` and `principalSet://` members
  alike, and one whose subject holds a percent escape, and which looks for pools alone, so a
  binding on a resource to `allUsers`, `allAuthenticatedUsers`, `principalSet://goog/public:all`
  or a Kubernetes service account written `serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]`
  is not looked for; or its API is not enabled. It exits 3 with the bundle written, 1 with no bundle, and 2 for a command line it does
  not understand. `testdata/gcp-bundles` holds fourteen projects' bundles
  as it writes them, each with a rationale, and `testdata/callers/gcp-cases.json` the members of
  every class the bundle keeps or writes `(removed)`.
- **Bundles of either.** `cloudarq admits --bundle` reads a bundle's provider first. An AWS
  account's is answered as before. An Entra tenant's is answered door by door, each application
  and managed identity as `--dialect azure` answers its credentials, under its name and ID, but
  for the fixes a door whose credentials were all read whole lets the engine prove. A door whose
  credentials Microsoft refused, answered in part, or answered at Resource Manager's
  `api-version` 2024-11-30, which shows no flexible credential's `claimsMatchingExpression`, is
  answered as not known, in words naming the refusal, the limit or the version, with anyone at
  all unknown in its rings whether or not it held a credential, and no fix on it is proven; a
  door read whole that holds no credential is one nobody signs in as through one, and writes no
  rings. With `--json` the findings are `cloudarq.findings/v1` with `"provider": "azure"`: the
  tenant; the status of the list of applications, and of the list of subscriptions with each
  subscription's ID, name, tenant and the status of its identities; `service_principals`; then
  `doors`, each with `door` (`application`, `agent-identity-blueprint`, `managed-identity` or
  `vendor-application`), its ID and name, an application's `appId` and `signInAudience` or an
  identity's `clientId`, `principalId`, `tenantId` and `subscription`, its credentials' `status`
  and `read_at`, `document_sha256` and its answer, a vendor's door writing its own members in
  place of the credentials, as the item on other organisations' applications says; then `refused`,
  each with the call, what it was `on`, its code and its message, and `limits`. Nothing in a
  tenant is recognised as yours; `--owner` declares owners as for an AWS account. A bundle of
  any other provider, or of none, is refused, exit code 1, in words naming the three providers
  the engine reads, "this bundle is of "oci", and this engine reads bundles of AWS accounts,
  Entra tenants and Google Cloud projects", where it named AWS accounts alone; a file that is not JSON is
  refused as not the file `cloudarq-collect` writes; and `--bundle` given a document or
  `--token` says it answers "every role or door" of a bundle. The WebAssembly engine reads AWS
  accounts' bundles alone, as before.
- **A Google Cloud project's bundle.** `cloudarq admits --bundle` answers each service account of
  a bundle `cloudarq-collect gcp` wrote: who can act as it through workload identity federation,
  under its display name and email, in the order of its unique ID. The bundle is read strictly:
  a member the collector does not write, a member written twice or of another type, and a status
  other than read, refused and partial, are refused, exit code 1. A binding opens a service account,
  on its own allow policy, its project's, a folder's or the organisation's, when its role's
  permissions hold `iam.serviceAccounts.getAccessToken`, `getOpenIdToken`, `signJwt`, `signBlob`
  or `implicitDelegation`; a role whose permissions were not read, or named `_withcond_`, is read
  as opening it, with a note. Each pool principal is met with every provider of its pool; one of
  a pool the bundle does not hold, or whose providers were not read whole, admits everything;
  `allUsers`, `allAuthenticatedUsers` and `principalSet://goog/public:all` are placed with
  anyone. A service account whose policies, roles or pools were not read whole is answered as not
  known, never as one nobody acts as; what stands above the project is read whole only where the
  bundle holds every parent it names, from the project's up to one with nothing above it. The answer is `v` 2 with `"dialect": "gcp"`: its document
  is the bundle, its statements the members of the bindings, each `sid` a member as written; it
  adds `bindings`, one for each grant with its `grant` number, the `resource` whose policy holds
  it, its `role`, and the `workloadIdentityPool` and `workloadIdentityPoolProvider` it is
  through, empty where none was read; and `outside`, the members that are no pool's principal
  and name no one at large, counted by `kind`, `by` an `opening-role`, an `unread-role` or an
  `attaching-role`, with
  the `values` of a service account, a domain and a trust domain's principal, and a sentence.
  `bounds` holds `deny-policies` and `principal-access-boundary-policies`, never read, and
  `pool-state` where a pool a member names is not active or its state was not read, which never
  narrows the answer. With `--json` the findings are `cloudarq.findings/v1`
  with `"provider": "gcp"`: `project` (`id`, `number`, `status`); `ancestors` (`status`, and each
  `name` and `parent`); `pools` (`status`, and each `name`, `state` and `disabled`, null where
  Google wrote none, and `providers` with its `status` and `count`); the `status` of
  `serviceAccounts`, `roles` and `assets`; `collected_at`, `collector`, `engine` and
  `bundle_sha256`; `doors`, each with `door` (`service-account`), `uniqueId`, `email`,
  `displayName`, `disabled`, the `policies` its answer rests on, each `resource` with its
  `status`, its `answer`, and `door_sha256`, the sha256 of the project's facts the door's answer
  rests on, not of the read: refusals, limits and how many doors a change touches are left out,
  so an equal digest is never an equal answer, and nothing may reuse an answer by its digest
  alone; a status that changes, the project's, the ancestors', a policy's, or that of the pools',
  the roles' or the assets' list, moves it, since what was not read is not there to digest, so
  whoever compares two digests compares the statuses beside them first; then
  `refused` as the bundle writes it, `limits` and `people`. A
  bundle with no service account says so as text. The WebAssembly engine reads none of it.
- **Google Cloud resources, and a member's removal proven.** A resource whose own allow policy
  binds a workload identity pool's principal or a member that names anyone is a door of a
  project's bundle too: who can hold a role on it through workload identity federation, with no
  service account between. The project, each folder and the organisation are such doors where
  their own policies bind one, or where Google refused their own policies, which may bind one and
  are answered as not known; and so is each resource Cloud Asset's search found such a policy
  on. Every role opens a resource's door, each grant names its role, and a resource takes the
  bindings of the containers it is in; the door of the project, a folder or the organisation says
  that the role holds on everything in it. A search result for the project, a folder, the
  organisation or a service account is no second door: its bindings are read beside that
  resource's policy, a binding both write once, and the door is read whole by the policy
  `getIamPolicy` read. A resource the search alone found is never read whole, since Google says
  its results hold only the bindings that match the query. In the findings, `doors` lists the
  resources after the service accounts, each with `door` (`resource`), `kind` (`project`,
  `folder`, `organization`, or the search result's `assetType`), `name` (the full resource name),
  the `policies` its answer rests on, a resource the search alone found with its own `status`
  `partial`, its `answer`, and `door_sha256`, the sha256 of the project's facts the door's answer
  rests on, not of the read: refusals, limits and how many doors a change touches are left out,
  so an equal digest is never an equal answer, and nothing may reuse an answer by its digest
  alone; a status that changes, the project's, the ancestors', a policy's, or that of the pools',
  the roles' or the assets' list, moves it, since what was not read is not there to digest, so
  whoever compares two digests compares the statuses beside them first; and
  `assets` gains a `sentence`, once, where a resource the search
  alone found is a door, saying what its results hold. As text, each resource follows the
  service accounts under its kind and name, and the sentence comes once after the doors. On a
  door read whole, removing a member from its binding is now proven, `status` `proven` with no
  `edit`, when the member lets in no population but its owners, no member left, bound again from
  its binding's and its provider's bytes, lets them in by name, and every grant left lands where
  it did; the sentence names the member, its role and the policy the change is made in, and for
  the project's, a folder's or the organisation's policy how many of the bundle's doors the same
  change touches, a door whose own policy the parser did not read among them. Otherwise the fix is `unproven`, its `check` saying why: `grants` for a door
  not read whole or a member the search alone shows, `principal`, `owner`, `placements` or
  `bound`. No change
  to a provider is ever proven. Every member a door's answer prints goes through the collector's
  own strip, so a bundle written by hand prints no person. The `--bundle` and `--explain` lines
  of the usage say, for each provider, where a fix is proven.
- **Google Cloud bindings and providers, read further.** A role written with `_withcond_`,
  Google's name for a role whose binding has a condition that a version 1 read leaves out, is
  read on every door, and wherever a member of it is met with a provider, as a binding that holds
  unconditionally, with an `unmodelled-construct` anomaly on `_withcond_` saying the condition
  was not read; a service account's door adds only that the role's permissions were not read, so
  each grant says each fact once. A provider whose name spells its project by ID is
  placed by the number Resource Manager read for that project, where it read one, with a
  `project-number` anomaly: its default audience is derived, the audience's `written` naming
  `project.number` beside the provider's name, and a member that names its pool by that number
  is its member with nothing in doubt. `--dialect gcp` and the Terraform reader, which read no
  project, read such a name as before. A member that spells its pool's project by ID, under a
  provider whose name spells it by number, keeps its doubt and its reading as binding the
  provider, and the doubt now gives Google's reason, "You must use the project number, not the
  project ID, in the member identifier", where it said only that whether the two are the same
  project is not stated. A member that spells the project by the same ID as the name of a
  provider placed by the number carries the same doubt and the same reason, read as binding the
  provider and not `exact`.
  A member on `attribute.aws_role` of a provider of AWS
  under Google's default mapping, which applies when it maps nothing of its own, or which it
  writes exactly, admits the ARNs that mapping gives the value, with a `default-mapping`
  anomaly: every session of the role, `arn` like the role's ARN and a slash, for an assumed
  role's ARN, and that ARN alone for one that holds no `assumed-role`. The reading rests on
  Google's definition of `extract` and on the default being the mapping applied, which the
  anomaly says; every other value leaves `arn` not evaluated, and an `attributeCondition` on the
  attribute, and any other mapping by an expression, are read as before.
- **Google Cloud doors, said exactly.** A grant counted on a role whose permissions were not
  read, on a role written `_withcond_`, or on a binding whose condition the engine does not
  evaluate is placed with every population `unknown`, never `exact`, since the binding may not
  let the member in: the ring and the headline say it could get in, where they said it can. A
  member that names anyone, or whose pool's providers were not read, now states its binding's
  condition as a member met with a provider does, an `unmodelled-construct` anomaly on
  `condition` and a caveat in the same words, at the path of the binding's condition, and its
  grant is no longer `exact`. The ring of anyone says of `allAuthenticatedUsers` that anyone with
  a Google account could get in outside workload identity federation, which Google says the
  member does not include, after its words for any other grant there, and so does the headline
  where no other grant is in that ring; `allUsers` and `principalSet://goog/public:all` keep
  their words. A resource whose search result gave no `assetType` is still a door: its findings
  leave out `kind`, and its text is headed "a resource whose type Cloud Asset did not give".
- **Google Cloud doors, opened and doubted further.** A binding now opens a service account when
  its role's permissions hold `iam.serviceAccountKeys.create`, whose key Google says "can be used
  to authenticate directly to Google as the service account", or the `setIamPolicy` permission of
  the account, the project, a folder or the organisation, with which a member can grant itself a
  role the account inherits. A role that holds `iam.serviceAccounts.actAs` and none of the
  permissions that open the door is read as one not read, since Google says attaching the account
  to a resource takes the permissions to create that resource too, which the bundle does not
  read: its grant could get in, with Google's sentence as its caveat, the door names the role
  among what it is not read whole by, and a member outside federation it binds is counted `by`
  `attaching-role`, one that "may, by a role that lets them attach this service account to a
  resource they create". A member outside federation that can stand for a service account,
  another service account, a group, a domain, `projectOwner:`, `projectEditor:` or
  `projectViewer:`, or Resource Manager's set of a container's service accounts, leaves its door,
  a service account's or a resource's, not read whole, since who can act as such an account
  through workload identity federation is not followed: the headline names the kinds, and no
  removal on the door is proven. The people strip writes a group `group:(removed)`, which keeps
  its kind, so a collected bundle whose organisation binds a group is answered so on every door.
  A member `serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/KSA_NAME]`, which Google's page on
  Workload Identity Federation for GKE binds so that a Kubernetes ServiceAccount can act as the
  account, is a principal of that project's GKE pool, not a service account outside federation;
  the bundle holding no such pool, it admits everything, and a resource whose own policy binds
  one is a door. A grant whose member binds its provider only on a reading Google's pages do not
  settle (the project spelt by ID, a percent escape in the pool or the fixed text, the scheme or a
  segment in another case, a selector of no form Google documents for the pool) is placed
  `unknown`, its ring and headline saying it could get in, as for a role not read; its note is
  unchanged. A member that spells the project by the same ID as a provider's name carries
  Google's reason as its doubt whether or not a number places the provider. The headline after a
  proven removal says could of a grant left that rests on what was not read, as the door's own
  does. Reading a policy keeps one copy of a binding's bytes for all its members, where it kept
  one for each: a bundle of about 304 KB whose project policy binds 10,000 people allocated
  2,943 MB to read, and now allocates 52 MB.
- **Google Cloud keys, permissions and removals, read again.** A provider that sets `jwksJson` or
  `discoveryUri`, in either spelling, verifies tokens against keys that are not the ones its
  issuer publishes: its issuer is not read, who holds the keys is not known, the answer names the
  member that says so, and no fix on it is proven. A role that holds `storage.hmacKeys.create`
  opens a service account, and the removal of its member says the keys it made stay. Seven more
  permissions are read as ones that let a member change who can act as the account:
  `iam.workloadIdentityPools.undelete`, `iam.workloadIdentityPoolProviders.undelete`,
  `iam.workloadIdentityPoolManagedIdentities.update`, `iam.workforcePoolProviders.create`,
  `iam.roles.undelete`, `resourcemanager.folders.move` and
  `deploymentmanager.deployments.setIamPolicy`. A service account nobody can act as through
  federation now says that who can run code on a resource it is attached to was not read. The
  headline after a removal is what the door says read again without the member, anyone and
  `allAuthenticatedUsers` included, and says so where a resource would be no door. A refusal or a
  limit of a call the bundle says was read leaves the door not known, however it spells the call's
  case and what it was about, never Nobody. Proving a door's removals reads each binding and each
  provider again once, where it read one for every grant.
- **Google Cloud bundles, bounded and quoted.** A door's answer places at most 512 grants, and a
  bundle's doors, in the order its findings write them, at most 32 MB of answers in all: every
  service account takes the members bound above it, each met with every provider of its pool, so
  the answers grew as accounts by members by providers: a bundle of 40 service accounts, each
  taking 400 repositories, wrote 145 MB of findings, where it now writes 32 MB.
  A door past either bound, and every door after the one that would take the answers past 32 MB,
  is not answered: its answer's `error` says which bound and why, never Nobody, and
  `cloudarq admits --bundle` names it on standard error and exits 1, as text and as JSON alike.
  The refusals of a bundle and the errors of its doors now quote, in ASCII, every name they take
  from the bundle: a pool, a provider or a role named twice, a pool of another project and the
  project's ID, a provider or a policy the parser did not read, a search result's resource and the
  pool of a member the two readings place apart, so that a bundle written by hand puts no terminal
  escape on standard error. `--dialect gcp` quotes the pools of a document that holds two the same
  way.
- **What a proven fix leaves working.** The headline after a fix describes the door from the
  change on, and the engine models no token's life, so a proven fix to a door ends on what the change
  leaves working. The deletion of an Entra credential and the removal of a member from a Google
  Cloud service account's binding end on one more sentence: "Tokens and sessions issued before the
  change keep working until they expire." A fix to an AWS trust policy keeps its words. The removal of a member on a Google Cloud resource's door, where
  IAM checks the allow policy at each request, ends instead on "IAM checks allow policies each
  time a principal tries to access the resource, so once the change has propagated, which Google
  says takes "typically 2 minutes, potentially 7 minutes or longer", a federated token issued
  before it no longer holds the role through this member; a token minted with the role before
  then, such as a service account's access token, keeps working until it expires.", naming the
  project, folder or organization where the door is one. The JSON says it as the `sentence`'s last
  words and as a last span of `spans`, and the text as the fix's last words; no fix that is not
  proven says it, and nothing else of an answer changes.
- **The dialect, said.** The text rendering of a document read as an AWS trust policy now says
  the command reads it as one "unless given --dialect", where it said it reads no other
  dialect. No JSON changes.
- **GitLab expressions.** A GitLab flexible credential is read under both of Microsoft's rules
  for one: `claims['project_id'] eq '<id>'` is read exactly, and an expression that names no
  clause on `project_id`, `namespace_id` or `user_id`, or none on `project_id` while its `sub`
  clause admits a subject that does not begin `project_id:`, leaves `sub` not evaluated, with a
  note saying which rule. The note on a credential with neither a subject nor an expression
  now names a stable Resource Manager read beside a Graph v1.0 one.
- **The corpus.** `testdata/credentials` holds 33 credentials, and the command's answer to
  each is a golden. `testdata/azure-bundles` holds thirty-three tenants' bundles as
  `cloudarq-collect azure` writes them, each with a rationale, and the command's text and
  findings for each are goldens. So are the command's text and findings for each of the fourteen
  projects' bundles of `testdata/gcp-bundles`, and for fourteen more bundles written beside the
  goldens, each with a rationale.
- **What AWS answered, on a terminal.** `cloudarq-collect aws` writes what AWS answered to
  standard error without the characters a terminal acts on rather than shows: the C0 controls,
  line breaks among them, DEL and the C1 controls are dropped from the account, its alias, its
  Organization's ID and management account, a refusal's code and message, the role ARN a limit
  quotes, and the error of a run that writes no bundle. An escape sequence in them could retitle
  or clear the terminal, and a line break could draw a line the collector never wrote. The bundle
  keeps them as AWS answered them.
- **An Organization declared holds the accounts its bundle names in it: a move inward.** A
  bundle's `DescribeOrganization` answer names the Organization's ID and its management account,
  and the account read is in that Organization too. Where the bundle writes each of these once and
  whole, `cloudarq admits --bundle` now reads both memberships as facts: once the reader declares
  the Organization, a population pinned to either account is theirs, declared through the
  Organization, and the Organization's question says beforehand which roles a yes would move. One
  population in the corpus moves inward. In bundle 04, the population of
  OrganizationAccountAccessRole pinned to the management account `aws:111122223333` goes from
  outsider exact to yours exact with `aws:o-exampleorgid` declared, because the bundle's own
  `DescribeOrganization` answer names that management account in that Organization. Nothing moves
  where the Organization was not read, was refused, or is not the one declared; where the bundle
  writes the account, the Organization or a member of it twice; or where an account is held in two
  Organizations.
- **A condition too large to read in time.** The meets of one trust policy's conditions make at
  most 30,000 pairs together, over every statement, principal and claim, spent in the order the
  policy is written. A condition whose meet with the conditions before it on its claim would take
  more than is left, as a `StringEqualsIgnoreCase` of 201 values on `sub` beside a `StringLike` of
  150 patterns does, or the same conditions under a later principal once earlier ones spent the
  budget, is not read: the claim keeps what the conditions before it say, an upper bound,
  `unread` names it, and a note says `StringEqualsIgnoreCase on sub is too large to read in time
  beside the other conditions on sub, so sub is read without it`. A trust policy is input on the
  runner that reads it, and 264 such patterns beside 264 such values, a policy of 4,086
  characters, did not finish in two minutes. The budget counts pairs, not time, so the answer is
  the same on every run. Conditions within it read as before.
- **A star in a repository's place.** Under `StringEquals`, a `sub` such as `repo:octo-org/*`,
  `repo:octo-org/*:ref:refs/heads/main` or `repo:octo-org@123456/*` is the text itself, with a `*`
  where a repository's name goes. GitHub's repository names hold only ASCII letters, digits, `.`,
  `-` and `_`, a fact the engine now reads from the census, so no token GitHub mints carries that
  subject: the grant admits nobody and is in no ring, where v0.6.0 placed it with the owner it
  names, unknown. A `?` in the same place is read the same way. In a list, such a value is left
  out and the rest is placed: `repo:octo-org/*` beside `repo:octo-org/api:ref:refs/heads/main` is
  placed with `github:octo-org`, exact. A `StringLike` pattern, an `IfExists` or set-prefixed
  operator and a `*` in the owner's place keep their answers.
- **`StringEqualsIgnoreCase` on `sub`.** The operator on `sub` is read as the value in every
  ASCII letter casing, where it was Unknown: a constraint of the new kind `anycase`, its `value`
  the value in lower case. The owner the subject names is placed by name, an outsider, unknown and
  never exact, while no sentence the census holds settles whether names that differ only in letter
  case are one owner; declaring that owner leaves it so, and the answer says why. A value holding
  a letter outside ASCII with case variants of its own stays Unknown. A token's `sub` holding such
  a letter is not decided, since AWS documents no folding for it: `--token` says the claim was
  not evaluated, the token is neither proven admitted nor excluded, and a Deny on it may refuse
  it. A `sub` under `StringEquals` met with the operator through such a letter is that value or
  nothing, an upper bound. Met with a `StringLike` pattern on `sub`, a value matched ignoring
  case that holds a `*` or a `?` leaves the place unknown: the grant may admit nobody. On any
  other key the operator stays Unknown.
- **`remarks`.** The answer gains `remarks`, a list of sentences, one for each recyclable owner a
  platform holds that the rings' populations are pinned to: `github:acme: its name may pass to
  another owner.` for an owner named by a name, and `Enterprise 123: nothing read says its id
  stays with one owner.` for one named by an id. Each owner is remarked on once, in the order of
  the rows and then of their owners; an AWS account, a SAML provider and a per-tenant issuer's
  tenant take none. The member is absent when there is nothing to remark, as `rings` and `beside`
  are, and the text prints each remark as a line of its own, before what was not read. Placement
  is unchanged.
- **Not ruled out.** A headline over a ring no one is let in at for certain reads "Not ruled
  out: anyone on GitHub." where it read "Anyone on GitHub could assume this role.", and beside a
  line that holds a grant, "Not ruled out: anyone; SAML and cloud services can assume it." where
  it read "Anyone could assume this role; so can SAML and cloud services." Twenty-seven answers
  of the corpus open this way on the ring they opened on before.
- **A name declared in another case.** A grant pinned to an owner's name, beside a declaration
  of that name in another ASCII letter casing, places a named outsider, unknown, where it was
  exact: no sentence the census holds settles whether the two names are one owner. The unmatched
  line says "whether names that differ only in letter case name one owner is not known", where
  it said names compare exactly. Rings case 33 moves. The engine no longer says that declaring an
  owner leaves every other place as certain as it was: a place can now go from certain to not
  known, and only that way, where the declared name differs from the owner's in letter case alone
  and GitHub has not said whether letter case matters.
- **An unread constraint beside owner pins.** A grant pinned to owners beside a constraint the rings
  do not read, such as a `StringLike` pattern on `repository`, places its named outsider unknown,
  where v0.6.0 said exact, while the constraint may leave it to an owner declared as yours. That is
  an owner every pin leaves possible, which a pin names or the unread constraint can name. A GitHub
  owner declared by name is in doubt beside any unread constraint whose claim can name an owner,
  whatever owner the grant is pinned to, while GitHub has not said whether letter case matters. One
  declared by id alone is in doubt only where every pin leaves that id possible and the unread claim
  can hold one, such as `sub`: beside an unread `repository` or `repository_owner`, which hold names
  alone, and beside a pin on another owner's id, the outsider stays exact. An AWS account pinned
  beside an `aws:PrincipalOrgID` condition nobody read is in doubt where the organisation is
  declared, and an organisation pinned beside an unread `aws:PrincipalArn` where the account is.
  Alone, such a grant opens on "Not ruled out: a named outsider." Rings case 81 shows one owner
  declared of two pinned.
- **An owner declared that no grant is pinned to.** Where the declaration leaves a named outsider
  not known, its `owner unmatched` line says that it was taken and what it could not be compared
  with: "what grant 1 may ask of sub was not read", or a repository whose owner it may name in
  another letter case. It said "declaring it moves nothing". A name declared with an id, in another
  letter case than the name pinned, is said to be one that may name that owner. No line of the rings
  corpus moves.
- **A repository whose owner is declared in another case.** A grant pinned to the repository
  `acme/infra` beside `github:ACME` places a named outsider, unknown. Where v0.6.0 said an outsider
  could get in for certain, v0.7.0 says it is not known: the repository's owner, `acme`, may be
  `ACME`, and GitHub has not said whether letter case matters. The owner is the part of the
  repository's name before its `/`, read by the census's subject form `repo:<owner>/<repo>`. A
  repository of another owner, such as `other/infra`, and one whose owner is declared in the same
  case stay exact. Where the census records no such form, or not the characters an owner's name may
  hold, the name is not split, and any GitHub name declared leaves the outsider unknown. Once
  the census settles the case rule, none of this is in doubt. No grant of the rings corpus moves.
- **A subject not read beside a name declared in another case.** A grant whose `sub` the engine
  cannot read, beside a pin it reads, such as an owner's id, places a named outsider unknown while
  a GitHub name is declared and GitHub has not said whether letter case matters: the `sub` may name
  that owner in another case. Where v0.6.0 said an outsider could get in for certain, v0.7.0 says
  not known. No grant of the rings corpus moves.
- **A name declared with its id.** A grant pinned to an owner's name, beside that name declared
  with an id, as `github:beta@123456`, is held to the id: the engine now reads the owner's id a
  `sub` writes after the name, as `repo:beta@654*` does, beside `repository_owner_id`, and where the
  tokens the grant admits may carry another id, the name may be another holder's, and the grant
  places a named outsider, unknown, where it was yours, exact. `repo:beta@654*` beside
  `github:beta@123456` opens on "Not ruled out: a named outsider.", where v0.6.0 said "Nothing
  outside your company can assume this role." A name declared alone is held to an id declared
  beside the same name: with `github:acme` and `github:acme@123456` declared, `repository_owner_id`
  `999999` beside `repo:acme/*` places `github:acme` and `github:@999999` with a named outsider,
  exact, where `github:acme` was yours. No grant moves inward: every answer of the corpus that
  changes moves outward or in its wording alone.
- **HCP Terraform.** A grant on `https://app.terraform.io` whose `sub` begins
  `organization:acme:` is placed with the organization `acme`, a named outsider, exact, where it
  was anyone, unknown: the census records HCP Terraform's tenancy, and AWS reads its tokens by the
  Default tab of its condition-keys page. The owner cannot be declared, and is remarked on as one
  whose name may pass to another owner. Rings case 79 shows it.
- **`SAML:aud`.** Its note says the key is filled from the SAML assertion, in AWS's words: "The
  value for this key comes from the SAML Recipient field in the assertion, not the Audience
  field."; it called the key a fact about the request. The claim is still not evaluated, and
  rings cases 20, 35 and 60 change in that sentence alone.
- **AWS's check on GitHub's trust policies.** An Allow on GitHub's issuer whose condition tests
  neither `sub` nor `job_workflow_ref`, or that has no condition, carries the note
  `no-identity-provider-control`: AWS's page on creating a role for an OIDC provider and its page
  on identity-provider controls each say IAM refuses to create or update such a trust policy, and
  the second that IAM does not check trust policies that already existed. The keys are the
  census's `aws_identity_provider_control_keys`; a key that may be one of them, a Deny and an
  issuer the census records no such check for take no note. The pages are named for GitHub's
  issuer alone: on another issuer the census lists keys for, the note names no page and says the
  census records the check. Placement is unchanged.
- **Narrowing a way in of your own.** `cloudarq admits --narrow
  <grant>[.<population>]=<claim>:<value>` names a population of the answer, numbered as the answer
  numbers them, and the runs that should get in: for GitHub's tokens, `environment:<name>` or
  `ref:<git ref>`, as `1=environment:prod`, and, before one of them and a comma,
  `repository:<owner>/<repository>`, as `1=repository:acme/app,environment:prod`, where the way in
  lets in any repository of the owner; the value is everything after the claim's first colon,
  commas included. The engine adds those conditions under `StringEquals` to the statement the
  population is let in by, and proves the narrowing on the policy read again with the same owners:
  every other grant is placed by the same facts, the narrowed grant lets in no token it did not and
  none whose claim is not the value named, and a run in the form GitHub writes gets in both before
  and after it. After the answer, the text prints "cloudarq admits, narrowing:" and, for each
  population named, what to add and where, as "In statement 1 ("Deploy"), lines 4-13, at line 10,
  add "token.actions.githubusercontent.com:environment": "prod" to its StringEquals block.", what
  it shuts out, the headline after it and the sha256 of the policy it leaves, or why the engine
  does not prove it. With `--json` the population's `fix` gains `narrow`, a fix of its own, whose
  `edit` writes `removes` empty and gains `adds`: the `conditions`, each a `key` and its `value`,
  the `operator`, the `form` (`condition`, `operator`, `key` or `list`), and the `offset`,
  `length`, `text` and `line` that make the narrowed policy from the reader's own bytes. An
  unproven narrowing's `check` gains four values: `place`, for a population not placed as yours,
  which is shut out, not narrowed; `claim`; `named`; and `within`. Each narrowing is proven alone,
  on the policy as it is now. A `--narrow` not in that form, or that names no population of the
  answer or one twice, is exit code 2, and so is `--narrow` beside `--bundle`, `--token` or a
  `--dialect` but `aws`. The WebAssembly engine carries no narrowing.
- **The provider IAM Identity Center signs an account in through.** `cloudarq admits --bundle`
  recognises as yours, beside the account the bundle was read from, each SAML provider of that
  account its IAM Identity Center roles trust: roles on the path `/aws-reserved/sso.amazonaws.com/`,
  or one Region below it, which IAM keeps for AWS, whose trust admits nobody but providers of the
  account. A role that trusts such a provider, on that path or any other, places its people in the
  ring of your people, "People who sign in through the provider this account's IAM Identity Center
  roles trust can assume this role; who they are is set in that provider.", where they were SAML
  sign-ins beside the rings. The findings' `recognised` and each answer's
  `declarations.recognitions` name it, "recognised: the provider this account's IAM Identity Center
  roles trust". The bundle reads nothing of the provider, so the answer says only that those roles
  trust it, not who signs in through it. A provider's name proves nothing, since IAM makes a
  provider named as Identity Center names its own for anyone who may make one: a role on that path
  whose trust admits anyone else recognises none, nor does a provider by a name IAM could not give
  it, nor a trust policy read alone, which carries no path.
- **The census.** This release needs the census v0.3.0, which records GitHub's repository
  characters, AWS's check on GitHub's trust policies, HCP Terraform's tenancy and Cognito's
  multi-valued `amr`.
- **Types.** `web/engine/answer.ts` types `remarks`.
- **The WebAssembly build** is 1,470 bytes smaller, 392,842 bytes brotli, each built by
  `web/engine/build.sh` from its tag: the engine digests with its own SHA-256, so the module no
  longer links the standard crypto packages. v0.6.0's notes gave its module as 394,209 bytes
  brotli; built from the tag it is 394,312, and 394,306 without the version stamp.

## v0.6.0

The vendor that publishes an AWS account a role trusts, named beside the account; and a role
whose one way in is one token subject, said in the headline as the policy writes it.

- **The list.** `internal/vendors` holds 108 AWS accounts that vendors publish as their own, 100
  in `aws`, 7 in `aws-us-gov` and 1 in `aws-cn`: for each, the vendor's own pages, or files in
  repositories the vendor owns, that say so, what the vendor uses the account for on each, and
  the date each was read. An account is found by its partition and its ID together; the same
  twelve digits in another partition are another account, and the list does not name it.
- **`listed`.** An owner that is an AWS account the list holds gains `listed`, where the grant's
  principal is an ARN in that account's partition: its `vendor`, and its `uses`, each a `use`,
  the `source` page and the date it was `checked`. It places nothing: the account stays an
  outsider until it is declared, and one declared stays yours and still carries `listed`. A
  principal written as the account's ID alone writes no partition, and names no vendor. An owner
  the list does not hold writes no `listed`, and nothing in its answer changes for the list.
- **In the text.** A sentence that names a listed account names its vendor after it, once
  however many pages publish it: "aws:464622532012, which Datadog publishes as its own, can
  assume this role and is not declared as yours.", and, declared, "aws:464622532012, declared as
  yours, which Datadog publishes as its own, can assume this role." Of two owners named one by
  one, the listed one is named first when no vendor publishes the other, so that the vendor is
  said of it alone: "aws:464622532012, which Datadog publishes as its own, and aws:111122223333
  can assume this role and are not declared as yours." Two vendors in one sentence are each named
  after their own account. The headline, the questions and the fixes name no vendor.
- **`--explain`** gives, under the principal as written, one line for each page that publishes
  the account, as fields: the account, the vendor, the use, the page and the date it was read,
  as in "listed aws:464622532012 · Datadog · AWS integration (role delegation) · <page> · checked
  2026-10-19".
- **One subject.** A role whose one way in is one web-identity grant, placed exactly and pinned
  to one owner, whose `sub` is one value under `StringEquals`, or the subjects beginning with one
  prefix under `StringLike`, a pattern whose one wildcard is a `*` at its end, opens on that
  subject: "Only tokens whose subject is exactly repo:acme/api:ref:refs/heads/main can assume
  this role." or "Only tokens whose subject begins repo:acme/api: can assume this role." The
  subject is quoted as the policy writes it, marked `exact`, and nothing is read into it: the
  owner is all the engine reads from `sub`, so the headline names no repository and no branch.
  It is quoted only when it prints as written, every character of it one a policy may hold as
  written, U+0020 to U+00FF, but for DEL, the C1 controls, the no-break space and the soft
  hyphen: a subject holding a control, a direction mark or embedding, or any character past
  U+00FF keeps the headline it had, and is not quoted escaped.
  The ring's sentence and the question still say the owner is not declared. Beside anything else
  that lets anyone in, in any ring, the headline is as it was, and so it is for two values, two
  owners, any other wildcard, a `*` or a `?` that `StringEquals` compares as the character, and a
  way in not placed exactly; a Deny, or a grant that admits no one, lets no one in and changes
  nothing. With the owner declared, the answer opens on "Nothing outside your company can assume
  this role." as before. Twelve answers of the corpus now open on their subject.
- **Types.** `web/engine/answer.ts` types `listed`.
- **The WebAssembly build** is 6,623 bytes larger, 394,312 bytes brotli.

## v0.5.1

A GitHub subject under `StringEquals` holding a `*` or a `?`, such as `repo:octo-org@*/*` or
`repo:octo-org/*`, was placed exactly, and as open to anyone on GitHub where no subject form reads
an owner in it; `StringEquals` compares it as written, so it admits only a token whose subject is
that text, and every such value is now placed as `unknown`, an upper bound, no farther out than the
owner its text names, or on the platform where it names none. Every `*` or `?` in a `StringEquals`
value on `sub` carries the note `wildcard-is-literal`, which says `StringEquals` compares it as the
character, so only a subject that is exactly that text matches.

## v0.5.0

What the engine finds of each way in, by a rule with a permanent id.

- **Findings.** A population placed exactly whose way in meets a rule gains `finding`, under
  answer `v` 1: `rule`, one of `web-identity/no-owner`, `web-identity/owner-left-open`,
  `aws-account/no-external-id` and `aws-account/any-account`; `callers`, who the way in lets in
  that the rule is about, each a `kind`, `platform` or `aws-account`, and a `value`, null for
  the platform and the account's ID for an account; `through`, the identity provider or the
  service the principal names, and null for an AWS principal; `condition`, each claim the way
  in's term holds; `unread`, the conditions its statement writes that the grant does not read;
  and `inputs`, nine facts about the way in, each written on every finding, `not-read` or
  `not-checked` where the engine did not read or check it. A way in placed as `unknown` meets no
  rule, and neither does one a Deny of the same policy refuses whole. The README's *Findings*
  says what each rule and each member means.
- **A stable id.** Each finding of a role read from a bundle has an `id` and a `pairingKey`,
  SHA-256 hashes of the rule, the role's ARN, the grant's issuer and, for the id, the condition
  and the unread conditions: the same however the policy orders, lays out or names its
  statements. A policy read alone names no role, and its findings have neither.
- **Unread conditions.** Each grant gains `unread`, the conditions its statement writes that it
  does not read, as its findings write them, and null where the engine cannot tell which of the
  statement's principals the grant was read from. An answer marked again keeps them.
- **In the text.** Under the rings, one line for each finding: its rule, the sentence saying who
  the way in lets in, and its id where it has one.
- **Types.** `web/engine/answer.ts` types `finding`, its callers and inputs, and each grant's
  `unread`.
- **The WebAssembly build** uses `-opt=z` in place of `-opt=s`: the module is 21,266 bytes
  smaller, and a call on a policy of 50 statements takes about 0.9 ms longer.

## v0.4.0

Who each way in lets in and how, a fix for each, proven by reading the policy again, and a new
licence.

- **Who and how.** Each population of a grant gains `way`, under answer `v` 1: `who`, the
  population in the words of the ring or line it lands in, read with it alone there; `how`, the
  statement that lets it in, the principal it names and the conditions its term holds, as the
  grant's own sentence states them; `principal`, each place the statement writes the principal
  the grant was read from, as written, with its member and line; and `questions`, what its row
  would ask of its owners. `--explain` prints them for each grant once the command has answered.
- **A fix, proven or named.** Every way in has a `fix`. For a named outsider an Allow statement
  names by an AWS principal, the engine removes that principal, or the member of `Principal` it
  is the only value of, or the statement it is the only principal of, never from a Deny and
  never from `NotPrincipal`, where a removal lets more in. It reads the edited policy again with
  the same owners and offers the edit, as `proven`, only when the edited policy reads with no
  fault the original does not have, no population pinned to the outsider remains, every other
  grant is left one for one and none is made, and each grant left is placed by the same facts
  as its twin. The fix carries the edit (the statement, its Sid and lines, the principal as
  written with the byte offsets of its literal, the grants it takes out), what it shuts out,
  the headline the answer opens on after it and the SHA-256 of the edited policy, never its
  text. Otherwise it is `unproven` and `check` names what refused it. For anyone on a platform
  and for a cloud service, no edit is proven: where the engine can name the condition that
  would narrow the way in, the fix names it in words, as `words`. A population placed as yours
  or your people's keeps its fix in the JSON, so that an answer re-marked with the declaration
  withdrawn says it again, and `--explain` never offers it. For a role AWS manages, `--explain`
  says there is no trust policy fix to make. Each answer places at most 256 grants again to
  prove its fixes, and a principal past that says so.
- **The policy's only way in.** Where the principal is the only principal of the policy's only
  statement, removing it would leave a trust policy with no statement, which IAM refuses. The
  fix then replaces the whole policy with one whose one statement denies `sts:AssumeRole` to
  every AWS principal, keeping the original's `Version` as written (a `Version` IAM refuses,
  written twice, not a string or neither language version, leaves the fix unproven), and proves
  it the same way: the replacement reads with no fault the original lacks beside its own Deny's,
  every grant it makes is a Deny that lets no population in, and every grant of the original
  goes. The edit says it removes the policy. Beside it the fix says whom it shuts out, not to
  apply it while you still work with them, that anyone already in keeps their access until
  their session ends, which can take hours, or until the role's "Revoke active sessions" ends
  those sessions, and that deleting the role instead also removes what its permissions allow.
- **The fixed policy, made where the policy is.** The WebAssembly engine exports
  `fixed(bundle, owners, role, start, end)`: the trust policy of the bundle's role with that
  ARN, with the principal written at those offsets removed, or replaced as above, made from the
  reader's own file, and returned with its SHA-256 only where the role's answer with those
  owners proves the edit; otherwise, why not. The differential holds it to the native engine's
  bytes for every principal the corpus bundles' answers name.
- **The fixes corpus.** `testdata/fixes` holds seventeen cases, each with a rationale for its
  outcome; each answer and what `--explain` prints of it are goldens.
- **Licence.** From v0.4.0 the engine is source available under the Functional Source License,
  Version 1.1, with the Apache License 2.0 as its future licence (FSL-1.1-ALv2): each version
  becomes available under the Apache License 2.0 on the second anniversary of the day it was
  made available. v0.1.0 to v0.3.0 stay under the Apache License 2.0. Third-party material keeps
  its own licence, as NOTICE and THIRD_PARTY_NOTICES list it.

## v0.3.0

Answers placed again with new owners, AWS's own roles and Organization, refusals without the
person who ran the collector, and downloads that say where they were built.

- **Re-marking.** The WebAssembly engine exports `remark(answer, owners, engine)`: one role's
  answer, kept from the findings, placed again with the owners declared now, with no policy text
  and no new bundle. It returns exactly what `findings` answers for that role with those owners,
  or `{"v":1,"declined":…}` with a sentence saying why: `engine` when another build of the
  engine wrote the answer, `owners` when a declaration of owners was refused whole, and `answer`
  when what was given does not read as an answer this build writes. The differential holds it to
  the native engine's, byte for byte.
- **AWS's own roles.** The findings write each role's `path`, and a bundle whose path IAM would
  not write, or that differs from the path the role's ARN names, is refused; a role listed with
  no path is read with `path` null. A role at `/aws-service-role/<service>/` whose trust admits
  that service, and only that service, is explained in `managed`: AWS made it for the service and
  manages it, and who gets in is whoever can make the service act, which may include the
  Organization's management account or a delegated administrator, and which the engine does not
  read. The explanation sits beside the answer, never in it, and the text form prints it under
  the role's name.
- **The AWS Organization.** `cloudarq-collect` also calls `organizations:DescribeOrganization`,
  named by `--explain` before it is made, and the bundle gains `organization`: its ID and ARN, the
  management account and that account's ARN, and the feature set, never the management account's
  email address. The format stays `cloudarq.collect/v1`. The findings give the Organization's
  `status`: `member`, `not-a-member`, `refused`, or `not-read` for a bundle an earlier collector
  wrote, which is never read as an account in no Organization. A member that does not hold
  together, such as an ARN other than the one AWS writes for that organization and account,
  refuses the bundle.
- **Recognised, and asked about.** The account a bundle was read from is recognised as yours,
  since your own credentials read it: grants pinned to it are placed with your own, the ring says
  "recognised: the account this scan read", and the findings list it in `recognised`, apart from
  what you declared. The Organization's management account and the Organization itself are not
  recognised, since a reseller or a managed service provider may run the one and the other may
  hold other companies' accounts. The findings ask about each in `suggested`, with the
  declaration that answers yes, and a role a yes would move names it in `would_move`, with the
  headline its answer would then open on. The ring of your own is named "Your AWS accounts",
  "Your pipelines", or "Your pipelines and AWS accounts", by what its grants are pinned to.
- **Refusals without the person.** In a refused call's message, where an IAM or STS ARN names a
  user, a role's session, a federated user, a U2F key or an MFA device, the name reads
  `(removed)`; the call, the account, the role and the permission stay. The collector strips every
  ARN in the message the same way, its own caller's included. Where its caller's principal ID
  stands outside an ARN, the part after the colon reads `(removed)`; where it runs on into an ARN,
  so does the rest of that ARN. The collector writes your home directory as `~` in the SDK's words
  for a call that never reached AWS. `admits --bundle`, its `--json` and the WebAssembly
  `findings` take the same names out of a bundle an earlier collector wrote, and `bundle_sha256`
  stays the digest of the file as given. Both copies of the strip read the cases in
  `testdata/callers/cases.json`.
- **The command line as a download.** Each release attaches `cloudarq_<os>_<arch>` beside
  `cloudarq-collect_<os>_<arch>`, for macOS and Linux on Intel and ARM, with one `SHA256SUMS`
  over the eight. `make release VERSION=vX` builds them with `CGO_ENABLED=0`, `-trimpath` and
  `-ldflags "-s -w"` from a tree `git status` lists nothing for, and refuses any binary Go records
  as built from a modified tree and, at a tag, any command line Go does not record at the tag.
- **Attested files.** The release workflow builds the files twice from the tagged source on a
  GitHub-hosted runner, compares the two builds byte for byte, and attests each file.
  `gh attestation verify` checks that the workflow built a file from the tag, and
  `gh release verify-asset` that it is the file attached to the release.
- **One version.** `scripts/version.sh` names the version for the WebAssembly engine and for
  `make release` alike: only a tag written as a release's, `v` and a digit, names it, so a tag
  such as a backup's never does.

## v0.2.0

A whole AWS account, read by you and answered offline.

- `cloudarq-collect aws`, a second command in its own module (`internal/collect`), reads the
  AWS account your credentials belong to and writes one bundle, `cloudarq.collect/v1`, on
  standard output: the account, its alias, and every role with its trust policy, as `ListRoles`
  paged them. It only reads, with your own credentials from AWS's standard chain, and calls STS
  and IAM to read. Every call AWS refuses, and every cap the collector meets, is written into the
  bundle in AWS's own code and words; `--explain` names each call before it is made. It exits 0
  for a whole read, 3 for a partial one with the bundle still written, 1 when the account
  could not be learned, and 2 for a command line it does not understand. The AWS SDK for Go v2
  enters only its module: a test fails if any package of the engine's module reaches a cloud
  SDK. Each release attaches it built for macOS and Linux, on Intel and ARM.
- `cloudarq admits --bundle <file|->` answers every role of a bundle, each as `admits` answers
  its trust policy alone, with the owners `--owner` declares. With `--json` it prints them as
  findings, `cloudarq.findings/v1`: each role's answer beside the SHA-256 of its policy, the
  SHA-256 of the bundle and the engine's version. A bundle that is not one AWS account's in
  this format is refused in words, and a role whose policy is not read is exit code 1, named on
  standard error.
- The WebAssembly engine exports `findings(bundle, owners)`, and its loader takes the bundle as
  the file's bytes. The differential holds its findings to the native engine's, byte for byte.

## v0.1.0

The first release.

- `cloudarq admits` reads an AWS IAM role trust policy and places each grant in one of five
  rings, by how far the identities it admits are from you: anyone, anyone on a platform, a
  named outsider, your pipelines and your people. Each ring's state is `exact`, or `unknown`
  when something that decides it was not read, such as a condition the engine does not
  evaluate or an issuer the census does not describe.
- For each grant it prints the set of tokens admitted, in a sentence and as a table of claims
  with the line and operator each constraint is written with; the notes the engine recorded;
  one token the grant admits; and where the statement sits in the document, by offset, lines
  and sha256.
- `--owner` declares an owner as yours, as `github:<name>`, `github:@<id>`,
  `aws:<account>`, `saml:<provider ARN>` or `issuer:<URL>`. An owner nobody declared is a
  named outsider. An owner the engine does not read is refused with exit code 2.
- `--token` checks a token, as a decoded payload or whole, against every grant and says, claim
  by claim, why each grant admits or rejects it. A Deny that was not applied lists the claims
  it names as not evaluated.
- `--json` prints the answer as version 1 of its JSON format. `v` changes only when a field is
  removed or renamed, or a field's meaning changes.
- `--explain` prints on standard error what the command reads before it answers, and after it,
  when a ring's place rests on the engine's reading of AWS's documentation, the sentences it
  read.
- A condition the engine cannot evaluate is marked `not evaluated` and widens the answer; a
  Deny that cannot be evaluated is not applied, and says so.
- A condition key is read from the claim AWS documents it reads. A plain operator on a key AWS
  documents as multivalued, or on a claim an issuer's tokens may carry with several values, is
  not evaluated.
- Action names and condition keys are compared without regard to case using the case folding
  of Unicode 17.0.0's `CaseFolding.txt`, not the Go toolchain's tables, so the answer does not
  depend on the Go version that built the binary.
- What the engine knows about each issuer comes from the census module,
  `github.com/CloudArq-net/issuers`.
- The exit code is 0 whenever the question was answered, 1 when an input could not be read, and
  2 when the command line was not understood.
- The command makes no network request and reads no environment variable but `NO_COLOR`.
- `web/wasm` is the engine's WebAssembly entry for TinyGo. Its exports return the same JSON
  answer for a policy, or for a policy and a token. `web/engine` holds its JavaScript loader and
  `build.sh`, which builds the module and compares its answers with the native build's.
- Readers for Microsoft Entra federated identity credentials, Google Cloud workload identity
  pool providers and `terraform show -json` output are included as packages, each tested
  against its corpus under `testdata/`. The command does not use them.
