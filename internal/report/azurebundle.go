//go:build !tinygo

package report

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/CloudArq-net/cloudarq/internal/parse/azure"
	"github.com/CloudArq-net/cloudarq/internal/parse/casefold"
)

// An Entra tenant's bundle in, findings out: every door the bundle holds,
// each application registration and each user-assigned managed identity,
// answered with the owners the reader declared, from the federated identity
// credentials the collector read on it, as AzureAnswerFor answers one
// door's, in the door's own words. A door whose credentials Microsoft
// refused, answered in part, or answered at a version that does not show
// every credential whole is answered as not known, in words that name what
// the bundle says was refused or capped, and is never a door nobody gets in
// through.
//
// The bundle is the one cloudarq-collect azure writes
// (internal/collect/azure, bundle.go), a module the engine's does not
// import, so the members read here are the ones this file knows, decoded
// into a struct of its own, as findings.go reads an AWS account's.
// ReadBundle and Findings, which the WebAssembly engine carries, read AWS's
// bundles alone and refuse this one by its provider; the command reads a
// bundle's provider first (BundleProvider) and brings an Azure bundle here.
//
// Nothing is recognised as the reader's. AWS's findings recognise the
// account the scan read, since the reader's own credentials read it; the
// tenant would be its counterpart, but the classifier pins no population to
// an Entra tenant: the census records no membership for one, so a token
// from a work tenant is placed with a platform's users, unknown, and named
// to no owner (internal/ring, classify.go). An owner recognised for the
// tenant would move no population, and findings saying they recognised one
// would say something that changed nothing.

// azureProvider is the provider an Entra tenant's bundle names.
const azureProvider = "azure"

// The statuses the collector gives a list it read: read in full, refused
// before anything was answered, or answered in part and then refused or
// capped.
const (
	listRead    = "read"
	listRefused = "refused"
	listPartial = "partial"
)

// Where a door's credentials were read. Graph's beta and Azure Resource
// Manager's 2025-01-31-preview show a flexible credential's
// claimsMatchingExpression; Resource Manager's stable 2024-11-30 does not.
const (
	readAtGraphBeta  = "graph/beta"
	readAtARMPreview = "arm/2025-01-31-preview"
	readAtARMStable  = "arm/2024-11-30"
)

// The kinds of door, as the findings write a door's "door". An
// agentIdentityBlueprint is an application, and its door is an
// application's, its kind saying that its credentials open more
// (azureblueprint.go). A vendor's application is the service principal of
// an application another organisation registered, whose credentials are in
// that organisation's tenant (azurevendor.go).
const (
	doorApplication     = "application"
	doorBlueprint       = "agent-identity-blueprint"
	doorManagedIdentity = "managed-identity"
	doorVendor          = "vendor-application"
)

// The calls the collector reads its lists of applications, subscriptions
// and identities by, and their doors' credentials, as their refusals and
// limits name them; internal/collect/azure/collect.go writes them.
const (
	callApplications           = "GET graph.microsoft.com/v1.0/applications"
	callApplicationCredentials = "GET graph.microsoft.com/beta/applications/{id}/federatedIdentityCredentials"
	callBlueprintCredentials   = "GET graph.microsoft.com/beta/applications/{id}/microsoft.graph.agentIdentityBlueprint/federatedIdentityCredentials"
	callSubscriptions          = "GET management.azure.com/subscriptions"
	callIdentities             = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedIdentity/userAssignedIdentities"
	callIdentityCredentials    = "GET management.azure.com/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{resourceName}/federatedIdentityCredentials"
)

// AzureBundle is an Entra tenant's bundle as the engine reads it: the
// tenant, what the collector says of each list it read, every door, and
// what Microsoft refused and the collector capped. Each field is written in
// the findings under the member its comment names.
type AzureBundle struct {
	// Tenant is the Entra tenant the bundle was collected from, a GUID:
	// "tenant".
	Tenant string
	// CollectedAt and Collector are the bundle's "collected_at" and
	// "collector", written as the bundle writes them, or null when it
	// names none.
	CollectedAt *string
	Collector   *string
	// Applications is the status of the list of the tenant's application
	// registrations: "applications"."status". Values: read, refused,
	// partial.
	Applications string
	// Subscriptions is the list of subscriptions Azure Resource Manager
	// gave: "subscriptions".
	Subscriptions AzureSubscriptions
	// ServicePrincipals is what the bundle says of the tenant's service
	// principals, whether the vendors among them are known whole and how
	// many of every other kind it counted: "service_principals".
	ServicePrincipals AzureServicePrincipals
	// Doors is every application, every user-assigned managed identity and
	// every vendor's application the bundle holds, those with no credential
	// or grant among them: applications first, agentIdentityBlueprint
	// objects among them, then managed identities, then vendors'
	// applications, and each in the order of its ID: "doors".
	Doors []AzureDoor
	// Refused is every call the bundle says was refused, in its order:
	// "refused".
	Refused []AzureRefusal
	// Limits is every line the bundle says the collector capped or did not
	// keep something with, in its order: "limits".
	Limits []string
	digest [sha256.Size]byte
	// blueprints and agentIdentities are the tenant's lists of
	// agentIdentityBlueprint and agentIdentity objects, as the bundle
	// gives them, which say which applications are blueprints and what
	// each one's credentials also open (azureblueprint.go).
	blueprints      blueprintList
	agentIdentities agentIdentityList
	// blueprintsReferred is whether any application's door refers to
	// the one sentence that says why the list of blueprints was not read
	// whole, which the service principals' sentences then say.
	blueprintsReferred bool
	// subscriptionAt is where each subscription is among the Items of
	// Subscriptions, by its ID as they write it.
	subscriptionAt map[string]int
	// lines indexes Refused and Limits once, for every door and every
	// tenant-wide list to find its own in one look.
	lines bundleLines
}

// AzureSubscriptions is the list of subscriptions, as the findings write
// it under "subscriptions".
type AzureSubscriptions struct {
	// Status is what the collector says of the list: "status". Values:
	// read, refused, partial.
	Status string
	// Items are the subscriptions listed, in the order of their IDs:
	// "items".
	Items []AzureSubscription
}

// AzureSubscription is one subscription the bundle lists, as the findings
// write it among "subscriptions"."items". Its identities are doors, and are
// among the bundle's Doors; what is kept here is whose the subscription is
// and whether its identities were listed, since a subscription whose
// identities were refused has no door to say so on.
type AzureSubscription struct {
	// ID is the subscription's ID, a GUID: "id".
	ID string
	// Name is its displayName: "name".
	Name string
	// TenantID is the tenant Azure Resource Manager says the subscription
	// is in, which can be another than the bundle's: "tenantId".
	TenantID string
	// Identities is the status of the list of its user-assigned managed
	// identities: "identities"."status". Values: read, refused, partial.
	Identities string
	// Sentences are what no answer of the bundle counts of the
	// subscription: "sentences", written only where there are any.
	Sentences []Sentence
}

// AzureDoor is one workload identity of the bundle and its credentials, or
// a vendor's application and what it was granted, as the findings write it
// among "doors".
type AzureDoor struct {
	// Door is which kind of workload identity it is: "door". Values:
	// application, agent-identity-blueprint, managed-identity,
	// vendor-application.
	Door string
	// ID is an application's object ID, a GUID, a user-assigned managed
	// identity's Azure Resource Manager resource ID as ARM wrote it, or a
	// vendor's service principal's object ID, a GUID: "id".
	ID string
	// Name is an application's or a vendor's displayName, or an identity's
	// name: "name".
	Name string
	// AppID is an application's or a vendor's "appId", and SignInAudience
	// an application's "signInAudience", each written for those alone, an
	// agentIdentityBlueprint among the applications.
	AppID          string
	SignInAudience string
	// ClientID, PrincipalID and TenantID are the IDs Azure Resource Manager
	// gives an identity's service principal, and Subscription the ID of the
	// subscription it was listed in: "clientId", "principalId", "tenantId"
	// and "subscription", written for a managed identity alone.
	ClientID     string
	PrincipalID  string
	TenantID     string
	Subscription string
	// Status is what the collector says of the door's credentials:
	// "credentials"."status". Values: read, refused, partial.
	Status string
	// ReadAt is where they were read: "credentials"."read_at". Values:
	// graph/beta, arm/2025-01-31-preview, arm/2024-11-30.
	ReadAt string
	// Document is the door's credentials as the bundle file writes their
	// list, byte for byte, or a vendor's service principal as the bundle
	// file writes it: the document the door's answer reads, whose offsets
	// and lines count from the list's opening bracket, or the principal's
	// opening brace. Its SHA-256 is "document_sha256".
	Document []byte
	// AgentIdentities is, for an agentIdentityBlueprint alone, this
	// tenant's or another's whose principal is a vendor's door, the
	// agentIdentity objects of this tenant it created, as the bundle lists
	// them: "agent_identities", written for such a door alone.
	AgentIdentities *AzureAgentIdentities
	// Vendor is what the findings write of a vendor's application beside
	// its answer, written for such a door alone (azurevendor.go).
	Vendor *AzureVendor
	// Reach is what else the door's credentials open, or may open, one
	// sentence a line: for an agentIdentityBlueprint, every agentIdentity
	// it created and each one's agentUser; for an application not known
	// to be a blueprint or not, that it may be one; for a vendor's
	// application, what it was granted in this tenant and what of that was
	// not read. An application known not to be a blueprint, and a managed
	// identity, have none: "reach", written only when there is one.
	Reach  []Sentence
	listed credentialsListed
}

// AzureRefusal is one call the bundle says was refused, in Microsoft's code
// and words or in the collector's own, but for the people its message
// names, each read as (removed). It is written among "refused" as "call",
// "on", "code" and "message".
type AzureRefusal struct {
	Call, On, Code, Message string
}

// appIDHolders is the door that holds each appId the bundle has read so
// far, folded to ASCII lower case, in words. Microsoft calls an
// application's appId "The unique identifier for the application" and an
// "Alternate key"
// (https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0),
// and a vendor's application is registered in another tenant, so its appId
// is no application's of this one: no two applications, no two vendors,
// and no vendor and application of one tenant hold one appId. A bundle
// where two do is not as Graph answers, and each would take every
// agentIdentity created from that appId, so it is refused, as a bundle
// holding one object ID twice is.
type appIDHolders map[string]string

// hold records that holder holds appID, or refuses the bundle where a door
// read before it holds the same appId in any ASCII case.
func (h appIDHolders) hold(appID, holder string) error {
	if first, ok := h[foldASCII(appID)]; ok {
		return fmt.Errorf("the appId %+q is held by both %s and %s in this bundle, and an application's appId is its alternate key, which no other holds", appID, first, holder)
	}
	h[foldASCII(appID)] = holder
	return nil
}

// writtenOnce refuses a bundle in which an object the reader uses writes a
// member twice, or writes one of the members read there under a name that
// differs from its own only by case. The decoder takes a name in any case
// and the last of those it meets, and reads a second list into the items of
// the first, so such a bundle would read as whichever member came last: a
// door's credentials and then none are a door nobody can sign in through.
// A member the collector does not write is refused by its name, and a
// credential's own members are read by its door's answer.
func writtenOnce(raw []byte, root *node) error {
	r := &bundleReader{raw: raw}
	r.once(root, reflect.TypeFor[collectedAzure](), topLevel)
	return r.err
}

// topLevel is what a refusal calls the bundle's outermost object.
const topLevel = "top level"

// once checks the value n, which the decoder reads into a t, and every
// value the decoder reads within it.
func (r *bundleReader) once(n *node, t reflect.Type, path string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case r.err != nil || t == reflect.TypeFor[json.RawMessage]():
		return
	case t == reflect.TypeFor[writtenVendor]():
		t = reflect.TypeFor[collectedVendor]()
	}
	switch {
	case n.kind == kindArray && t.Kind() == reflect.Slice:
		for i, item := range n.items {
			r.once(item, t.Elem(), path+"["+strconv.Itoa(i)+"]")
		}
	case n.kind == kindObject && t.Kind() == reflect.Struct:
		fields := map[string]reflect.Type{}
		for i := range t.NumField() {
			fields[t.Field(i).Tag.Get("json")] = t.Field(i).Type
		}
		seen := map[string]bool{}
		for _, m := range n.members {
			field, known := fields[m.name]
			switch {
			case seen[m.name]:
				r.fail(path, "writes the member %s twice, and which of the two is meant is not known", strconv.QuoteToASCII(m.name))
				return
			case known:
				r.once(m.value, field, strings.TrimPrefix(path+"."+m.name, topLevel+"."))
			default:
				// The wide spelling makes one of every name a folding
				// might, the decoder's among them, which takes the long s
				// and the Kelvin sign for ASCII letters.
				wide := casefold.Wide(m.name)
				for name := range fields {
					if casefold.Wide(name) == wide {
						r.fail(path, "holds the member %s, which differs from %q only by case", strconv.QuoteToASCII(m.name), name)
						return
					}
				}
			}
			seen[m.name] = true
		}
		r.wholeList(n, fields, path)
		r.onlyWritten(n, fields, path)
	}
}

// onlyWritten refuses an object that holds a member the collector does not
// write there, as the Google Cloud reader does: one beside a list's status
// can say that the list is not what its status says, and one anywhere is
// another provider's, or what a collector newer than this engine writes
// and this engine would answer without.
func (r *bundleReader) onlyWritten(n *node, fields map[string]reflect.Type, path string) {
	for _, m := range n.members {
		if _, known := fields[m.name]; !known && r.err == nil {
			r.fail(path, "holds the member %s, which cloudarq-collect azure does not write", strconv.QuoteToASCII(m.name))
			r.err = fmt.Errorf("%w%s", r.err, ifNewer)
		}
	}
}

// ifNewer ends the refusal of a bundle for something this engine does not
// know, which a collector newer than it may have written.
const ifNewer = "; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again"

// wholeList refuses an object that names a next page, whichever of its members
// the page is of, and a list whose count is not the number it holds or that
// carries an annotation the reader does not know. The collector follows
// every next page and writes nothing of one, nor any annotation on a list,
// so what such a list holds in full is not known, whatever its status says.
func (r *bundleReader) wholeList(n *node, fields map[string]reflect.Type, path string) {
	if r.err != nil {
		return
	}
	held, list := 0, false
	for _, m := range n.members {
		if _, known := fields[m.name]; known && (m.name == "items" || m.name == "vendors") {
			held, list = len(m.value.items), true
		}
	}
	for _, m := range n.members {
		_, known := fields[m.name]
		switch {
		case known:
		case azure.NamesNextPage(m.name):
			if !isNull(m.value, r.raw) {
				r.fail(path, "names a next page in its member %s: it holds part of a list, and what the rest holds is not known", quote(m.name))
				return
			}
		case !list:
		case azure.NamesCount(m.name):
			if says := countWritten(m.value, r.raw); says != strconv.Itoa(held) {
				r.fail(path, "writes %s as %s and holds %d: whether it holds the whole list is not known", quote(m.name), says, held)
				return
			}
		case azure.UnknownAnnotation(m.name):
			r.fail(path, "holds the annotation %s, which the engine does not know: whether it holds the whole list is not known", quote(m.name))
			return
		}
	}
}

// countWritten is a count as a refusal quotes it: a number or null as
// written, a string quoted, and anything else by its kind.
func countWritten(v *node, raw []byte) string {
	switch v.kind {
	case kindObject:
		return "an object"
	case kindArray:
		return "a list"
	case kindString:
		return nameUpTo(v.text)
	}
	kept, _ := cutText(string(raw[v.start:v.end]))
	return kept
}

// noNullLists refuses a bundle that writes one of the newer lists null.
// Decoded into a pointer, null reads as the list left out, which an older
// collector's bundle does and which is read as not read; but the collector
// writes each list it reads, even empty, and never null, so null is neither
// and is refused as "applications": null is, in its words.
func noNullLists(raw []byte) error {
	var lists struct {
		Blueprints         json.RawMessage `json:"agent_identity_blueprints"`
		AgentIdentities    json.RawMessage `json:"agent_identities"`
		ServicePrincipals  json.RawMessage `json:"service_principals"`
		ResourcePrincipals json.RawMessage `json:"resource_principals"`
	}
	if err := json.Unmarshal(raw, &lists); err != nil {
		return fmt.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect writes", err)
	}
	for _, l := range []struct {
		what string
		raw  json.RawMessage
	}{
		{"this bundle's list of agentIdentityBlueprint objects", lists.Blueprints},
		{"this bundle's list of agentIdentity objects", lists.AgentIdentities},
		{"this bundle's list of service principals", lists.ServicePrincipals},
		{"this bundle's list of resource principals", lists.ResourcePrincipals},
	} {
		if string(l.raw) == "null" {
			return listOf(l.what, "", false, 0)
		}
	}
	return nil
}

// collectedAzure is the bundle's JSON, every member the collector writes: those
// no answer reads are named, so that what it does not write is told from
// them, and kept as they are written.
// A list's items are decoded only once the list is known to be present, so
// a list the bundle leaves out, or writes as null, is told from one it
// writes empty.
type collectedAzure struct {
	Format       *string `json:"format"`
	Provider     string  `json:"provider"`
	Tenant       string  `json:"tenant"`
	CollectedAt  *string `json:"collected_at"`
	Collector    *string `json:"collector"`
	Applications struct {
		Status string `json:"status"`
		Items  []struct {
			ID             string               `json:"id"`
			AppID          string               `json:"appId"`
			DisplayName    string               `json:"displayName"`
			SignInAudience string               `json:"signInAudience"`
			ODataType      *string              `json:"@odata.type"`
			Credentials    collectedCredentials `json:"credentials"`
		} `json:"items"`
	} `json:"applications"`
	// The lists a collector before the one that reads them never wrote
	// are nil here, and are read as not read: absent is not empty.
	Blueprints *struct {
		Status string `json:"status"`
		Items  []struct {
			ID    string `json:"id"`
			AppID string `json:"appId"`
		} `json:"items"`
	} `json:"agent_identity_blueprints"`
	AgentIdentities *struct {
		Status string `json:"status"`
		Items  []struct {
			ID          string `json:"id"`
			BlueprintID string `json:"agentIdentityBlueprintId"`
		} `json:"items"`
	} `json:"agent_identities"`
	// So are the lists of service principals and of the resource
	// principals their permissions are on (azurevendor.go).
	ServicePrincipals  *collectedPrincipals `json:"service_principals"`
	ResourcePrincipals []collectedResource  `json:"resource_principals"`

	Subscriptions struct {
		Status string `json:"status"`
		Items  []struct {
			SubscriptionID string          `json:"subscriptionId"`
			TenantID       string          `json:"tenantId"`
			DisplayName    string          `json:"displayName"`
			State          json.RawMessage `json:"state"`
			// The subscription's delegations, which no answer counts
			// (azuretenant.go).
			ManagedByTenants []struct {
				TenantID string `json:"tenantId"`
			} `json:"managedByTenants"`
			Definitions     *collectedDefinitions    `json:"registration_definitions"`
			Assignments     *collectedAssignments    `json:"registration_assignments"`
			ResourceGroups  *collectedResourceGroups `json:"resource_groups"`
			RoleDefinitions []struct {
				ID       json.RawMessage `json:"id"`
				Status   json.RawMessage `json:"status"`
				RoleName json.RawMessage `json:"roleName"`
			} `json:"role_definitions"`
			Identities struct {
				Status string `json:"status"`
				Items  []struct {
					ID          string               `json:"id"`
					Name        string               `json:"name"`
					ClientID    string               `json:"clientId"`
					PrincipalID string               `json:"principalId"`
					TenantID    string               `json:"tenantId"`
					Credentials collectedCredentials `json:"credentials"`
				} `json:"items"`
			} `json:"identities"`
		} `json:"items"`
	} `json:"subscriptions"`
	Refused []struct {
		Call    string `json:"call"`
		On      string `json:"on"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"refused"`
	Limits []string `json:"limits"`
}

// collectedCredentials is one door's credentials as the bundle writes them.
// Items stays the bundle's own bytes: the door's answer reads them as its
// document, and a decoder's copy would keep what it understood of them.
type collectedCredentials struct {
	Status string          `json:"status"`
	ReadAt string          `json:"read_at"`
	Items  json.RawMessage `json:"items"`
}

// BundleProvider is the provider a bundle names, so that the command hands
// each bundle to the reader of its provider before anything else of it is
// read; "" when the file is not JSON, names none, or names it more than
// once, which UnreadBundle refuses in its words.
func BundleProvider(raw []byte) string {
	var named struct {
		Provider string `json:"provider"`
	}
	if json.Unmarshal(raw, &named) != nil || providersWritten(raw) > 1 {
		return ""
	}
	return named.Provider
}

// providersWritten is how many members of the bundle's top level the
// decoder could read as its provider: those whose names some folding makes
// it, the decoder's among them, however their letters are escaped. The last
// of them would choose the reader, whichever the bundle is for.
func providersWritten(raw []byte) int {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if opens, err := decoder.Token(); err != nil || opens != json.Delim('{') {
		return 0
	}
	n := 0
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return n
		}
		if name, ok := name.(string); ok && casefold.Wide(name) == casefold.Wide("provider") {
			n++
		}
		var skipped json.RawMessage
		if decoder.Decode(&skipped) != nil {
			return n
		}
	}
	return n
}

// ReadAzureBundle reads an Entra tenant's bundle, refusing in words a
// person can act on anything that is not one tenant's bundle in the format
// this reads. Every message Microsoft or the collector wrote of a refusal,
// and every limit line, is read through the strip of people
// (azurecaller.go): a bundle a collector wrote before it took people out
// still names them, and the engine reads every bundle. A bundle wrong in
// more than one way is refused for the first of these: what it is (its
// format, provider and tenant), a member written twice or that a list never
// holds, a list written null, an ID of an application, a subscription or a
// managed identity that is not one or is held twice, and then what each
// list says of itself and of its lines, list by list. The digest is of the
// file as given.
func ReadAzureBundle(raw []byte) (AzureBundle, error) {
	if len(raw) > MaxBundleBytes {
		return AzureBundle{}, fmt.Errorf("this file is larger than %d MB, the most the engine reads of a bundle", MaxBundleBytes>>20)
	}
	if err := nesting(raw, MaxBundleNesting, "bundle"); err != nil {
		return AzureBundle{}, err
	}
	var c collectedAzure
	if err := json.Unmarshal(raw, &c); err != nil {
		return AzureBundle{}, fmt.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect writes", err)
	}
	switch {
	case c.Format == nil:
		return AzureBundle{}, fmt.Errorf("this file is not a CloudArq bundle: it names no format; give the engine the file cloudarq-collect writes")
	case *c.Format != BundleFormat:
		return AzureBundle{}, fmt.Errorf("this bundle's format is %+q, and this engine reads %s; if a newer cloudarq-collect wrote it, read it with a newer engine", *c.Format, BundleFormat)
	case c.Provider != azureProvider:
		return AzureBundle{}, otherProvider(c.Provider)
	case !isGUID(c.Tenant):
		return AzureBundle{}, fmt.Errorf("this bundle's tenant %+q is not an Entra tenant ID, which is a GUID", c.Tenant)
	}
	root, err := read(raw)
	if err != nil {
		return AzureBundle{}, fmt.Errorf("this file is not a CloudArq bundle (%v); give the engine the file cloudarq-collect writes", err)
	}
	if err := writtenOnce(raw, root); err != nil {
		return AzureBundle{}, err
	}
	if err := noNullLists(raw); err != nil {
		return AzureBundle{}, err
	}
	b := AzureBundle{
		Tenant: c.Tenant, CollectedAt: c.CollectedAt, Collector: c.Collector,
		Doors: []AzureDoor{}, Refused: []AzureRefusal{}, Limits: []string{}, digest: sha256.Sum256(raw),
	}
	// The refusals and limits are read first, since a door whose
	// credentials were not all read says why in their words. A refusal's
	// code is Microsoft's word as its message is, and a limit is the
	// collector's own sentence quoting what Microsoft answered, a host or
	// an item it did not keep, so each goes through the strip as a message
	// does; the strip leaves a text with no person in it as it is.
	for _, r := range c.Refused {
		b.Refused = append(b.Refused, AzureRefusal{Call: r.Call, On: r.On, Code: withoutAzurePeople(r.Code), Message: withoutAzurePeople(r.Message)})
	}
	for _, limit := range c.Limits {
		b.Limits = append(b.Limits, withoutAzurePeople(limit))
	}
	if err := c.ids(); err != nil {
		return AzureBundle{}, err
	}
	b.lines = indexLines(b.Refused, b.Limits, c.things())
	if err := b.readBlueprintLists(c); err != nil {
		return AzureBundle{}, err
	}
	apps := c.Applications
	if err := listOf("this bundle's list of applications", apps.Status, apps.Items != nil, len(apps.Items)); err != nil {
		return AzureBundle{}, err
	}
	if err := b.lines.contradict("this bundle's list of applications", apps.Status, "", callApplications); err != nil {
		return AzureBundle{}, err
	}
	b.Applications = apps.Status
	holders := appIDHolders{}
	for _, app := range apps.Items {
		if err := holders.hold(app.AppID, fmt.Sprintf("the application %+q", app.ID)); err != nil {
			return AzureBundle{}, err
		}
		d := AzureDoor{Door: doorApplication, ID: app.ID, Name: app.DisplayName, AppID: app.AppID, SignInAudience: app.SignInAudience}
		b.blueprintOf(&d, app.ODataType)
		d.Reach = append(d.Reach, applicationNotRead())
		if err := b.credentials(&d, app.Credentials); err != nil {
			return AzureBundle{}, err
		}
		b.Doors = append(b.Doors, d)
	}
	subs := c.Subscriptions
	if err := listOf("this bundle's list of subscriptions", subs.Status, subs.Items != nil, len(subs.Items)); err != nil {
		return AzureBundle{}, err
	}
	if err := b.lines.contradict("this bundle's list of subscriptions", subs.Status, "", callSubscriptions); err != nil {
		return AzureBundle{}, err
	}
	b.Subscriptions = AzureSubscriptions{Status: subs.Status, Items: []AzureSubscription{}}
	for _, s := range subs.Items {
		identities := s.Identities
		what := fmt.Sprintf("the list of user-assigned managed identities of subscription %+q", s.SubscriptionID)
		if err := listOf(what, identities.Status, identities.Items != nil, len(identities.Items)); err != nil {
			return AzureBundle{}, err
		}
		if err := b.lines.contradict(what, identities.Status, s.SubscriptionID, callIdentities); err != nil {
			return AzureBundle{}, err
		}
		sub := AzureSubscription{ID: s.SubscriptionID, Name: s.DisplayName, TenantID: s.TenantID, Identities: identities.Status}
		delegations, err := b.delegationSentence(sub, collectedDelegations{s.ManagedByTenants, s.Definitions, s.Assignments, s.ResourceGroups})
		if err != nil {
			return AzureBundle{}, err
		}
		if delegations != nil {
			sub.Sentences = append(sub.Sentences, *delegations)
		}
		b.Subscriptions.Items = append(b.Subscriptions.Items, sub)
		for _, identity := range identities.Items {
			d := AzureDoor{
				Door: doorManagedIdentity, ID: identity.ID, Name: identity.Name, ClientID: identity.ClientID,
				PrincipalID: identity.PrincipalID, TenantID: identity.TenantID, Subscription: s.SubscriptionID,
			}
			if err := b.credentials(&d, identity.Credentials); err != nil {
				return AzureBundle{}, err
			}
			b.Doors = append(b.Doors, d)
		}
	}
	// A list of resource principals left out or written as null is not
	// read, and every permission on one is named by its ID.
	if err := b.readVendors(c.ServicePrincipals, c.ResourcePrincipals, c.ResourcePrincipals != nil, holders); err != nil {
		return AzureBundle{}, err
	}
	// The collector sorts every list by its IDs; the engine sorts again,
	// so a bundle holding the same doors in another order gives the same
	// findings.
	slices.SortStableFunc(b.Subscriptions.Items, func(x, y AzureSubscription) int { return strings.Compare(x.ID, y.ID) })
	b.subscriptionAt = make(map[string]int, len(b.Subscriptions.Items))
	for i, s := range b.Subscriptions.Items {
		b.subscriptionAt[s.ID] = i
	}
	slices.SortStableFunc(b.Doors, func(x, y AzureDoor) int {
		return cmp.Or(cmp.Compare(x.rank(), y.rank()), strings.Compare(x.ID, y.ID))
	})
	return b, nil
}

// ids refuses an application, a subscription or a managed identity whose ID
// is not one, or is held twice. It is asked before any line is placed, since
// the IDs are what a line is placed by.
func (c *collectedAzure) ids() error {
	seen := map[string]bool{}
	for _, app := range c.Applications.Items {
		switch {
		case !isGUID(app.ID):
			return fmt.Errorf("the application ID %+q is not a GUID, and the engine reads a bundle whose every application ID is one", app.ID)
		case !isGUID(app.AppID):
			return fmt.Errorf("the application %+q has the appId %+q, which is not a GUID, and the engine reads a bundle whose every appId is one", app.ID, app.AppID)
		case seen[foldASCII(app.ID)]:
			return fmt.Errorf("the application %+q appears twice in this bundle", app.ID)
		}
		seen[foldASCII(app.ID)] = true
	}
	clear(seen)
	for _, s := range c.Subscriptions.Items {
		switch {
		case !isGUID(s.SubscriptionID):
			return fmt.Errorf("the subscription ID %+q is not a GUID, and the engine reads a bundle whose every subscription ID is one", s.SubscriptionID)
		case seen["subscription "+foldASCII(s.SubscriptionID)]:
			return fmt.Errorf("the subscription %+q appears twice in this bundle", s.SubscriptionID)
		}
		seen["subscription "+foldASCII(s.SubscriptionID)] = true
		for _, identity := range s.Identities.Items {
			named, ok := userAssignedIdentity(identity.ID)
			switch {
			case !ok:
				return fmt.Errorf("the managed identity %+q is not named by a user-assigned identity's resource ID, /subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}", identity.ID)
			case !equalFoldASCII(named, s.SubscriptionID):
				return fmt.Errorf("the managed identity %+q is listed in subscription %s and its ID names subscription %+q, so this bundle is not as cloudarq-collect wrote it", identity.ID, s.SubscriptionID, named)
			case seen["identity "+foldASCII(identity.ID)]:
				return fmt.Errorf("the managed identity %+q appears twice in this bundle", identity.ID)
			}
			seen["identity "+foldASCII(identity.ID)] = true
		}
	}
	return nil
}

// listOf checks what a bundle says of one list: a status the collector
// writes, a list of items present, even an empty one, since a list left
// out says nothing of what it holds, and no items held by a list refused
// before anything was answered.
func listOf(what, status string, present bool, held int) error {
	switch {
	case status != listRead && status != listRefused && status != listPartial:
		return fmt.Errorf("%s says %+q, which is none of read, refused and partial, so this bundle is not as cloudarq-collect wrote it", what, status)
	case !present:
		return fmt.Errorf("%s holds no list of items, not even an empty one, so what it holds is not known; this bundle is not as cloudarq-collect wrote it", what)
	case status == listRefused && held > 0:
		return fmt.Errorf("%s says refused and holds %d, so this bundle is not as cloudarq-collect wrote it", what, held)
	}
	return nil
}

// credentials reads what the bundle holds of a door's credentials into the
// door: the list's status, and where it was read, which is where the
// collector reads a door of its kind; the list itself, every item of it an
// object and, for a managed identity, a resource whose every id is one of
// that identity's credentials, so that no credential is answered as
// another door's; and the bundle's refusals and limits that name the door.
func (b *AzureBundle) credentials(d *AzureDoor, c collectedCredentials) error {
	what := "the credentials of the " + d.Noun() + " " + strconv.QuoteToASCII(d.ID)
	present := len(c.Items) > 0 && string(c.Items) != "null"
	var items []*node
	if present {
		list, err := read(c.Items)
		if err != nil {
			return fmt.Errorf("read %s: %w", what, err)
		}
		if list.kind != kindArray {
			return fmt.Errorf("%s are not a list, so this bundle is not as cloudarq-collect wrote it", what)
		}
		items = list.items
	}
	if err := listOf(what, c.Status, present, len(items)); err != nil {
		return err
	}
	calls := []string{callApplicationCredentials, callBlueprintCredentials}
	if d.Door == doorManagedIdentity {
		calls = []string{callIdentityCredentials}
	}
	if err := b.lines.contradict(what, c.Status, d.ID, calls...); err != nil {
		return err
	}
	switch {
	case c.ReadAt != readAtGraphBeta && c.ReadAt != readAtARMPreview && c.ReadAt != readAtARMStable:
		return fmt.Errorf("%s say they were read at %+q, which is none of %s, %s and %s", what, c.ReadAt, readAtGraphBeta, readAtARMPreview, readAtARMStable)
	case d.Door != doorManagedIdentity && c.ReadAt != readAtGraphBeta:
		return fmt.Errorf("%s say they were read at %s, and the collector reads an application's at %s", what, c.ReadAt, readAtGraphBeta)
	case d.Door == doorManagedIdentity && c.ReadAt == readAtGraphBeta:
		return fmt.Errorf("%s say they were read at %s, and the collector reads a managed identity's at %s or %s", what, c.ReadAt, readAtARMPreview, readAtARMStable)
	}
	for i, item := range items {
		if item.kind != kindObject {
			return fmt.Errorf("credential %d of the %s %s is not a JSON object, and a credential is one", i+1, d.Noun(), strconv.QuoteToASCII(d.ID))
		}
		if d.Door == doorManagedIdentity {
			if err := credentialOf(d.ID, i, item); err != nil {
				return err
			}
		}
	}
	d.Status, d.ReadAt, d.Document = c.Status, c.ReadAt, c.Items
	d.listed = credentialsListed{status: c.Status, readAt: c.ReadAt}
	d.listed.refused, d.listed.limits = b.lines.ofDoor(d.ID, calls...)
	return nil
}

// credentialOf checks that credential i of the managed identity names
// itself one of that identity's credentials in every id member it writes,
// in any ASCII case, as Resource Manager writes a credential's ID: the
// identity's own ID, then /federatedIdentityCredentials/ and the
// credential's name. An item that names no id is not known to be the
// identity's at all.
func credentialOf(identity string, i int, item *node) error {
	under := identity + "/federatedIdentityCredentials/"
	ids := 0
	for _, m := range item.members {
		if foldASCII(m.name) != "id" {
			continue
		}
		ids++
		if m.value.kind != kindString {
			return fmt.Errorf("credential %d of the managed identity %+q writes an id that is not a string, so whose it is is not known", i+1, identity)
		}
		id := m.value.text
		name, ok := cutPrefixFold(id, under)
		if !ok || name == "" || name == "." || name == ".." || strings.Contains(name, "/") || holdsSpace(name) {
			return fmt.Errorf("credential %d of the managed identity %+q has the id %+q, which is not one of that identity's credentials, so this bundle is not as cloudarq-collect wrote it", i+1, identity, id)
		}
	}
	if ids == 0 {
		return fmt.Errorf("credential %d of the managed identity %+q names no id, so whose it is is not known", i+1, identity)
	}
	return nil
}

// userAssignedIdentity reads a user-assigned managed identity's resource
// ID as Azure Resource Manager writes one,
// /subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name},
// ARM's fixed words in any ASCII case and no segment empty, "." or "..",
// the rule the collector asks a door's credentials by; and gives the
// subscription it names. A line of the bundle names an ID between two
// spaces, so an ID that holds one, or a control character, is none.
func userAssignedIdentity(id string) (subscription string, ok bool) {
	segments := strings.Split(id, "/")
	if len(segments) != 9 || segments[0] != "" || holdsSpace(id) {
		return "", false
	}
	for _, s := range segments[1:] {
		if s == "" || s == "." || s == ".." {
			return "", false
		}
	}
	for _, fixed := range [...]struct {
		at   int
		word string
	}{{1, "subscriptions"}, {3, "resourcegroups"}, {5, "providers"}, {6, "microsoft.managedidentity"}, {7, "userassignedidentities"}} {
		if !equalFoldASCII(segments[fixed.at], fixed.word) {
			return "", false
		}
	}
	return segments[2], true
}

// holdsSpace is whether s holds a space or a control character of ASCII.
func holdsSpace(s string) bool {
	return strings.ContainsFunc(s, isSpace)
}

// isGUID is whether s is a GUID as Microsoft writes one: 8-4-4-4-12
// hexadecimal digits, in either case.
func isGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func equalFoldASCII(a, b string) bool { return foldASCII(a) == foldASCII(b) }

// cutPrefixFold is s after prefix, compared in any ASCII case, and whether
// s begins with it.
func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) < len(prefix) || !equalFoldASCII(s[:len(prefix)], prefix) {
		return "", false
	}
	return s[len(prefix):], true
}

// door is the door's kind as the answer's words name it.
func (d AzureDoor) door() door {
	switch d.Door {
	case doorManagedIdentity:
		return managedIdentity
	case doorBlueprint:
		return agentIdentityBlueprint
	case doorVendor:
		return vendorApplication
	}
	return application
}

// rank is where the door sorts among the kinds: 0 for an application, an
// agentIdentityBlueprint among them, so that the doors sort applications
// first whichever an application is known to be; 1 for a managed identity;
// and 2 for a vendor's application.
func (d AzureDoor) rank() int {
	switch d.Door {
	case doorManagedIdentity:
		return 1
	case doorVendor:
		return 2
	}
	return 0
}

// Noun is what the findings' words call the door: an application, a
// blueprint, a managed identity, or a vendor's application.
func (d AzureDoor) Noun() string { return d.door().noun() }

// Answer is the door's answer with the owners declared, one a line: the
// answer AzureAnswerFor gives its credentials, in the door's own words,
// and, for a door whose credentials were not all read whole, what was not
// and why, in the bundle's own refusals and limits; or, for a vendor's
// application, the answer its service principal gives of where its
// credentials are (azurevendor.go).
func (d AzureDoor) Answer(owners []byte) AzureAnswer {
	if d.Vendor != nil {
		return d.vendorAnswer(owners)
	}
	listed := d.listed
	a, _ := azureAnswerListed(d.Document, owners, d.door(), nil, &listed)
	return AzureAnswer{Answer: a, Dialect: azureDialect}
}

// Text is the door's answer as a terminal shows it: a vendor's
// application's in its own words, and every other door's as its answer is
// shown.
func (d AzureDoor) Text(a AzureAnswer, o Options) string {
	if d.Vendor != nil {
		return d.vendorText(a, o)
	}
	return a.Text(o)
}

// ExplainWays is what --explain prints of the door's answer, as
// Answer.ExplainWays prints a role's, under a heading that names the door.
func (d AzureDoor) ExplainWays(a AzureAnswer) []string {
	lines := a.ExplainWays("")
	if len(lines) > 0 {
		lines[0] = "cloudarq admits, who and how, for the " + d.Noun() + " " + strconv.QuoteToASCII(d.Name) + ":"
	}
	return lines
}

// Elsewhere is what the findings say beside a managed identity listed in a
// subscription Azure Resource Manager places in another tenant than the
// bundle's: whose subscription it is, since the identity is answered all
// the same and nothing of it is taken for the tenant's own. It is empty
// for any other door.
func (b AzureBundle) Elsewhere(d AzureDoor) string {
	at, listed := b.subscriptionAt[d.Subscription]
	if d.Door != doorManagedIdentity || !listed || equalFoldASCII(b.Subscriptions.Items[at].TenantID, b.Tenant) {
		return ""
	}
	s := b.Subscriptions.Items[at]
	where := "This managed identity is in subscription " + strconv.QuoteToASCII(s.Name) + " (" + s.ID + "), "
	if s.TenantID == "" {
		return withoutControls(where + "for which Azure Resource Manager names no tenant, so whether it is in the tenant this bundle was read from is not known.")
	}
	return withoutControls(where + "which Azure Resource Manager says is in tenant " + strconv.QuoteToASCII(s.TenantID) + ", not the tenant this bundle was read from.")
}

// AzureFindings reads an Entra tenant's bundle and renders its findings as
// JSON: every door answered with the owners declared, one a line, as
// AzureAnswerFor takes them, beside what the bundle says of each list and
// of each door's credentials; and engine, this engine's name and version.
// A bundle this does not read renders as the format and the reason alone.
func AzureFindings(bundle, owners []byte, engine string) []byte {
	return AppendAzureFindings(nil, bundle, owners, engine)
}

// AppendAzureFindings appends to dst what AzureFindings renders and
// returns the extended buffer. The findings are written as the AWS
// findings are, member by member and byte for byte the same for the same
// bundle and owners: format; provider, which is azure; tenant;
// applications and subscriptions, each list's status and, for each
// subscription, its ID, name, tenant, the status of its identities and
// what no answer counts of it;
// service_principals, the list's status, its counts and its sentences;
// collected_at, collector, engine and bundle_sha256; doors, each with its
// kind, ID and name, an application's appId and signInAudience, an
// identity's clientId, principalId, tenantId and subscription, or a
// vendor's appId, appOwnerOrganizationId, servicePrincipalType,
// verifiedPublisher and the statuses of its two lists, a credentials
// door's status and read_at, document_sha256, a blueprint's
// agent_identities, reach, and its answer; then refused, each call with
// what it was on, its code and its message, and limits.
func AppendAzureFindings(dst, bundle, owners []byte, engine string) []byte {
	e := &encoder{b: dst}
	saved := e.begin()
	e.str("format", FindingsFormat)
	b, err := ReadAzureBundle(bundle)
	if err != nil {
		e.str("error", err.Error())
		e.end(saved)
		return e.b
	}
	e.str("provider", azureProvider)
	e.str("tenant", b.Tenant)
	e.status("applications", b.Applications)
	e.subscriptions(b.Subscriptions)
	e.servicePrincipals(b.ServicePrincipals)
	e.optional("collected_at", b.CollectedAt)
	e.optional("collector", b.Collector)
	e.str("engine", engine)
	e.str("bundle_sha256", hex.EncodeToString(b.digest[:]))
	e.key("doors")
	e.b = append(e.b, '[')
	for i, d := range b.Doors {
		e.comma(i)
		e.door(d, d.Answer(owners))
	}
	e.b = append(e.b, ']')
	e.key("refused")
	e.b = append(e.b, '[')
	for i, r := range b.Refused {
		e.comma(i)
		inner := e.begin()
		e.str("call", r.Call)
		e.str("on", r.On)
		e.str("code", r.Code)
		e.str("message", r.Message)
		e.end(inner)
	}
	e.b = append(e.b, ']')
	e.key("limits")
	e.b = append(e.b, '[')
	for i, limit := range b.Limits {
		e.comma(i)
		e.quote(limit)
	}
	e.b = append(e.b, ']')
	e.end(saved)
	return e.b
}

// status writes an object holding a list's status alone.
func (e *encoder) status(name, status string) {
	e.key(name)
	saved := e.begin()
	e.str("status", status)
	e.end(saved)
}

// subscriptions writes the list of subscriptions.
func (e *encoder) subscriptions(s AzureSubscriptions) {
	e.key("subscriptions")
	saved := e.begin()
	e.str("status", s.Status)
	e.key("items")
	e.b = append(e.b, '[')
	for i, item := range s.Items {
		e.comma(i)
		inner := e.begin()
		e.str("id", item.ID)
		e.str("name", item.Name)
		e.str("tenantId", item.TenantID)
		e.status("identities", item.Identities)
		if len(item.Sentences) > 0 {
			e.sentences("sentences", item.Sentences)
		}
		e.end(inner)
	}
	e.b = append(e.b, ']')
	e.end(saved)
}

// door writes one door and its answer.
func (e *encoder) door(d AzureDoor, a AzureAnswer) {
	saved := e.begin()
	e.str("door", d.Door)
	e.str("id", d.ID)
	e.str("name", d.Name)
	switch {
	case d.Vendor != nil:
		e.str("appId", d.AppID)
		e.vendor(d.Vendor)
	case d.Door != doorManagedIdentity:
		e.str("appId", d.AppID)
		e.str("signInAudience", d.SignInAudience)
	default:
		e.str("clientId", d.ClientID)
		e.str("principalId", d.PrincipalID)
		e.str("tenantId", d.TenantID)
		e.str("subscription", d.Subscription)
	}
	if d.Vendor == nil {
		e.key("credentials")
		inner := e.begin()
		e.str("status", d.Status)
		e.str("read_at", d.ReadAt)
		e.end(inner)
	}
	digest := sha256.Sum256(d.Document)
	e.str("document_sha256", hex.EncodeToString(digest[:]))
	if d.AgentIdentities != nil {
		e.key("agent_identities")
		inner := e.begin()
		e.str("status", d.AgentIdentities.Status)
		e.strings("ids", d.AgentIdentities.IDs)
		e.end(inner)
	}
	if len(d.Reach) > 0 {
		e.key("reach")
		e.b = append(e.b, '[')
		for i, s := range d.Reach {
			e.comma(i)
			inner := e.begin()
			e.str("sentence", s.Sentence)
			e.spans("spans", s.Spans)
			e.end(inner)
		}
		e.b = append(e.b, ']')
	}
	e.key("answer")
	e.azureAnswer(a)
	e.end(saved)
}

// ---- what a bundle says of how a door's credentials were read ----

// credentialsListed is what a bundle says of how one door's credentials
// were listed: the list's status, where it was read, and the bundle's
// refusals and limits that name the door. A door's answer is given whole
// only when its list was read in full at a version that shows every
// credential whole; otherwise the answer says what was not, and why.
type credentialsListed struct {
	status, readAt string
	refused        []AzureRefusal
	limits         []string
}

// incomplete reports whether the credentials a bundle holds of a door may
// not be all it holds in Entra, or not all of each: the list was refused,
// or read in part, or read at Resource Manager's stable version, which
// shows no flexible credential's expression and is not known to list every
// flexible credential. A document handed alone, listed nil, says nothing of
// how it was listed: its answer says so in its own words, and never proves
// a fix (azurefix.go), since it is not known to hold every credential.
func (l *credentialsListed) incomplete() bool {
	return l != nil && (l.status != listRead || l.readAt == readAtARMStable)
}

// notKnownWords is the headline of a door whose credentials were not all
// read whole and of which the answer can say nothing further: who signs in
// through them is not known, and why.
func (l *credentialsListed) notKnownWords(d door) []Span {
	s := spans(Span{Text: "Who can sign in as this " + d.noun() + " through federated identity credentials is not known", Mark: "unknown"}, Span{Text: ": "})
	return append(append(s, l.unreadWords()...), Span{Text: "."})
}

// noneWords is the headline of a door whose credentials were read in full,
// at a version that shows each whole, and are none.
func (l *credentialsListed) noneWords(d door) []Span { return noneListedWords(d) }

// unreadWords says which of the door's credentials were not read whole,
// and why: those not read, in the words of the bundle's refusals and limits
// that name the door, and, for a list read, even in part, at Resource
// Manager's stable version, what that version does not show. A list
// refused there was read at no version, and is not said to have been.
func (l *credentialsListed) unreadWords() []Span {
	var clauses [][]Span
	switch l.status {
	case listRefused:
		clauses = append(clauses, l.why("its credentials were not read"))
	case listPartial:
		clauses = append(clauses, l.why("not every one of its credentials was read"))
	}
	if l.readAt == readAtARMStable && l.status != listRefused {
		clauses = append(clauses, spans(Span{Text: "the credentials were read at api-version "}, Span{Text: "2024-11-30", Mark: "code"},
			Span{Text: " of Azure Resource Manager, which shows no flexible credential's "}, Span{Text: "claimsMatchingExpression", Mark: "code"},
			Span{Text: " and is not known to list every flexible credential"}))
	}
	var s []Span
	for i, clause := range clauses {
		if i > 0 {
			s = append(s, Span{Text: "; "})
		}
		s = append(s, clause...)
	}
	return s
}

// why is what was not read, then the refusals and limits the bundle names
// the door in, each in the collector's words, or that the bundle names
// none.
func (l *credentialsListed) why(lead string) []Span { return becauseOf(lead, l.refused, l.limits) }

// The bounds on what one door quotes of why: one refusal or limit can be
// shared by every door of the bundle, and each door quoting it whole would
// make the findings grow as the doors times its length. The findings' own
// refused and limits hold every one whole, once. The words of a cut name
// reasonBytes as written here.
const (
	reasonsQuoted = 8
	reasonBytes   = 1024
)

// becauseOf is lead, what was not read, then the refusals and limits that
// say why, each in the collector's words, or that the bundle says nothing
// of why. It quotes at most reasonsQuoted of them, each cut at a rune
// boundary to at most reasonBytes bytes, and says where the rest, and the
// rest of one cut, are whole.
func becauseOf(lead string, refused []AzureRefusal, limits []string) []Span {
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
		if reasons == reasonsQuoted {
			break
		}
		add(Span{Text: "the collector was refused "}, Span{Text: callOrQuoted(r.Call), Mark: "code"}, Span{Text: " with "}, Span{Text: codeOrQuoted(r.Code), Mark: "code"}, Span{Text: ", " + quotedUpTo(r.Message)})
	}
	for _, limit := range limits {
		if reasons == reasonsQuoted {
			break
		}
		add(Span{Text: "the collector says " + quotedUpTo(limit)})
	}
	if more := len(refused) + len(limits) - reasons; more > 0 {
		s = append(s, Span{Text: ", and " + strconv.Itoa(more) + " more, each in full in the findings' refused and limits"})
	}
	return s
}

// quotedUpTo is text quoted, cut first where it is longer than reasonBytes,
// with a word saying so.
func quotedUpTo(text string) string {
	kept, cut := cutText(text)
	if !cut {
		return quote(text)
	}
	return quote(kept) + " (cut at 1,024 bytes, and whole in the findings' refused and limits)"
}

// cutText is text cut at the last rune boundary within reasonBytes bytes,
// and whether it was longer.
func cutText(text string) (kept string, cut bool) {
	if len(text) <= reasonBytes {
		return text, false
	}
	at := reasonBytes
	for at > 0 && !utf8.RuneStart(text[at]) {
		at--
	}
	return text[:at], true
}

// cutInBundle is what is said after a name cut where it is long: a name the
// bundle writes once can be said by every door it is on, so what is said of
// the doors would otherwise grow with their number times its length.
const cutInBundle = " (cut at 1,024 bytes, and whole in the bundle)"

// nameUpTo is a name quoted, cut first where it is longer than reasonBytes,
// with a word saying so.
func nameUpTo(name string) string {
	kept, cut := cutText(name)
	if !cut {
		return quote(name)
	}
	return quote(kept) + cutInBundle
}

// noneListedWords is the headline of a door whose credentials were read in
// full, at a version that shows each whole, and are none.
func noneListedWords(d door) []Span {
	return spans(Span{Text: "Nobody", Mark: "exact"}, Span{Text: " can sign in as this " + d.noun() + " through a federated identity credential: Microsoft listed none on it."})
}

// DoorsNotWhole reports whether the tenant's list of applications, or of
// its service principals, which holds the vendors' applications, or of
// the subscriptions or a subscription's user-assigned managed identities,
// was refused or read in part, or a bundle holds no list of service
// principals, so that a door of the tenant, which could admit anyone, may
// be missing from the bundle. That the subscriptions listed are only those
// the sign-in was granted access to, which every bundle says, is not
// counted here, nor a list of subscriptions capped or refused after its
// first page, which stays partial.
func (b AzureBundle) DoorsNotWhole() bool {
	if b.Applications != "read" || b.ServicePrincipals.Status != "read" || b.Subscriptions.Status == "refused" {
		return true
	}
	for _, s := range b.Subscriptions.Items {
		if s.Identities != "read" {
			return true
		}
	}
	return false
}

// Verdict is the tenant's verdict, with the owners declared, as a gate
// reads the whole bundle: every door's answer's verdict held together,
// and the bundle's own (ofBundle).
func (b AzureBundle) Verdict(owners []byte) Verdict {
	var v Verdict
	for _, door := range b.Doors {
		v = v.join(door.Answer(owners).bundled())
	}
	return v.ofBundle(len(b.Refused) > 0 || len(b.Limits) > 0, b.DoorsNotWhole())
}
