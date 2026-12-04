//go:build !tinygo

package report

import (
	"encoding/json"
	"fmt"
	"strconv"
)

// What a bundle holds beside its doors and no answer counts, said as a
// limit of the answers and never as one of them: the Azure Lighthouse
// delegations on each subscription, through which principals hold Azure
// roles that the subscription's own role assignments never show.

// The calls the collector reads a subscription's delegations with, as its
// refusals name them.
const (
	callRegistrationDefinitions = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.ManagedServices/registrationDefinitions"
	callRegistrationAssignments = "GET management.azure.com/{scope}/providers/Microsoft.ManagedServices/registrationAssignments"
	callResourceGroups          = "GET management.azure.com/subscriptions/{subscriptionId}/resourcegroups"
	callRoleDefinition          = "GET management.azure.com/subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}"
)

// collectedDelegations is what a subscription of the bundle holds of its
// delegations: a list a collector before the one that reads it never wrote
// is nil, and is read as not read.
type collectedDelegations struct {
	ManagedByTenants []struct {
		TenantID string `json:"tenantId"`
	}
	Definitions    *collectedDefinitions
	Assignments    *collectedAssignments
	ResourceGroups *collectedResourceGroups
}

type collectedDefinitions struct {
	Status string `json:"status"`
	Items  []struct {
		ID                  json.RawMessage `json:"id"`
		ManagedByTenantID   string          `json:"managedByTenantId"`
		ManagedByTenantName json.RawMessage `json:"managedByTenantName"`
		Authorizations      []struct {
			RoleDefinitionID           json.RawMessage `json:"roleDefinitionId"`
			DelegatedRoleDefinitionIDs json.RawMessage `json:"delegatedRoleDefinitionIds"`
			Principal                  json.RawMessage `json:"principal"`
		} `json:"authorizations"`
		EligibleAuthorizations []struct {
			RoleDefinitionID          json.RawMessage `json:"roleDefinitionId"`
			Principal                 json.RawMessage `json:"principal"`
			MultiFactorAuthProvider   json.RawMessage `json:"multiFactorAuthProvider"`
			MaximumActivationDuration json.RawMessage `json:"maximumActivationDuration"`
			Approvers                 json.RawMessage `json:"approvers"`
		} `json:"eligibleAuthorizations"`
	} `json:"items"`
}

type collectedAssignments struct {
	Status string `json:"status"`
	Items  []struct {
		ID                       string          `json:"id"`
		Scope                    json.RawMessage `json:"scope"`
		RegistrationDefinitionID json.RawMessage `json:"registrationDefinitionId"`
	} `json:"items"`
}

// collectedResourceGroups is the list of a subscription's resource groups:
// the collector writes among its items only a group whose own assignments
// were not read whole.
type collectedResourceGroups struct {
	Status string `json:"status"`
	// ReadWhole is how many groups' assignments were read whole. How many
	// were not asked for, in a subscription where no group can be
	// delegated, is not_asked, and leaves nothing unknown.
	ReadWhole *int `json:"read_whole"`
	NotAsked  *int `json:"not_asked"`
	Items     []struct {
		ID          string `json:"id"`
		Assignments struct {
			Status json.RawMessage `json:"status"`
		} `json:"registration_assignments"`
	} `json:"items"`
}

// delegationSentence says once, for the subscription s, that the Azure
// Lighthouse delegations on it are counted in no answer, with what the
// bundle holds of them, what of them was not read, and each managing tenant
// Azure Resource Manager names that no definition read names; nil where
// every list of them was read whole, none holds any and no tenant is
// named. It is a limit of every answer of the bundle and no answer of its
// own, so it bounds what an exact beside it covers: the ways to sign in as
// one identity, and never the subscription's Azure roles.
func (b *AzureBundle) delegationSentence(s AzureSubscription, c collectedDelegations) (*Sentence, error) {
	var clauses [][]Span
	var absent []string
	unread, definitions, assignments := false, 0, 0
	list := func(noun, call string, present bool, read func() (status string, items bool), held int) error {
		if !present {
			absent = append(absent, "no list of its "+noun)
			return nil
		}
		status, items := read()
		if err := listOf("the list of "+noun+" of subscription "+strconv.QuoteToASCII(s.ID), status, items, held); err != nil {
			return err
		}
		refused, limit := b.lines.against(s.ID, call)
		switch {
		case status == listRefused || status == listRead && refused != nil:
			unread = true
			clauses = append(clauses, spans(Span{Text: "its list of " + noun + " "}, Span{Text: "was refused", Mark: "unknown"}))
		case status == listPartial || status == listRead && limit != nil:
			unread = true
			clauses = append(clauses, spans(Span{Text: "its list of " + noun + " "}, Span{Text: "was read in part", Mark: "unknown"}))
		}
		return nil
	}
	named := map[string]bool{}
	d, a, g := c.Definitions, c.Assignments, c.ResourceGroups
	if d != nil {
		definitions = len(d.Items)
		for _, item := range d.Items {
			named[foldASCII(item.ManagedByTenantID)] = true
		}
	}
	if a != nil {
		assignments = len(a.Items)
	}
	if err := list("registration definitions", callRegistrationDefinitions, d != nil, func() (string, bool) { return d.Status, d.Items != nil }, definitions); err != nil {
		return nil, err
	}
	if err := list("registration assignments", callRegistrationAssignments, a != nil, func() (string, bool) { return a.Status, a.Items != nil }, assignments); err != nil {
		return nil, err
	}
	if err := list("resource groups", callResourceGroups, g != nil, func() (string, bool) { return g.Status, g.Items != nil }, 0); err != nil {
		return nil, err
	}
	if g != nil {
		groups := counted(len(g.Items), "resource group")
		// a line on a group's assignments beside no group that says its own
		// were not read is a group the bundle does not name
		if len(g.Items) == 0 && b.lines.at[lineName{callRegistrationAssignments, foldASCII(s.ID) + underGroup}] != nil {
			groups = "a resource group"
		}
		if len(g.Items) > 0 || groups == "a resource group" {
			unread = true
			clauses = append(clauses, spans(Span{Text: "the registration assignments of " + groups + " of it "}, Span{Text: "were not read whole", Mark: "unknown"}))
		}
		if g.ReadWhole == nil {
			unread = true
			clauses = append(clauses, spans(Span{Text: "how many of its resource groups had their registration assignments read whole "}, Span{Text: "is not said", Mark: "unknown"}))
		}
	}
	if c.ManagedByTenants == nil {
		absent = append(absent, "no list of the tenants that manage it")
	}
	if len(absent) > 0 {
		unread = true
		clauses = append(clauses, spans(Span{Text: "this bundle holds " + prose(absent)}))
	}
	if definitions+assignments > 0 {
		clauses = append([][]Span{spans(Span{Text: "this bundle holds " + counted(definitions, "registration definition") + " and " + counted(assignments, "registration assignment") + " of them"})}, clauses...)
	}
	for _, t := range c.ManagedByTenants {
		if !isGUID(t.TenantID) {
			return nil, fmt.Errorf("the tenant %+q that manages the subscription %+q is not an Entra tenant ID, which is a GUID", t.TenantID, s.ID)
		}
		if !named[foldASCII(t.TenantID)] {
			clauses = append(clauses, spans(Span{Text: "Azure Resource Manager names the tenant "}, Span{Text: t.TenantID, Mark: "code"},
				Span{Text: " as managing it, and "}, Span{Text: "no registration definition here names that tenant", Mark: "unknown"}))
		}
	}
	if len(clauses) == 0 {
		return nil, nil
	}
	out := spans(Span{Text: "Azure Lighthouse delegations on the subscription " + quote(s.Name) + " (" + s.ID + ") "})
	if unread {
		out = append(out, spans(Span{Text: "were not read whole", Mark: "unknown"}, Span{Text: " and "})...)
	}
	out = append(out, spans(Span{Text: "are "}, Span{Text: "not counted in any answer here", Mark: "unknown"}, Span{Text: ": "})...)
	for i, clause := range clauses {
		if i > 0 {
			out = append(out, Span{Text: "; "})
		}
		out = append(out, clause...)
	}
	return sentence(append(out, spans(Span{Text: "; an exact in an answer here is of who can sign in as the identity it is on, never of who holds an Azure role on this subscription or its resource groups."})...)), nil
}

// applicationNotRead says once, on every application and blueprint, which
// of its other ways in no read of the collector lists: its secrets and
// certificates, doors of their own, and its owners. The door's answer is of
// its federated identity credentials alone, so one with none of them has
// these all the same.
func applicationNotRead() Sentence {
	return *sentence(spans(Span{Text: "Not read", Mark: "unknown"}, Span{Text: ": the "}, Span{Text: "passwordCredentials", Mark: "code"}, Span{Text: " and "},
		Span{Text: "keyCredentials", Mark: "code"}, Span{Text: " of this application, its secrets and certificates, which are doors of their own and are not answered here, and who its owners are."}))
}

// NoDoorText is what the command prints of a bundle that holds no door, in
// place of the doors' answers, so that no door is never silence; whether
// the lists that would hold one were read whole, TenantText says after it.
func (b AzureBundle) NoDoorText(o Options) string {
	if len(b.Doors) > 0 {
		return ""
	}
	t := &text{colour: o.Colour}
	t.line(t.paint(spans(Span{Text: "This bundle holds no application, no user-assigned managed identity and no vendor's service principal, so nothing is answered as a door here."})))
	return t.b.String() + "\n"
}

// TenantText is what the command prints of the tenant after every door and
// before its service principals: each list that would hold a door and was
// not read whole, as the findings' status says, and what no answer counts,
// each sentence on a line of its own, in the colours its marks earn, and a
// blank line after them, or nothing where there is none.
func (b AzureBundle) TenantText(o Options) string {
	t := &text{colour: o.Colour}
	say := func(status, list, whole, others string) {
		switch status {
		case listRefused:
			t.line(t.paint(spans(Span{Text: list + " was refused, so "}, Span{Text: whole + " is not known", Mark: "unknown"}, Span{Text: "."})))
		case listPartial:
			t.line(t.paint(spans(Span{Text: list + " was read in part, so "}, Span{Text: others + " is not known", Mark: "unknown"}, Span{Text: "."})))
		}
	}
	const signIn = ", and who can sign in as them,"
	say(b.Applications, "The tenant's list of applications", "which applications it holds"+signIn, "which others it holds"+signIn)
	const held = ", and who can sign in as the user-assigned managed identities they hold,"
	say(b.Subscriptions.Status, "The list of subscriptions", "which subscriptions there are"+held, "which others there are"+held)
	for _, s := range b.Subscriptions.Items {
		say(s.Identities, "The list of user-assigned managed identities of the subscription "+quote(s.Name)+" ("+s.ID+")", "which it holds"+signIn, "which others it holds"+signIn)
	}
	for _, s := range b.Subscriptions.Items {
		for _, said := range s.Sentences {
			t.line(t.paint(said.Spans))
		}
	}
	if t.b.Len() == 0 {
		return ""
	}
	return t.b.String() + "\n"
}
