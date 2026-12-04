//go:build !tinygo

package report

import (
	"fmt"
	"slices"
	"strconv"
)

// An agentIdentityBlueprint is an application: its type "Inherits from
// application"
// (https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprint?view=graph-rest-1.0,
// read 2026-10-10), Graph lists it among the applications, and its federated
// identity credentials are an application's. So who can sign in as it through
// them is answered exactly as an application's door is, the same credentials
// placed by the same rules in the same rings, in the words of a blueprint.
// What a blueprint's door adds is reach. Microsoft's page of the type that a
// blueprint creates says that those objects have no credentials of their own,
// that they authenticate only with federated identity credentials the
// blueprint issues, and that "The blueprint holds credentials that it uses to
// acquire tokens on behalf of" them
// (https://learn.microsoft.com/en-us/entra/agent-id/agent-identities, its
// source in MicrosoftDocs/entra-docs at
// 081ee7b2638a2302e4c7a3a0ae18dd2bd5ae75ad, lines 12, 28 and 44, read
// 2026-10-10). Whoever can sign in as the blueprint can therefore obtain
// tokens as each agentIdentity it created, and, through each, as its agentUser
// account, which "Can only authenticate by presenting a token issued to the
// associated" agentIdentity
// (https://learn.microsoft.com/en-us/entra/agent-id/agent-users, line 37 of
// its source at the same commit). The door's answer stays the blueprint's own;
// its reach is said beside it, in sentences of their own, and moves no one in
// or out of its rings.
//
// Which applications are blueprints is read from three things the collector
// writes: Graph's list of agentIdentityBlueprint objects, which "Doesn't
// return other types of application objects"
// (https://learn.microsoft.com/en-us/graph/api/agentidentityblueprint-list?view=graph-rest-1.0);
// the @odata.type Graph writes on an application in its list of applications,
// by which blueprints "are identified"
// (https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0);
// and Graph's list of agentIdentity objects, each of which names the appId of
// the blueprint it was created from in its agentIdentityBlueprintId
// (https://learn.microsoft.com/en-us/graph/api/resources/agentidentity?view=graph-rest-1.0),
// an appId no other application holds: an application's appId is "The unique
// identifier for the application" and an "Alternate key"
// (https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0).
// An application is a blueprint when any of them says so, whole or in part. It
// is known not to be one only when the list of blueprints was read whole and
// names it by neither its object ID nor its appId, it bears no such type, and
// no agentIdentity listed names it as its blueprint. In every other case, the
// list refused, read in part, or left out by a collector before the one that
// reads it, whether it is one is not known, and its door says so in a line of
// its own; its answer is an application's, as it always was.

// The calls the collector names its two lists by, as their refusals and
// limits name them; internal/collect/azure/collect.go writes them.
const (
	callBlueprints      = "GET graph.microsoft.com/v1.0/applications/microsoft.graph.agentIdentityBlueprint"
	callAgentIdentities = "GET graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity"
)

// blueprintType is the @odata.type Graph writes on an
// agentIdentityBlueprint. It is compared in any ASCII case: a type written
// in another case is read as the blueprint's, which says more of the door,
// never less.
const blueprintType = "#microsoft.graph.agentIdentityBlueprint"

// singleTenant is the signInAudience of an application that is "single
// tenant"
// (https://learn.microsoft.com/en-us/graph/api/resources/application?view=graph-rest-1.0,
// read 2026-10-10). A blueprint with any other, or none read, may have been
// added to other tenants, where the agentIdentity objects it creates are
// that tenant's: "A multitenant blueprint can be published and added to
// other tenants, where it creates tenant-local" ones
// (https://learn.microsoft.com/en-us/entra/agent-id/agent-identities, line
// 53 of its source).
const singleTenant = "AzureADMyOrg"

// listAbsent is what AzureAgentIdentities.Status says of a list the bundle
// does not hold, which a collector before the one that reads it never
// wrote: not read, and never empty.
const listAbsent = "absent"

// The bound a blueprint's door names in place of an application's.
// Microsoft says Conditional Access policies can be applied to a blueprint
// "that targets all" the objects it created
// (https://learn.microsoft.com/en-us/entra/agent-id/agent-blueprint, line
// 46 of its source in MicrosoftDocs/entra-docs at
// 081ee7b2638a2302e4c7a3a0ae18dd2bd5ae75ad), that a policy for app-only
// access targets an agentIdentity or an agentIdentityBlueprint, and that
// "When a Conditional Access policy applies, Microsoft Entra ID evaluates
// the policy requirements before it issues the token"
// (https://learn.microsoft.com/en-us/entra/identity/conditional-access/agent-id,
// lines 41 and 79 of its source at the same commit, read 2026-10-10).
// Whether the policies for workload identities,
// which an application's door names, cover a blueprint no page says, so the
// blueprint's door names the policies its own pages name instead.
const (
	blueprintConditionalAccessWords = "Conditional Access policies can target this blueprint and every agentIdentity it created, and refuse a token request before Entra issues the token, and were not read."
	blueprintConditionalAccessName  = "Conditional Access policies that target this blueprint"
)

// AzureAgentIdentities is the agentIdentity objects of this tenant an
// agentIdentityBlueprint created, as the findings write them under a
// blueprint's "agent_identities".
type AzureAgentIdentities struct {
	// Status is what the collector says of Graph's list of agentIdentity
	// objects, or absent when the bundle holds none: "status". Values:
	// read, refused, partial, absent.
	Status string
	// IDs are the object IDs of those the list names as created from the
	// blueprint, in the order of their IDs, where the list was read whole,
	// and empty otherwise; always written, so empty means none only beside
	// Status read: "ids".
	IDs []string
}

// identitiesWhy and blueprintsWhy are what a door says of why Graph's list
// of agentIdentity objects, or of agentIdentityBlueprint objects, was not
// read whole. Each list is the tenant's, so its why is the same for every
// door that needs the list, and the service principals' sentences say it
// once (unheldAgentIdentitySentence and blueprintListSentence): a door
// quoting it would make the findings grow as the doors times the why.
const (
	identitiesWhy = "the list of agentIdentity objects was not read whole, and the service principals' lines say why, once for every door"
	blueprintsWhy = "the list of agentIdentityBlueprint objects was not read whole, and the service principals' lines say why, once for every door"
)

// graphList is one of the tenant's lists the collector reads beside the
// doors: whether the bundle holds it, what the collector says of it, and
// the refusals and limits that name its call.
type graphList struct {
	present bool
	status  string
	refused []AzureRefusal
	limits  []string
}

// whole is whether the list is in the bundle and was read in full.
func (l graphList) whole() bool { return l.present && l.status == listRead }

// notWholeWords is why the list, of the objects named nouns, was not read
// whole: absent from the bundle, refused, or read in part, and the
// refusals and limits that say so.
func (l graphList) notWholeWords(nouns string) []Span {
	switch {
	case !l.present:
		return spans(Span{Text: "this bundle holds no list of " + nouns})
	case l.status == listRefused:
		return becauseOf("Microsoft Graph's list of "+nouns+" was refused", l.refused, l.limits)
	}
	return becauseOf("Microsoft Graph's list of "+nouns+" was not read whole", l.refused, l.limits)
}

// blueprintList is the list of agentIdentityBlueprint objects: every
// object ID and appId it names, folded, and each item as written.
type blueprintList struct {
	graphList
	ids   map[string]bool
	items []blueprintItem
}

// blueprintItem is one agentIdentityBlueprint the list names, as written.
type blueprintItem struct{ id, appID string }

// agentIdentityList is the list of agentIdentity objects: the object IDs
// of those created from each blueprint, by the blueprint's appId, folded,
// and each item's object ID and blueprint appId as written, in the
// bundle's order.
type agentIdentityList struct {
	graphList
	byBlueprint map[string][]string
	items       []agentIdentityItem
}

// agentIdentityItem is one agentIdentity the list names: its object ID and
// its blueprint's appId, as written.
type agentIdentityItem struct{ id, blueprintAppID string }

// readBlueprintLists reads the bundle's two lists strictly, as its other
// lists are read: a status the collector writes, items present, none held
// by a list refused, every ID a GUID and no object ID twice. A list the
// bundle leaves out, as a collector before the one that reads it does, is
// not read, and is never taken for one read empty.
func (b *AzureBundle) readBlueprintLists(c collectedAzure) error {
	b.blueprints = blueprintList{graphList: b.graphListOf(callBlueprints, c.Blueprints != nil), ids: map[string]bool{}}
	if c.Blueprints != nil {
		list := c.Blueprints
		if err := listOf("this bundle's list of agentIdentityBlueprint objects", list.Status, list.Items != nil, len(list.Items)); err != nil {
			return err
		}
		if err := b.lines.contradict("this bundle's list of agentIdentityBlueprint objects", list.Status, "", callBlueprints); err != nil {
			return err
		}
		b.blueprints.status = list.Status
		seen := map[string]bool{}
		for _, item := range list.Items {
			switch {
			case !isGUID(item.ID):
				return fmt.Errorf("the agentIdentityBlueprint ID %+q is not a GUID, and the engine reads a bundle whose every agentIdentityBlueprint ID is one", item.ID)
			case !isGUID(item.AppID):
				return fmt.Errorf("the agentIdentityBlueprint %+q has the appId %+q, which is not a GUID, and the engine reads a bundle whose every appId is one", item.ID, item.AppID)
			case seen[foldASCII(item.ID)]:
				return fmt.Errorf("the agentIdentityBlueprint %+q appears twice in this bundle", item.ID)
			}
			seen[foldASCII(item.ID)] = true
			b.blueprints.ids[foldASCII(item.ID)], b.blueprints.ids[foldASCII(item.AppID)] = true, true
			b.blueprints.items = append(b.blueprints.items, blueprintItem{id: item.ID, appID: item.AppID})
		}
	}
	b.agentIdentities = agentIdentityList{graphList: b.graphListOf(callAgentIdentities, c.AgentIdentities != nil), byBlueprint: map[string][]string{}}
	if c.AgentIdentities != nil {
		list := c.AgentIdentities
		if err := listOf("this bundle's list of agentIdentity objects", list.Status, list.Items != nil, len(list.Items)); err != nil {
			return err
		}
		if err := b.lines.contradict("this bundle's list of agentIdentity objects", list.Status, "", callAgentIdentities); err != nil {
			return err
		}
		b.agentIdentities.status = list.Status
		seen := map[string]bool{}
		for _, item := range list.Items {
			switch {
			case !isGUID(item.ID):
				return fmt.Errorf("the agentIdentity ID %+q is not a GUID, and the engine reads a bundle whose every agentIdentity ID is one", item.ID)
			case !isGUID(item.BlueprintID):
				return fmt.Errorf("the agentIdentity %+q has the agentIdentityBlueprintId %+q, which is not a GUID, and the engine reads a bundle whose every one is", item.ID, item.BlueprintID)
			case seen[foldASCII(item.ID)]:
				return fmt.Errorf("the agentIdentity %+q appears twice in this bundle", item.ID)
			}
			seen[foldASCII(item.ID)] = true
			blueprint := foldASCII(item.BlueprintID)
			b.agentIdentities.byBlueprint[blueprint] = append(b.agentIdentities.byBlueprint[blueprint], item.ID)
			b.agentIdentities.items = append(b.agentIdentities.items, agentIdentityItem{id: item.ID, blueprintAppID: item.BlueprintID})
		}
	}
	return nil
}

// graphListOf is a list the bundle holds or not, with the refusals of its call
// and the limits that open on it: the collector names a tenant-wide list's
// refusal by its call alone, with nothing in "on", and opens each of its
// limit lines on the call.
func (b *AzureBundle) graphListOf(call string, present bool) graphList {
	l := graphList{present: present}
	l.refused, l.limits = b.lines.ofList(call)
	return l
}

// blueprintOf sets what the bundle says of whether the application d is an
// agentIdentityBlueprint, typed being the @odata.type Graph wrote on it,
// nil when it wrote none: a blueprint's kind, its agentIdentity objects and
// its reach; an application not known to be one or not, the line that
// says so; and nothing for one known not to be one, which is answered as
// it always was.
func (b *AzureBundle) blueprintOf(d *AzureDoor, typed *string) {
	byType := typed != nil && equalFoldASCII(*typed, blueprintType)
	byList := b.blueprints.ids[foldASCII(d.ID)] || b.blueprints.ids[foldASCII(d.AppID)]
	byIdentities := len(b.agentIdentities.byBlueprint[foldASCII(d.AppID)]) > 0
	switch {
	case byType || byList || byIdentities:
		d.Door = doorBlueprint
		d.AgentIdentities = &AzureAgentIdentities{Status: listAbsent, IDs: []string{}}
		if l := b.agentIdentities; l.present {
			d.AgentIdentities.Status = l.status
		}
		// The IDs are a list, never null: an empty one, with the status
		// beside it, says whether none were listed or none were read.
		if b.agentIdentities.whole() {
			d.AgentIdentities.IDs = append(d.AgentIdentities.IDs, b.agentIdentities.byBlueprint[foldASCII(d.AppID)]...)
			slices.Sort(d.AgentIdentities.IDs)
		}
		d.Reach = b.blueprintReach(*d, byList, byType, byIdentities)
	case !b.blueprints.whole():
		d.Reach = []Sentence{*sentence(notKnownBlueprintWords())}
		b.blueprintsReferred = true
	}
}

// blueprintReach is what a blueprint's credentials open beside the
// blueprint itself, one sentence a line: that it is a blueprint and each
// way the bundle says so, and that its credentials open every agentIdentity it
// created; those it created in this tenant, by their IDs where Graph's list
// was read whole and as not listed, with why, otherwise; for a blueprint
// that is not single-tenant, or whose signInAudience was not read, those
// it may have created in other tenants, which no read of this one reaches;
// and each one's agentUser account, which is not read.
func (b *AzureBundle) blueprintReach(d AzureDoor, byList, byType, byIdentities bool) []Sentence {
	var how []string
	if byList {
		how = append(how, "Microsoft Graph's list of them names it")
	}
	if byType {
		how = append(how, "Microsoft Graph wrote that type on it")
	}
	if byIdentities {
		how = append(how, "Microsoft Graph lists agentIdentity objects created from it")
	}
	out := []Sentence{*sentence(spans(
		Span{Text: "This application is an "}, Span{Text: "agentIdentityBlueprint", Mark: "code"}, Span{Text: ", as " + prose(how) + ", so whoever can sign in as it can also obtain tokens as each "},
		Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."}))}
	out = append(out, *sentence(b.createdHereWords(d)))
	if d.SignInAudience != singleTenant {
		audience := spans(Span{Text: "Its "}, Span{Text: "signInAudience", Mark: "code"}, Span{Text: " was not read"})
		if d.SignInAudience != "" {
			audience = spans(Span{Text: "Its "}, Span{Text: "signInAudience", Mark: "code"}, Span{Text: " is "}, Span{Text: plainOrQuoted(d.SignInAudience), Mark: "code"}, Span{Text: ", not "}, Span{Text: singleTenant, Mark: "code"})
		}
		out = append(out, *sentence(append(audience, spans(
			Span{Text: ", so it may have been added to other tenants and created "}, Span{Text: "agentIdentity", Mark: "code"},
			Span{Text: " objects there, which its credentials may open too and which are "}, Span{Text: "never readable from this tenant", Mark: "unknown"}, Span{Text: "."})...)))
	}
	out = append(out, *sentence(spans(
		Span{Text: "Through each "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: ", its "}, Span{Text: "agentUser", Mark: "code"},
		Span{Text: " account too, where one was created, since it authenticates only with a token issued to that "}, Span{Text: "agentIdentity", Mark: "code"},
		Span{Text: "; "}, Span{Text: "agentUser objects are not read", Mark: "unknown"}, Span{Text: "."})))
	return out
}

// createdHereWords says which agentIdentity objects of this tenant the
// blueprint created: their IDs, or none, where Graph's list of them was
// read whole, and that they are not listed, where it was not, referring to
// the one sentence that says why.
func (b *AzureBundle) createdHereWords(d AzureDoor) []Span {
	if !b.agentIdentities.whole() {
		return spans(Span{Text: "The "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " objects it created in this tenant are "}, Span{Text: "not listed", Mark: "unknown"}, Span{Text: ": " + identitiesWhy + "."})
	}
	ids := d.AgentIdentities.IDs
	switch len(ids) {
	case 0:
		return spans(Span{Text: "Of the "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " objects Microsoft Graph listed, it created "}, Span{Text: "none in this tenant", Mark: "exact"}, Span{Text: "."})
	case 1:
		return spans(Span{Text: "The one "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " it created in this tenant, of those Microsoft Graph listed, is "}, Span{Text: ids[0], Mark: "code"}, Span{Text: "."})
	}
	s := spans(Span{Text: "The " + strconv.Itoa(len(ids)) + " "})
	s = append(s, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " objects it created in this tenant, of those Microsoft Graph listed, are "})
	for i, id := range ids {
		switch {
		case i == len(ids)-1:
			s = append(s, Span{Text: " and "})
		case i > 0:
			s = append(s, Span{Text: ", "})
		}
		s = append(s, Span{Text: id, Mark: "code"})
	}
	return append(s, Span{Text: "."})
}

// notKnownBlueprintWords is the line of an application not known to be an
// agentIdentityBlueprint or not: that whether it is one was not read,
// referring to the one sentence that says why, and what its credentials
// would open if it is.
func notKnownBlueprintWords() []Span {
	return spans(Span{Text: "Whether this application is an "}, Span{Text: "agentIdentityBlueprint", Mark: "code"}, Span{Text: " "}, Span{Text: "was not read", Mark: "unknown"},
		Span{Text: ": " + blueprintsWhy + "; if it is, whoever can sign in as it can also obtain tokens as each "}, Span{Text: "agentIdentity", Mark: "code"}, Span{Text: " it created."})
}

// blueprintListSentence says once why Graph's list of
// agentIdentityBlueprint objects was not read whole, for every
// application door not known to be one or not, each of which refers here.
func (b *AzureBundle) blueprintListSentence() Sentence {
	s := spans(Span{Text: "Which applications are "}, Span{Text: "agentIdentityBlueprint", Mark: "code"}, Span{Text: " objects "}, Span{Text: "was not read whole", Mark: "unknown"}, Span{Text: ": "})
	s = append(s, b.blueprints.notWholeWords("agentIdentityBlueprint objects")...)
	return *sentence(append(s, spans(Span{Text: "; each application not otherwise known to be one or not says so above its answer."})...))
}

// ReachText is what the command prints of the door's reach, above its
// answer: each sentence on a line of its own, in the colours its marks
// earn, and a blank line after them, or nothing when the door has none.
func (d AzureDoor) ReachText(o Options) string {
	if len(d.Reach) == 0 {
		return ""
	}
	t := &text{colour: o.Colour}
	for _, s := range d.Reach {
		t.line(t.paint(s.Spans))
	}
	return t.b.String() + "\n"
}
