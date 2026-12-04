//go:build !tinygo

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The appIds of testBundle's two applications, and two agentIdentity
// objects' IDs.
const (
	testAppIDA  = "b1000000-0000-4000-8000-0000000000a1"
	testAppIDB  = "b2000000-0000-4000-8000-0000000000a2"
	testAgent1  = "ad000000-0000-4000-8000-0000000000d1"
	testAgent2  = "ad000000-0000-4000-8000-0000000000d2"
	testAgent3  = "ad000000-0000-4000-8000-0000000000d3"
	otherAppID  = "bf000000-0000-4000-8000-0000000000f9"
	refusalText = "Insufficient privileges to complete the operation."
)

// blueprintsListed sets the bundle's list of agentIdentityBlueprint
// objects, each item an object ID and an appId.
func blueprintsListed(status string, items ...[2]string) func(map[string]any) {
	return func(b map[string]any) {
		list := []any{}
		for _, item := range items {
			list = append(list, map[string]any{"id": item[0], "appId": item[1]})
		}
		b["agent_identity_blueprints"] = map[string]any{"status": status, "items": list}
	}
}

// agentIdentitiesListed sets the bundle's list of agentIdentity objects,
// each item an object ID and its blueprint's appId.
func agentIdentitiesListed(status string, items ...[2]string) func(map[string]any) {
	return func(b map[string]any) {
		list := []any{}
		for _, item := range items {
			list = append(list, map[string]any{"id": item[0], "agentIdentityBlueprintId": item[1]})
		}
		b["agent_identities"] = map[string]any{"status": status, "items": list}
	}
}

// notReadLine is what every application and blueprint says last of its
// reach: which of its other ways in were not read.
const notReadLine = "Not read: the passwordCredentials and keyCredentials of this application, its secrets and certificates, which are doors of their own and are not answered here, and who its owners are."

// refusedList adds the collector's refusal of one of the two lists.
func refusedList(call string) func(map[string]any) {
	return func(b map[string]any) {
		b["refused"] = append(b["refused"].([]any), map[string]any{"call": call, "on": "", "code": "Authorization_RequestDenied", "message": refusalText})
	}
}

// applyEach applies each edit in turn.
func applyEach(each ...func(map[string]any)) func(map[string]any) {
	return func(b map[string]any) {
		for _, edit := range each {
			edit(b)
		}
	}
}

// azureDoorOf is the door of the bundle whose ID is id.
func azureDoorOf(t *testing.T, b AzureBundle, id string) AzureDoor {
	t.Helper()
	for _, d := range b.Doors {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("no door %s", id)
	return AzureDoor{}
}

// reachOf is a door's reach, one sentence a line.
func reachOf(d AzureDoor) []string {
	var out []string
	for _, s := range d.Reach {
		out = append(out, s.Sentence)
	}
	return out
}

const (
	notKnownLead    = "Whether this application is an agentIdentityBlueprint was not read: "
	notKnownTail    = "; if it is, whoever can sign in as it can also obtain tokens as each agentIdentity it created."
	notKnownLine    = notKnownLead + "the list of agentIdentityBlueprint objects was not read whole, and the service principals' lines say why, once for every door" + notKnownTail
	blueprintRefusd = "Microsoft Graph's list of agentIdentityBlueprint objects was refused, as the collector was refused " + callBlueprints +
		" with Authorization_RequestDenied, \"" + refusalText + "\""
	// blueprintsWhyLead and blueprintsWhyTail frame the one sentence of the
	// service principals' that says why the list of blueprints was not read
	// whole, for every door that refers to it.
	blueprintsWhyLead = "Which applications are agentIdentityBlueprint objects was not read whole: "
	blueprintsWhyTail = "; each application not otherwise known to be one or not says so above its answer."
)

// saidOnce is how many of the service principals' sentences say why.
func saidOnce(b AzureBundle, why string) int {
	n := 0
	for _, s := range b.ServicePrincipals.Sentences {
		if strings.Contains(s.Sentence, why) {
			n++
		}
	}
	return n
}

// TestWhichApplicationsAreBlueprints holds the engine to the rule that
// says which applications are agentIdentityBlueprint objects: one is when
// the list of them, read whole or in part, names its object ID or its
// appId, when Graph wrote that type on it, or when an agentIdentity listed
// names its appId as its blueprint's, each in any ASCII case; one is known
// not to be when the list was read whole, names it by neither, no such
// type is written on it, and no agentIdentity names it; and in every other
// case whether it is one is not known, and its door says so in a line of
// its own and is answered as an application's.
func TestWhichApplicationsAreBlueprints(t *testing.T) {
	typed := func(tag string) func(map[string]any) {
		return func(b map[string]any) { firstApp(b)["@odata.type"] = tag }
	}
	const (
		blueprint = "blueprint"
		notOne    = "not one"
		notKnown  = "not known"
	)
	for _, c := range []struct {
		why  string
		edit func(map[string]any)
		want string
		says string // the line of a door not known, after its lead
	}{
		{"named by the list read whole, by its object ID", blueprintsListed("read", [2]string{testAppA, "b9000000-0000-4000-8000-0000000000a9"}), blueprint, ""},
		{"named by the list read whole, by its appId", blueprintsListed("read", [2]string{"a9000000-0000-4000-8000-0000000000a9", testAppIDA}), blueprint, ""},
		{"named in another ASCII case", blueprintsListed("read", [2]string{strings.ToUpper(testAppA), strings.ToUpper(testAppIDA)}), blueprint, ""},
		{"named by a list read in part", blueprintsListed("partial", [2]string{testAppA, testAppIDA}), blueprint, ""},
		{"typed so, the list read whole and naming none", typed("#microsoft.graph.agentIdentityBlueprint"), blueprint, ""},
		{"typed so in another ASCII case", applyEach(typed("#MICROSOFT.GRAPH.AGENTIDENTITYBLUEPRINT"), blueprintsListed("refused"), refusedList(callBlueprints)), blueprint, ""},
		{"typed so, no list in the bundle", applyEach(typed("#microsoft.graph.agentIdentityBlueprint"), func(b map[string]any) { delete(b, "agent_identity_blueprints") }), blueprint, ""},
		{"named by an agentIdentity, the list read whole and naming none", agentIdentitiesListed("read", [2]string{testAgent1, testAppIDA}), blueprint, ""},
		{"named by an agentIdentity in another ASCII case, the list refused", applyEach(blueprintsListed("refused"), refusedList(callBlueprints),
			agentIdentitiesListed("partial", [2]string{testAgent1, strings.ToUpper(testAppIDA)})), blueprint, ""},
		{"not named by the list read whole", blueprintsListed("read", [2]string{"a9000000-0000-4000-8000-0000000000a9", "b9000000-0000-4000-8000-0000000000a9"}), notOne, ""},
		{"an agentIdentity of another blueprint, the list read whole", agentIdentitiesListed("read", [2]string{testAgent1, otherAppID}), notOne, ""},
		{"an agentIdentity named by the application's object ID", agentIdentitiesListed("read", [2]string{testAgent1, testAppA}), notOne, ""},
		{"typed as another type, the list read whole", typed("#microsoft.graph.application"), notOne, ""},
		{"the list refused", applyEach(blueprintsListed("refused"), refusedList(callBlueprints)), notKnown, blueprintRefusd},
		{"the list read in part, not naming it", applyEach(blueprintsListed("partial", [2]string{"a9000000-0000-4000-8000-0000000000a9", "b9000000-0000-4000-8000-0000000000a9"}),
			func(b map[string]any) {
				b["limits"] = []any{callBlueprints + " was still paging after 9000 pages; why, so the collector stopped there"}
			}), notKnown,
			"Microsoft Graph's list of agentIdentityBlueprint objects was not read whole, as the collector says \"" + callBlueprints + " was still paging after 9000 pages; why, so the collector stopped there\""},
		{"the list read in part, the bundle saying nothing of why", blueprintsListed("partial"), notKnown,
			"Microsoft Graph's list of agentIdentityBlueprint objects was not read whole, and the bundle does not say why"},
		{"no list in the bundle", func(b map[string]any) { delete(b, "agent_identity_blueprints") }, notKnown, "this bundle holds no list of agentIdentityBlueprint objects"},
		{"no list, and a type that is not a blueprint's", applyEach(typed("#microsoft.graph.application"), func(b map[string]any) { delete(b, "agent_identity_blueprints") }), notKnown,
			"this bundle holds no list of agentIdentityBlueprint objects"},
	} {
		t.Run(c.why, func(t *testing.T) {
			b, err := ReadAzureBundle(testBundle(t, c.edit))
			if err != nil {
				t.Fatal(err)
			}
			d := azureDoorOf(t, b, testAppA)
			switch c.want {
			case blueprint:
				if d.Door != doorBlueprint || d.door() != agentIdentityBlueprint || d.AgentIdentities == nil || len(d.Reach) < 3 {
					t.Errorf("the door is %s, agentIdentity objects %+v, reach %q", d.Door, d.AgentIdentities, reachOf(d))
				}
			case notOne:
				if d.Door != doorApplication || d.AgentIdentities != nil || !slices.Equal(reachOf(d), []string{notReadLine}) {
					t.Errorf("the door is %s, agentIdentity objects %+v, reach %q", d.Door, d.AgentIdentities, reachOf(d))
				}
			case notKnown:
				// the door refers to the one sentence that says why, which
				// the service principals' sentences hold
				want := []string{notKnownLine, notReadLine}
				if d.Door != doorApplication || d.AgentIdentities != nil || !slices.Equal(reachOf(d), want) {
					t.Errorf("the door is %s, agentIdentity objects %+v, reach\n%q\nwant\n%q", d.Door, d.AgentIdentities, reachOf(d), want)
				}
				if n := saidOnce(b, blueprintsWhyLead+c.says+blueprintsWhyTail); n != 1 {
					t.Errorf("the service principals say %q %d times, want once", blueprintsWhyLead+c.says+blueprintsWhyTail, n)
				}
			}
			// the managed identity is no application, and has no reach;
			// the applications come first, a blueprint among them, each in
			// the order of its ID
			for _, other := range b.Doors {
				if other.Door == doorManagedIdentity && (other.Reach != nil || other.AgentIdentities != nil) {
					t.Errorf("the managed identity has reach %q", reachOf(other))
				}
			}
			var order []string
			for _, other := range b.Doors {
				order = append(order, other.ID)
			}
			if want := []string{testAppA, testAppB, testIdentity(testSubA, "deployer")}; !slices.Equal(order, want) {
				t.Errorf("the doors are in the order %q, not %q", order, want)
			}
		})
	}
}

// TestABlueprintsReachNamesWhatItsCredentialsOpen: a blueprint's door says
// that it is one and how the bundle says so; which agentIdentity objects of
// this tenant it created, by ID and only where Graph's list was read whole,
// none only then, and not listed, with why, otherwise; for a blueprint that
// is not single-tenant, or whose audience was not read, that it may have
// created others in other tenants, which no read here reaches; and that
// each one's agentUser account, which is not read, is opened too.
func TestABlueprintsReachNamesWhatItsCredentialsOpen(t *testing.T) {
	const (
		listed   = "This application is an agentIdentityBlueprint, as Microsoft Graph's list of them names it, "
		created  = "This application is an agentIdentityBlueprint, as Microsoft Graph's list of them names it and Microsoft Graph lists agentIdentity objects created from it, "
		typed    = "This application is an agentIdentityBlueprint, as Microsoft Graph wrote that type on it, "
		both     = "This application is an agentIdentityBlueprint, as Microsoft Graph's list of them names it and Microsoft Graph wrote that type on it, "
		all      = "This application is an agentIdentityBlueprint, as Microsoft Graph's list of them names it, Microsoft Graph wrote that type on it and Microsoft Graph lists agentIdentity objects created from it, "
		alone    = "This application is an agentIdentityBlueprint, as Microsoft Graph lists agentIdentity objects created from it, "
		obtains  = "so whoever can sign in as it can also obtain tokens as each agentIdentity it created: Microsoft says the blueprint holds the credentials it acquires their tokens with, and that they hold none of their own."
		users    = "Through each agentIdentity, its agentUser account too, where one was created, since it authenticates only with a token issued to that agentIdentity; agentUser objects are not read."
		notHere  = "The agentIdentity objects it created in this tenant are not listed: "
		multiple = ", so it may have been added to other tenants and created agentIdentity objects there, which its credentials may open too and which are never readable from this tenant."
	)
	blueprint := blueprintsListed("read", [2]string{testAppA, testAppIDA})
	typedBlueprint := func(b map[string]any) { firstApp(b)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint" }
	audience := func(value any) func(map[string]any) {
		return func(b map[string]any) {
			if value == nil {
				delete(firstApp(b), "signInAudience")
				return
			}
			firstApp(b)["signInAudience"] = value
		}
	}
	for _, c := range []struct {
		why  string
		edit func(map[string]any)
		want []string
		ids  []string
		st   string
	}{
		{"two, listed whole, one of another blueprint beside them", applyEach(blueprint,
			agentIdentitiesListed("read", [2]string{testAgent2, testAppIDA}, [2]string{testAgent3, otherAppID}, [2]string{testAgent1, strings.ToUpper(testAppIDA)})),
			[]string{created + obtains, "The 2 agentIdentity objects it created in this tenant, of those Microsoft Graph listed, are " + testAgent1 + " and " + testAgent2 + ".", users},
			[]string{testAgent1, testAgent2}, "read"},
		{"three, listed whole, the type written too", applyEach(blueprint, typedBlueprint,
			agentIdentitiesListed("read", [2]string{testAgent3, testAppIDA}, [2]string{testAgent2, testAppIDA}, [2]string{testAgent1, testAppIDA})),
			[]string{all + obtains, "The 3 agentIdentity objects it created in this tenant, of those Microsoft Graph listed, are " + testAgent1 + ", " + testAgent2 + " and " + testAgent3 + ".", users},
			[]string{testAgent1, testAgent2, testAgent3}, "read"},
		{"one, listed whole, the list of blueprints refused", applyEach(blueprintsListed("refused"), refusedList(callBlueprints), agentIdentitiesListed("read", [2]string{testAgent1, testAppIDA})),
			[]string{alone + obtains, "The one agentIdentity it created in this tenant, of those Microsoft Graph listed, is " + testAgent1 + ".", users},
			[]string{testAgent1}, "read"},
		{"none, listed whole", applyEach(blueprint, agentIdentitiesListed("read", [2]string{testAgent3, otherAppID})),
			[]string{listed + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", users},
			[]string{}, "read"},
		{"the list refused", applyEach(blueprint, agentIdentitiesListed("refused"), refusedList(callAgentIdentities)),
			[]string{listed + obtains, notHere + "Microsoft Graph's list of agentIdentity objects was refused, as the collector was refused " + callAgentIdentities +
				" with Authorization_RequestDenied, \"" + refusalText + "\".", users},
			[]string{}, "refused"},
		{"the list read in part, one named", applyEach(blueprint, agentIdentitiesListed("partial", [2]string{testAgent1, testAppIDA}), func(b map[string]any) {
			b["limits"] = []any{callAgentIdentities + " named its next page at another path than the list's own, so the collector did not follow it and the list is partial"}
		}),
			[]string{created + obtains, notHere + "Microsoft Graph's list of agentIdentity objects was not read whole, as the collector says \"" + callAgentIdentities +
				" named its next page at another path than the list's own, so the collector did not follow it and the list is partial\".", users},
			[]string{}, "partial"},
		{"no list in the bundle", applyEach(blueprint, func(b map[string]any) { delete(b, "agent_identities") }),
			[]string{listed + obtains, notHere + "this bundle holds no list of agentIdentity objects.", users},
			[]string{}, "absent"},
		{"known by its type alone", applyEach(func(b map[string]any) { firstApp(b)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint" }),
			[]string{typed + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", users},
			[]string{}, "read"},
		{"known by both", applyEach(blueprint, func(b map[string]any) { firstApp(b)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint" }),
			[]string{both + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", users},
			[]string{}, "read"},
		{"multitenant", applyEach(blueprint, audience("AzureADMultipleOrgs")),
			[]string{listed + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", "Its signInAudience is AzureADMultipleOrgs, not AzureADMyOrg" + multiple, users},
			[]string{}, "read"},
		{"single tenant spelt in another case", applyEach(blueprint, audience("azureadmyorg")),
			[]string{listed + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", "Its signInAudience is azureadmyorg, not AzureADMyOrg" + multiple, users},
			[]string{}, "read"},
		{"both lists refused, each said of its own", applyEach(typedBlueprint, blueprintsListed("refused"), agentIdentitiesListed("refused"), refusedList(callBlueprints), refusedList(callAgentIdentities)),
			[]string{typed + obtains, notHere + "Microsoft Graph's list of agentIdentity objects was refused, as the collector was refused " + callAgentIdentities +
				" with Authorization_RequestDenied, \"" + refusalText + "\".", users},
			[]string{}, "refused"},
		{"both lists read in part, each with its own limit", applyEach(typedBlueprint, blueprintsListed("partial"), agentIdentitiesListed("partial"), func(b map[string]any) {
			b["limits"] = []any{callAgentIdentities + " was still paging after 9000 pages; why, so the collector stopped there",
				callBlueprints + " was still paging after 9000 pages; why, so the collector stopped there",
				"GET management.azure.com/subscriptions lists only the subscriptions this sign-in has been granted access to"}
			b["subscriptions"].(map[string]any)["status"] = "partial"
		}),
			[]string{typed + obtains, notHere + "Microsoft Graph's list of agentIdentity objects was not read whole, as the collector says \"" + callAgentIdentities +
				" was still paging after 9000 pages; why, so the collector stopped there\".", users},
			[]string{}, "partial"},
		{"an audience not read", applyEach(blueprint, audience(nil)),
			[]string{listed + obtains, "Of the agentIdentity objects Microsoft Graph listed, it created none in this tenant.", "Its signInAudience was not read" + multiple, users},
			[]string{}, "read"},
	} {
		t.Run(c.why, func(t *testing.T) {
			raw := testBundle(t, c.edit)
			b, err := ReadAzureBundle(raw)
			if err != nil {
				t.Fatal(err)
			}
			d := azureDoorOf(t, b, testAppA)
			// Where the list of agentIdentity objects was not read whole,
			// the door refers to the one sentence of the service
			// principals' that says why, and that sentence says it.
			want := append(slices.Clone(c.want), notReadLine)
			for i, line := range want {
				if why, ok := strings.CutPrefix(line, notHere); ok {
					want[i] = notHere + "the list of agentIdentity objects was not read whole, and the service principals' lines say why, once for every door."
					if n := saidOnce(b, ": "+strings.TrimSuffix(why, ".")+"; "); n != 1 {
						t.Errorf("the service principals say %q %d times, want once", why, n)
					}
				}
			}
			if got := reachOf(d); !slices.Equal(got, want) {
				t.Errorf("reach\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if d.AgentIdentities == nil || d.AgentIdentities.Status != c.st || !slices.Equal(d.AgentIdentities.IDs, c.ids) {
				t.Errorf("agentIdentity objects %+v, want %s %q", d.AgentIdentities, c.st, c.ids)
			}
			// the other application, which no list names, is known not to
			// be a blueprint wherever the list of them was read whole, and
			// is said not to be known otherwise, in the words of that list
			// alone
			other := azureDoorOf(t, b, testAppB)
			switch reach := strings.Join(reachOf(other), "\n"); {
			case other.Door != doorApplication:
				t.Errorf("the other application is %s", other.Door)
			case b.blueprints.whole() && reach != notReadLine:
				t.Errorf("the other application has reach %q", reach)
			case !b.blueprints.whole() && reach != notKnownLine+"\n"+notReadLine:
				t.Errorf("the other application's line is %q", reach)
			}
			// and the one sentence it refers to says why in the words of
			// the list of blueprints alone
			var why []string
			for _, s := range b.ServicePrincipals.Sentences {
				if strings.HasPrefix(s.Sentence, blueprintsWhyLead) {
					why = append(why, s.Sentence)
				}
			}
			switch {
			case b.blueprints.whole() && len(why) != 0:
				t.Errorf("the list of blueprints was read whole, and the service principals say %q", why)
			case !b.blueprints.whole() && (len(why) != 1 || !strings.HasPrefix(why[0], blueprintsWhyLead+"Microsoft Graph's list of agentIdentityBlueprint objects") ||
				strings.Contains(why[0], callAgentIdentities) || strings.Contains(why[0], "management.azure.com")):
				t.Errorf("the service principals say %q of the list of blueprints", why)
			}
			findings := AzureFindings(raw, nil, "e")
			for _, want := range []string{
				`{"door":"agent-identity-blueprint","id":"` + testAppA + `","name":"deploy","appId":"` + testAppIDA + `"`,
				`"agent_identities":{"status":"` + c.st + `","ids":[`,
				`]},"reach":[{"sentence":`,
			} {
				if !bytes.Contains(findings, []byte(want)) {
					t.Errorf("the findings do not write %s:\n%s", want, findings)
				}
			}
		})
	}
}

// TestABlueprintIsLetInAsAnApplicationIs: the blueprint's door is answered
// from the same credentials by the same rules as an application's, grant
// for grant, ring for ring and fix for fix: being a blueprint moves no one
// in or out, and changes the door's words alone. Over every door of the
// corpus, each answered once as an application and once as a blueprint,
// with no owner and with one declared.
func TestABlueprintIsLetInAsAnApplicationIs(t *testing.T) {
	compared := 0
	for name, raw := range azureBundleCases(t) {
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, d := range b.Doors {
			// a managed identity is not an application, and a vendor's
			// application is not this tenant's
			if d.Door == doorManagedIdentity || d.Door == doorVendor {
				continue
			}
			for _, owners := range [][]byte{nil, []byte("github:acme\n")} {
				asApplication, asBlueprint := d, d
				asApplication.Door, asBlueprint.Door = doorApplication, doorBlueprint
				app, bp := asApplication.Answer(owners), asBlueprint.Answer(owners)
				if app.Error != bp.Error || len(app.Grants) != len(bp.Grants) || len(app.Rings) != len(bp.Rings) {
					t.Fatalf("%s: %s answers otherwise as a blueprint: %+v\n%+v", name, d.ID, app, bp)
				}
				for i := range app.Grants {
					x, y := app.Grants[i], bp.Grants[i]
					if x.Admits != y.Admits || x.Exact != y.Exact || x.Top != y.Top || x.Empty != y.Empty ||
						!slices.Equal(x.Placement, y.Placement) || x.PlacementState != y.PlacementState || len(x.Populations) != len(y.Populations) {
						t.Errorf("%s: grant %d of %s is placed otherwise as a blueprint's", name, i+1, d.ID)
						continue
					}
					for j := range x.Populations {
						if x.Populations[j].Way.Fix.Status != y.Populations[j].Way.Fix.Status {
							t.Errorf("%s: the fix of grant %d of %s is %s as an application's and %s as a blueprint's", name, i+1, d.ID, x.Populations[j].Way.Fix.Status, y.Populations[j].Way.Fix.Status)
						}
					}
				}
				for i := range app.Rings {
					x, y := app.Rings[i], bp.Rings[i]
					if x.Place != y.Place || x.State != y.State || !slices.Equal(x.GrantNumbers, y.GrantNumbers) ||
						strings.ReplaceAll(x.Sentence, "sign in as this application", "sign in as this blueprint") != y.Sentence {
						t.Errorf("%s: the ring %s of %s is %+v as an application's and %+v as a blueprint's", name, x.Place, d.ID, x, y)
					}
				}
				if app.Headline != nil && strings.ReplaceAll(app.Headline.Sentence, "sign in as this application", "sign in as this blueprint") != bp.Headline.Sentence {
					t.Errorf("%s: the headline of %s is %q as an application's and %q as a blueprint's", name, d.ID, app.Headline.Sentence, bp.Headline.Sentence)
				}
				compared++
			}
		}
	}
	if compared < 30 {
		t.Fatalf("%d answers compared; the corpus holds more applications than that", compared)
	}
	t.Logf("%d answers of applications compared with the same doors answered as blueprints", compared)
}

// TestABlueprintsReachIsSaidAlikeInTextAndJSON: the text the command prints
// of a door's reach is its sentences' spans, one line each, in the colours
// their marks earn, and the findings write the same spans; each sentence is
// its spans' text, and no line of it holds a control character.
func TestABlueprintsReachIsSaidAlikeInTextAndJSON(t *testing.T) {
	reached := 0
	for name, raw := range azureBundleCases(t) {
		b, err := ReadAzureBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		var findings struct {
			Doors []struct {
				ID    string     `json:"id"`
				Reach []Sentence `json:"reach"`
			} `json:"doors"`
		}
		if err := json.Unmarshal(AzureFindings(raw, nil, "e"), &findings); err != nil {
			t.Fatal(err)
		}
		for i, d := range b.Doors {
			if findings.Doors[i].ID != d.ID || len(findings.Doors[i].Reach) != len(d.Reach) {
				t.Fatalf("%s: door %d of the findings is %s with %d sentences of reach, read %s with %d", name, i, findings.Doors[i].ID, len(findings.Doors[i].Reach), d.ID, len(d.Reach))
			}
			var plainLines []string
			for k, s := range d.Reach {
				if s.Sentence != plain(s.Spans) || !slices.Equal(findings.Doors[i].Reach[k].Spans, s.Spans) || findings.Doors[i].Reach[k].Sentence != s.Sentence {
					t.Errorf("%s: sentence %d of %s's reach is said otherwise in the findings", name, k, d.ID)
				}
				plainLines = append(plainLines, s.Sentence)
				reached++
			}
			want := ""
			if len(plainLines) > 0 {
				want = strings.Join(plainLines, "\n") + "\n\n"
			}
			if got := d.ReachText(Options{}); got != want {
				t.Errorf("%s: the text of %s's reach is\n%q\nnot\n%q", name, d.ID, got, want)
			}
			coloured := d.ReachText(Options{Colour: true})
			if stripped := strings.NewReplacer(sgrExact, "", sgrBeyond, "", sgrUnknown, "", sgrOff, "").Replace(coloured); stripped != want {
				t.Errorf("%s: the coloured text of %s's reach says other words:\n%q", name, d.ID, coloured)
			}
			if len(d.Reach) > 0 && !strings.Contains(coloured, sgrUnknown) {
				t.Errorf("%s: what is not read in %s's reach is not marked:\n%q", name, d.ID, coloured)
			}
		}
	}
	if reached == 0 {
		t.Fatal("no door of the corpus has any reach, so nothing was compared")
	}
	t.Logf("%d sentences of reach compared", reached)
}

// A refusal's message quoted in a door's reach is read through the strip,
// as every refusal of the bundle is: a person it names is never said.
func TestAPersonABlueprintListsRefusalNamesIsNeverSaid(t *testing.T) {
	raw := testBundle(t, applyEach(blueprintsListed("refused"), agentIdentitiesListed("refused"), func(b map[string]any) {
		b["refused"] = []any{
			map[string]any{"call": callBlueprints, "on": "", "code": "Authorization_RequestDenied",
				"message": "The client 'alice@contoso.com' with object id 'd2000000-0000-4000-8000-0000000000d2' does not have authorization."},
			map[string]any{"call": callAgentIdentities, "on": "", "code": "Authorization_RequestDenied", "message": "bob_contoso.com#EXT#@contoso.onmicrosoft.com may not list them."},
		}
		firstApp(b)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint"
	}))
	b, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	said := string(AzureFindings(raw, nil, "e"))
	for _, d := range b.Doors {
		said += d.ReachText(Options{})
	}
	for _, person := range []string{"alice", "contoso.com", "d2000000-0000-4000-8000-0000000000d2", "bob_"} {
		if strings.Contains(said, person) {
			t.Errorf("the findings or the reach say %q:\n%s", person, said)
		}
	}
	for _, line := range []string{
		"The client (removed) with object id '(removed)' does not have authorization.",
		"(removed) may not list them.",
	} {
		if !strings.Contains(said, line) {
			t.Errorf("the refusal %q is not said without the person:\n%s", line, said)
		}
	}
}

// A list's why is said in the words of at most eight refusals and limits,
// each cut to 1,024 bytes, pointing to the findings' own refused and
// limits for the rest, which hold every one in full once; the list of
// blueprints is the tenant's, so its why is said once, among the service
// principals' sentences, and each of 200 doors not known to be a
// blueprint refers to it: the findings grow with the doors, never with the
// doors times the line.
func TestADoorsWhyIsBoundedAndTheFindingsHoldItWhole(t *testing.T) {
	const marker = "end-of-the-long-line"
	long := callBlueprints + " " + strings.Repeat("é", 32*1024) + marker
	raw := testBundle(t, applyEach(blueprintsListed("partial"), func(b map[string]any) {
		apps := []any{}
		for i := range 200 {
			apps = append(apps, map[string]any{"id": fmt.Sprintf("a1000000-0000-4000-8000-%012d", i), "appId": fmt.Sprintf("b1000000-0000-4000-8000-%012d", i),
				"displayName": "deploy", "signInAudience": "AzureADMyOrg", "credentials": credentialsOf("read", "graph/beta")})
		}
		b["applications"].(map[string]any)["items"] = apps
		b["limits"] = []any{long}
	}))
	findings := AzureFindings(raw, nil, "e")
	if n := bytes.Count(findings, []byte(marker)); n != 1 {
		t.Errorf("the findings hold the long line's end %d times, want once, in limits", n)
	}
	if len(findings) > 4*len(raw)+200*4096 {
		t.Errorf("a bundle of %d bytes gives %d bytes of findings", len(raw), len(findings))
	}
	b, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range b.Doors {
		if d.Door == doorApplication && !slices.Equal(reachOf(d), []string{notKnownLine, notReadLine}) {
			t.Fatalf("the door %s reads %q", d.ID, reachOf(d))
		}
	}
	whyOf := func(b AzureBundle) string {
		var said []string
		for _, s := range b.ServicePrincipals.Sentences {
			if strings.HasPrefix(s.Sentence, blueprintsWhyLead) {
				said = append(said, s.Sentence)
			}
		}
		if len(said) != 1 {
			t.Fatalf("the service principals say why the list of blueprints was not read whole %d times, want once", len(said))
		}
		return said[0]
	}
	reach := whyOf(b)
	// the call and its space, then as many two-byte runes as fit in 1,024 bytes
	cut := callBlueprints + " " + strings.Repeat("é", (1024-len(callBlueprints)-1)/2)
	if !strings.Contains(reach, `"`+cut+`" (cut at 1,024 bytes, and whole in the findings' refused and limits)`) {
		t.Errorf("the door's why is not the line cut at 1,024 bytes:\n%.2000s", reach)
	}

	nine := testBundle(t, applyEach(blueprintsListed("partial"), func(b map[string]any) {
		var limits []any
		for i := range 9 {
			limits = append(limits, fmt.Sprintf("%s limit %d", callBlueprints, i))
		}
		b["limits"] = limits
	}))
	b, err = ReadAzureBundle(nine)
	if err != nil {
		t.Fatal(err)
	}
	reach = whyOf(b)
	if !strings.Contains(reach, `the collector says "`+callBlueprints+` limit 7", and 1 more, each in full in the findings' refused and limits;`) || strings.Contains(reach, "limit 8") {
		t.Errorf("a door with nine reasons reads:\n%s", reach)
	}
	refusals := testBundle(t, applyEach(blueprintsListed("partial"), func(b map[string]any) {
		var refused []any
		for i := range 9 {
			refused = append(refused, map[string]any{"call": callBlueprints, "on": "", "code": "Authorization_RequestDenied", "message": fmt.Sprintf("denied %d", i)})
		}
		b["refused"] = refused
		b["limits"] = []any{callBlueprints + " limit"}
	}))
	b, err = ReadAzureBundle(refusals)
	if err != nil {
		t.Fatal(err)
	}
	reach = whyOf(b)
	if !strings.Contains(reach, `"denied 7", and 2 more, each in full in the findings' refused and limits;`) || strings.Contains(reach, "denied 8") || strings.Contains(reach, " limit\"") {
		t.Errorf("a door with nine refusals and a limit reads:\n%s", reach)
	}
}

// TestAListsWhyIsSaidOnceForEveryApplicationDoor: the lists of
// agentIdentityBlueprint and agentIdentity objects are the tenant's, and
// every application door that needs one read whole refers to it when it
// was not: 200 blueprints beside a refused list of agentIdentity objects,
// and 200 applications beside a refused list of blueprints, each refusal's
// message carrying a marker. The findings say each list's why in one
// sentence, among the service principals', and every door refers to it,
// so what they say grows with the doors, never with the doors times the
// why; and where no door refers to it, as beside 200 blueprints known by
// their type, they do not say it.
func TestAListsWhyIsSaidOnceForEveryApplicationDoor(t *testing.T) {
	const marker = "marker-of-the-refusal"
	apps := func(b map[string]any) {
		var items []any
		for i := range 200 {
			items = append(items, map[string]any{"id": fmt.Sprintf("a1000000-0000-4000-8000-%012d", i), "appId": fmt.Sprintf("b1000000-0000-4000-8000-%012d", i),
				"displayName": "deploy", "signInAudience": "AzureADMyOrg", "credentials": credentialsOf("read", "graph/beta")})
		}
		b["applications"].(map[string]any)["items"] = items
	}
	refused := func(call string) func(map[string]any) {
		return func(b map[string]any) {
			b["refused"] = []any{map[string]any{"call": call, "on": "", "code": "Authorization_RequestDenied", "message": "denied: " + marker}}
		}
	}
	everyBlueprint := func(b map[string]any) {
		var items []any
		for i := range 200 {
			items = append(items, map[string]any{"id": fmt.Sprintf("a1000000-0000-4000-8000-%012d", i), "appId": fmt.Sprintf("b1000000-0000-4000-8000-%012d", i)})
		}
		b["agent_identity_blueprints"] = map[string]any{"status": "read", "items": items}
	}
	everyTyped := func(b map[string]any) {
		for _, app := range b["applications"].(map[string]any)["items"].([]any) {
			app.(map[string]any)["@odata.type"] = "#microsoft.graph.agentIdentityBlueprint"
		}
	}
	for _, c := range []struct {
		name            string
		edit            func(map[string]any)
		door            string
		said, referring int
	}{
		{"the list of agentIdentity objects refused beside 200 blueprints", applyEach(apps, everyBlueprint, agentIdentitiesListed("refused"), refused(callAgentIdentities)), doorBlueprint, 1, 200},
		{"the list of blueprints refused beside 200 applications", applyEach(apps, blueprintsListed("refused"), refused(callBlueprints)), doorApplication, 1, 200},
		{"the list of blueprints refused beside 200 blueprints known by their type", applyEach(apps, everyTyped, blueprintsListed("refused"), refused(callBlueprints)), doorBlueprint, 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			b, err := ReadAzureBundle(testBundle(t, c.edit))
			if err != nil {
				t.Fatal(err)
			}
			said, referring := 0, 0
			for _, d := range b.Doors {
				for _, s := range d.Reach {
					if strings.Contains(s.Sentence, marker) {
						said++
					}
					if strings.Contains(s.Sentence, "the service principals' lines say why") {
						referring++
					}
				}
				if d.Door != doorManagedIdentity && d.Door != c.door {
					t.Fatalf("the door %s is a %s, not a %s", d.ID, d.Door, c.door)
				}
			}
			for _, s := range b.ServicePrincipals.Sentences {
				if strings.Contains(s.Sentence, marker) {
					said++
				}
			}
			if said != c.said || referring != c.referring {
				t.Errorf("the refusal's why is in %d sentences, want %d, and %d doors refer to it, want %d", said, c.said, referring, c.referring)
			}
		})
	}
}

// A refusal's code is Microsoft's word as its message is, and is read
// through the same strip: a person a hand-written bundle puts there is
// never said, in the findings or in any door's reach.
func TestAPersonARefusalsCodeNamesIsNeverSaid(t *testing.T) {
	raw := testBundle(t, applyEach(blueprintsListed("refused"), agentIdentitiesListed("refused"), func(b map[string]any) {
		b["refused"] = []any{
			map[string]any{"call": callBlueprints, "on": "", "code": "alice@contoso.com", "message": "denied"},
			map[string]any{"call": callAgentIdentities, "on": "", "code": "bob_contoso.com#EXT#@contoso.onmicrosoft.com", "message": "denied"},
		}
	}))
	b, err := ReadAzureBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range b.Refused {
		if r.Code != "(removed)" {
			t.Errorf("%s's code reads %+q", r.Call, r.Code)
		}
	}
	said := string(AzureFindings(raw, nil, "e"))
	for _, d := range b.Doors {
		said += d.ReachText(Options{})
	}
	for _, person := range []string{"alice", "contoso.com", "bob_"} {
		if strings.Contains(said, person) {
			t.Errorf("the findings or the reach say %q:\n%s", person, said)
		}
	}
	if !strings.Contains(said, "as the collector was refused "+callBlueprints+" with (removed), \\\"denied\\\"") {
		t.Errorf("the refusal is not said without the person:\n%s", said)
	}
}

// A bundle holding the two lists amiss is refused, as one holding its
// other lists amiss is: a status the collector does not write, items
// absent or null, items in a list refused, an ID that is no GUID, an
// object ID twice in any ASCII case, a member of the wrong type, and a type
// on an application that is not a string. A member the engine does not
// know, on a list or an item, is read past.
func TestABundleHoldingTheBlueprintListsAmissIsRefused(t *testing.T) {
	list := func(name string) func(b map[string]any) map[string]any {
		return func(b map[string]any) map[string]any { return b[name].(map[string]any) }
	}
	set := func(member string, value any, in func(map[string]any) map[string]any) func(map[string]any) {
		return func(b map[string]any) { in(b)[member] = value }
	}
	drop := func(member string, in func(map[string]any) map[string]any) func(map[string]any) {
		return func(b map[string]any) { delete(in(b), member) }
	}
	blueprints, identities := list("agent_identity_blueprints"), list("agent_identities")
	one := blueprintsListed("read", [2]string{testAppA, testAppIDA})
	oneIdentity := agentIdentitiesListed("read", [2]string{testAgent1, testAppIDA})
	for _, c := range []struct {
		name string
		edit func(map[string]any)
		says string
	}{
		{"a blueprints status the collector does not write", set("status", "done", blueprints), `this bundle's list of agentIdentityBlueprint objects says "done", which is none of read, refused and partial`},
		{"blueprints without a status", drop("status", blueprints), `this bundle's list of agentIdentityBlueprint objects says "", which is none of read, refused and partial`},
		{"blueprints without items", drop("items", blueprints), "this bundle's list of agentIdentityBlueprint objects holds no list of items"},
		{"blueprints items null", set("items", nil, blueprints), "this bundle's list of agentIdentityBlueprint objects holds no list of items"},
		{"blueprints refused and holding one", applyEach(one, set("status", "refused", blueprints)), "this bundle's list of agentIdentityBlueprint objects says refused and holds 1"},
		{"a blueprint ID that is no GUID", blueprintsListed("read", [2]string{"helper", testAppIDA}), `the agentIdentityBlueprint ID "helper" is not a GUID`},
		{"a blueprint appId that is no GUID", blueprintsListed("read", [2]string{testAppA, "helper"}), `the agentIdentityBlueprint "` + testAppA + `" has the appId "helper", which is not a GUID`},
		{"a blueprint twice", blueprintsListed("read", [2]string{testAppA, testAppIDA}, [2]string{strings.ToUpper(testAppA), testAppIDB}), `the agentIdentityBlueprint "` + strings.ToUpper(testAppA) + `" appears twice in this bundle`},
		{"a blueprint ID that is a number", set("items", []any{map[string]any{"id": 7, "appId": testAppIDA}}, blueprints), "this file is not a CloudArq bundle"},
		{"blueprints that are a list", set("agent_identity_blueprints", []any{}, func(b map[string]any) map[string]any { return b }), "this file is not a CloudArq bundle"},
		{"an identities status the collector does not write", set("status", "READ", identities), `this bundle's list of agentIdentity objects says "READ", which is none of read, refused and partial`},
		{"identities without items", drop("items", identities), "this bundle's list of agentIdentity objects holds no list of items"},
		{"identities refused and holding one", applyEach(oneIdentity, set("status", "refused", identities)), "this bundle's list of agentIdentity objects says refused and holds 1"},
		{"an agentIdentity ID that is no GUID", agentIdentitiesListed("read", [2]string{"helper", testAppIDA}), `the agentIdentity ID "helper" is not a GUID`},
		{"an agentIdentity whose blueprint is no GUID", agentIdentitiesListed("read", [2]string{testAgent1, ""}), `the agentIdentity "` + testAgent1 + `" has the agentIdentityBlueprintId "", which is not a GUID`},
		{"an agentIdentity twice", agentIdentitiesListed("read", [2]string{testAgent1, testAppIDA}, [2]string{strings.ToUpper(testAgent1), testAppIDA}), `the agentIdentity "` + strings.ToUpper(testAgent1) + `" appears twice in this bundle`},
		{"an agentIdentity's blueprint that is a list", set("items", []any{map[string]any{"id": testAgent1, "agentIdentityBlueprintId": []any{}}}, identities), "this file is not a CloudArq bundle"},
		{"a type that is no string", func(b map[string]any) { firstApp(b)["@odata.type"] = 7 }, "this file is not a CloudArq bundle"},
		{"a blueprint's credentials read at Resource Manager", applyEach(one, func(b map[string]any) { firstApp(b)["credentials"].(map[string]any)["read_at"] = "arm/2024-11-30" }),
			`the credentials of the blueprint "` + testAppA + `" say they were read at arm/2024-11-30, and the collector reads an application's at graph/beta`},
	} {
		raw := testBundle(t, c.edit)
		_, err := ReadAzureBundle(raw)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: refused with %v; want it to say %q", c.name, err, c.says)
			continue
		}
		var findings map[string]string
		if json.Unmarshal(AzureFindings(raw, nil, "e"), &findings) != nil || len(findings) != 2 || findings["error"] != err.Error() {
			t.Errorf("%s: the findings of a bundle refused are %s", c.name, AzureFindings(raw, nil, "e"))
		}
	}
	// what a newer collector may add beside its lists and on their items is
	// refused by its name, with what to do
	for member, edit := range map[string]func(map[string]any){
		"displayName": func(b map[string]any) {
			blueprints(b)["items"].([]any)[0].(map[string]any)["displayName"] = "helper"
		},
		"sponsors": func(b map[string]any) {
			identities(b)["items"].([]any)[0].(map[string]any)["sponsors"] = []any{}
		},
		"agent_users": func(b map[string]any) { b["agent_users"] = map[string]any{"status": "read", "items": []any{}} },
	} {
		_, err := ReadAzureBundle(testBundle(t, applyEach(one, oneIdentity, edit)))
		if err == nil || !strings.Contains(err.Error(), "holds the member "+strconv.Quote(member)+", which cloudarq-collect azure does not write, so this bundle is not as cloudarq-collect wrote it; if a newer cloudarq-collect wrote it, upgrade cloudarq and read it again") {
			t.Errorf("a bundle that holds %s is read with %v", member, err)
		}
	}
}

// The same lists in any order give the same findings: a blueprint's
// agentIdentity objects are written in the order of their IDs, whatever
// the order of the bundle's lists, so the findings never depend on the
// order Graph answered in.
func TestTheSameBlueprintListsGiveTheSameFindings(t *testing.T) {
	identities := [][2]string{{testAgent2, testAppIDA}, {testAgent3, testAppIDA}, {testAgent1, testAppIDA}, {"ad000000-0000-4000-8000-0000000000d9", otherAppID}}
	blueprints := [][2]string{{"a9000000-0000-4000-8000-0000000000a9", "b9000000-0000-4000-8000-0000000000a9"}, {testAppA, testAppIDA}}
	var first []byte
	for turn := range 4 {
		ids, bps := slices.Clone(identities), slices.Clone(blueprints)
		for range turn {
			ids = append(ids[1:], ids[0])
			slices.Reverse(bps)
		}
		f := AzureFindings(testBundle(t, applyEach(blueprintsListed("read", bps...), agentIdentitiesListed("read", ids...))), nil, "e")
		var doors struct {
			Doors json.RawMessage `json:"doors"`
		}
		if err := json.Unmarshal(f, &doors); err != nil {
			t.Fatal(err)
		}
		if turn == 0 {
			first = doors.Doors
			if !bytes.Contains(first, []byte(`"ids":["`+testAgent1+`","`+testAgent2+`","`+testAgent3+`"]`)) {
				t.Fatalf("the agentIdentity objects are not in the order of their IDs:\n%s", first)
			}
			continue
		}
		if !bytes.Equal(doors.Doors, first) {
			t.Fatalf("turn %d writes the doors otherwise:\n%s\n%s", turn, doors.Doors, first)
		}
	}
}
