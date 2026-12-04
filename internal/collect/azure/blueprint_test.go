package azure

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// The tenant's agentIdentityBlueprint in these tests is app3, by its
// object ID and its appId; two agentIdentity objects were created from it.
const (
	app3AppID = "b3000000-0000-4000-8000-000000000003"
	agent1    = "ad000000-0000-4000-8000-000000000001"
	agent2    = "ad000000-0000-4000-8000-000000000002"
)

// withBlueprint scripts whole's tenant with a third application, app3,
// which Graph's list of agentIdentityBlueprint objects names, two
// agentIdentity objects created from it, and its one credential at the path
// Microsoft documents for a blueprint's.
func withBlueprint(s *stand) {
	whole(s)
	addBlueprint(s)
}

// addBlueprint scripts withBlueprint's answers over whatever s holds.
func addBlueprint(s *stand) {
	s.on(appsURI, ok(graphPage("", graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app3, app3AppID, "helper"),
		graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")))...)
	s.on(blueprintsURI, ok(graphPage("", graphBlueprint(app3, app3AppID)))...)
	s.on(agentIdentitiesURI, ok(graphPage("", graphAgentIdentity(agent2, app3AppID), graphAgentIdentity(agent1, app3AppID)))...)
	s.on(blueprintCredsURI(app3), ok(graphPage("", graphCredential(app3, "c3000000-0000-4000-8000-000000000001", "github-helper", "repo:acme/helper:ref:refs/heads/main")))...)
}

// TestTheBlueprintListsKeepTwoIDsEachAndNoOne: the lists of
// agentIdentityBlueprint and agentIdentity objects are read with $select,
// and each item keeps its two IDs and nothing else, so the display name a
// person chose, a sponsor's name and object ID, and whatever else Graph
// answers beside them never reach the bundle.
func TestTheBlueprintListsKeepTwoIDsEachAndNoOne(t *testing.T) {
	s := newStand(t)
	withBlueprint(s)
	bundle := collected(t, s)
	if want := (Blueprints{Status: StatusRead, Items: []Blueprint{{ID: app3, AppID: app3AppID}}}); !slices.Equal(bundle.Blueprints.Items, want.Items) || bundle.Blueprints.Status != want.Status {
		t.Errorf("blueprints %+v, want %+v", bundle.Blueprints, want)
	}
	want := []AgentIdentity{{ID: agent1, BlueprintID: app3AppID}, {ID: agent2, BlueprintID: app3AppID}}
	if bundle.AgentIdentities.Status != StatusRead || !slices.Equal(bundle.AgentIdentities.Items, want) {
		t.Errorf("agentIdentity objects %+v, want %+v", bundle.AgentIdentities, want)
	}
	text := encoded(t, bundle)
	for _, never := range []string{"Jane", "Quill", "jane.quill", "0c000000-0000-4000-8000-0000000000e1", "sponsors", "displayName\": \"Jane", "publisherDomain", "servicePrincipalType", "createdByAppId"} {
		if strings.Contains(text, never) {
			t.Errorf("the bundle holds %+q:\n%s", never, text)
		}
	}
	for _, member := range []string{`"agent_identity_blueprints": {`, `"agent_identities": {`, `"agentIdentityBlueprintId": "` + app3AppID + `"`} {
		if !strings.Contains(text, member) {
			t.Errorf("the bundle does not write %s:\n%s", member, text)
		}
	}
	// the two lists stand between the applications and the subscriptions
	if a, b, c, d := strings.Index(text, `"applications"`), strings.Index(text, `"agent_identity_blueprints"`), strings.Index(text, `"agent_identities"`), strings.Index(text, `"subscriptions"`); !(a < b && b < c && c < d) {
		t.Errorf("the members are not in their order:\n%s", text)
	}
}

// TestABlueprintsCredentialsAreAskedWhereABlueprintsAre: an application is
// known to be an agentIdentityBlueprint when Graph's list of them, whole or
// in part, names its object ID or its appId, when Graph wrote that type
// on it, or when an agentIdentity Graph listed names its appId as its
// blueprint's, each in any ASCII case; its credentials are then asked at the path
// Microsoft documents for a blueprint's. Every other application's are
// asked at an application's path, one not known to be a blueprint among
// them. The stand answers only the path each case expects, and fails the
// test for any other request.
func TestABlueprintsCredentialsAreAskedWhereABlueprintsAre(t *testing.T) {
	refused := reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
	helper := graphApp(app3, app3AppID, "helper")
	tagged := func(tag string) string {
		return `{"@odata.type":"` + tag + `","id":"` + app3 + `","appId":"` + app3AppID + `","displayName":"helper","signInAudience":"AzureADMyOrg"}`
	}
	for _, c := range []struct {
		why       string
		app       string
		list      []reply
		blueprint bool
	}{
		{"named by the list by its object ID", helper, ok(graphPage("", graphBlueprint(app3, "b9000000-0000-4000-8000-000000000009"))), true},
		{"named by the list by its appId", helper, ok(graphPage("", graphBlueprint("a9000000-0000-4000-8000-000000000009", app3AppID))), true},
		{"named by the list in another ASCII case", helper, ok(graphPage("", graphBlueprint(strings.ToUpper(app3), strings.ToUpper(app3AppID)))), true},
		{"named by a list read in part", helper, []reply{{status: 200, body: graphPage("BASE"+blueprintsURI+"&$skiptoken=2", graphBlueprint(app3, app3AppID))}}, true},
		{"typed so, the list refused", tagged("#microsoft.graph.agentIdentityBlueprint"), []reply{refused}, true},
		{"named by an agentIdentity, the list refused", "IDENTITY", []reply{refused}, true},
		{"named by an agentIdentity in another ASCII case, the list read whole", "IDENTITY-UPPER", ok(graphPage("")), true},
		{"typed so in another ASCII case, the list read whole", tagged("#Microsoft.Graph.AgentIdentityBlueprint"), ok(graphPage("")), true},
		{"not named by the list read whole", helper, ok(graphPage("", graphBlueprint("a9000000-0000-4000-8000-000000000009", "b9000000-0000-4000-8000-000000000009"))), false},
		{"not known, the list refused", helper, []reply{refused}, false},
		{"not known, the list read in part", helper, []reply{{status: 200, body: graphPage("BASE" + blueprintsURI + "&$skiptoken=2")}}, false},
		{"typed as an application", tagged("#microsoft.graph.application"), ok(graphPage("")), false},
		{"typed with something that is no string", `{"@odata.type":7,"id":"` + app3 + `","appId":"` + app3AppID + `","displayName":"helper","signInAudience":"AzureADMyOrg"}`, []reply{refused}, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			app := c.app
			switch app {
			case "IDENTITY", "IDENTITY-UPPER":
				// an agentIdentity listed names app3's appId as its
				// blueprint's
				blueprintAppID := app3AppID
				if app == "IDENTITY-UPPER" {
					blueprintAppID = strings.ToUpper(app3AppID)
				}
				s.on(agentIdentitiesURI, ok(graphPage("", graphAgentIdentity(agent1, blueprintAppID)))...)
				app = helper
			}
			s.on(appsURI, ok(graphPage("", graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy"), graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), app))...)
			list := slices.Clone(c.list)
			for i := range list {
				list[i].body = strings.ReplaceAll(list[i].body, "BASE", s.base)
			}
			s.on(blueprintsURI, list...)
			s.on(blueprintsURI+"&$skiptoken=2", refused)
			credential := graphCredential(app3, "c3000000-0000-4000-8000-000000000001", "github-helper", "repo:acme/helper:ref:refs/heads/main")
			path, call := appCredsURI(app3), callApplicationCredentials
			if c.blueprint {
				path, call = blueprintCredsURI(app3), callBlueprintCredentials
			}
			s.on(path, ok(graphPage("", credential))...)
			var said bytes.Buffer
			r := reader(s, &tokens{}, nil)
			r.Explain = &said
			bundle, err := r.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if n := s.count(path); n != 1 {
				t.Errorf("asked %s %d times", path, n)
			}
			helper := bundle.Applications.Items[2]
			if helper.ID != app3 || helper.Credentials.Status != StatusRead || len(helper.Credentials.Items) != 1 || helper.Credentials.ReadAt != ReadAtGraphBeta {
				t.Errorf("the application's credentials are %+v", helper.Credentials)
			}
			if !strings.Contains(said.String(), "cloudarq-collect: calling "+call+": the federated identity credentials of ") {
				t.Errorf("--explain does not name %s:\n%s", call, said.String())
			}
			// the two other applications, neither of them a blueprint
			// whatever the list says, are asked where an application's are
			for _, other := range []string{app1, app2} {
				if s.count(appCredsURI(other)) != 1 || s.count(blueprintCredsURI(other)) != 0 {
					t.Errorf("the application %s was asked at the wrong path", other)
				}
			}
		})
	}
}

// A refusal on a blueprint's path is that door's refusal, named by the
// call it was refused, and the credentials are never asked again at an
// application's path: the stand fails the test for any request it was not
// scripted, so a second asking would fail it.
func TestABlueprintsRefusalIsItsDoorsAndNoOtherPathIsAsked(t *testing.T) {
	s := newStand(t)
	withBlueprint(s)
	s.on(blueprintCredsURI(app3), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
	bundle := collected(t, s)
	want := []Refused{{Call: callBlueprintCredentials, On: app3, Code: "Authorization_RequestDenied", Message: "Insufficient privileges to complete the operation."}}
	if !slices.Equal(bundle.Refused, want) {
		t.Errorf("refused %+v, want %+v", bundle.Refused, want)
	}
	if c := bundle.Applications.Items[2].Credentials; c.Status != StatusRefused || len(c.Items) != 0 {
		t.Errorf("the blueprint's credentials are %+v", c)
	}
	if n := s.count(appCredsURI(app3)); n != 0 {
		t.Errorf("the blueprint's credentials were asked at an application's path %d times", n)
	}
}

// TestAnApplicationKeepsTheTypeGraphWroteOnIt: Graph's @odata.type is kept
// on an application when it is a string, whatever it says, and left out
// otherwise; an application Graph wrote none on is written as it always
// was, with no member for it.
func TestAnApplicationKeepsTheTypeGraphWroteOnIt(t *testing.T) {
	for _, c := range []struct{ why, member, kept string }{
		{"a blueprint's type", `"@odata.type":"#microsoft.graph.agentIdentityBlueprint",`, "#microsoft.graph.agentIdentityBlueprint"},
		{"another type", `"@odata.type":"#microsoft.graph.application",`, "#microsoft.graph.application"},
		{"a number", `"@odata.type":7,`, ""},
		{"an object", `"@odata.type":{"type":"#microsoft.graph.agentIdentityBlueprint"},`, ""},
		{"null", `"@odata.type":null,`, ""},
		{"none", ``, ""},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			whole(s)
			s.on(appsURI, ok(graphPage("", `{`+c.member+`"id":"`+app1+`","appId":"b1000000-0000-4000-8000-000000000001","displayName":"deploy","signInAudience":"AzureADMyOrg"}`))...)
			if c.kept == "#microsoft.graph.agentIdentityBlueprint" {
				s.on(blueprintCredsURI(app1), ok(graphPage(""))...)
			}
			bundle := collected(t, s)
			if got := bundle.Applications.Items[0].ODataType; got != c.kept {
				t.Errorf("kept %+q, want %+q", got, c.kept)
			}
			if bundle.Applications.Status != StatusRead || len(bundle.Limits) != 1 {
				t.Errorf("applications %s, limits %+q", bundle.Applications.Status, bundle.Limits)
			}
			text := encoded(t, bundle)
			if written := strings.Contains(text, `"@odata.type"`); written != (c.kept != "") {
				t.Errorf("the bundle writes @odata.type: %v\n%s", written, text)
			}
		})
	}
}

// An item of either list that the engine would refuse the whole bundle
// for is left out, with a line saying what Graph answered and why it is
// not kept, and the list is partial: one that is not an object of two
// string IDs, one whose IDs are not GUIDs, and one object ID answered
// twice, in any ASCII case.
func TestAnItemTheEngineWouldRefuseIsNotKeptAndItsListIsPartial(t *testing.T) {
	blueprint := graphBlueprint(app3, app3AppID)
	identity := graphAgentIdentity(agent1, app3AppID)
	blueprints := func(b Bundle) string { return b.Blueprints.Status }
	identities := func(b Bundle) string { return b.AgentIdentities.Status }
	for _, c := range []struct {
		why, uri, page, limit string
		status                func(b Bundle) string
		kept                  int
	}{
		{"a blueprint that is no object", blueprintsURI, graphPage("", blueprint, `"helper"`),
			callBlueprints + " answered 1 agentIdentityBlueprint that is not an object of string id and appId, so it is not kept", blueprints, 1},
		{"a blueprint without an appId", blueprintsURI, graphPage("", blueprint, `{"id":"a9000000-0000-4000-8000-000000000009"}`),
			callBlueprints + " answered 1 agentIdentityBlueprint that is not an object of string id and appId, so it is not kept", blueprints, 1},
		{"blueprints whose IDs are no GUIDs", blueprintsURI, graphPage("", blueprint, graphBlueprint("helper", app3AppID), graphBlueprint(app2, "helper")),
			callBlueprints + " answered 2 agentIdentityBlueprint objects whose id or appId is not a GUID, and the engine reads one only by GUIDs, so they are not kept", blueprints, 1},
		{"a blueprint answered twice", blueprintsURI, graphPage("", blueprint, graphBlueprint(strings.ToUpper(app3), app3AppID)),
			callBlueprints + " answered the agentIdentityBlueprint " + strings.ToUpper(app3) + " more than once, so one of its answers is kept and the others are not", blueprints, 1},
		{"an agentIdentity that is no object", agentIdentitiesURI, graphPage("", identity, `[]`),
			callAgentIdentities + " answered 1 agentIdentity that is not an object of string id and agentIdentityBlueprintId, so it is not kept", identities, 1},
		{"an agentIdentity whose blueprint is null", agentIdentitiesURI, graphPage("", identity, `{"id":"`+agent2+`","agentIdentityBlueprintId":null}`),
			callAgentIdentities + " answered 1 agentIdentity whose id or agentIdentityBlueprintId is not a GUID, and the engine reads one only by GUIDs, so it is not kept", identities, 1},
		{"an agentIdentity whose blueprint is no GUID", agentIdentitiesURI, graphPage("", identity, graphAgentIdentity(agent2, "helper")),
			callAgentIdentities + " answered 1 agentIdentity whose id or agentIdentityBlueprintId is not a GUID, and the engine reads one only by GUIDs, so it is not kept", identities, 1},
		{"an agentIdentity answered twice", agentIdentitiesURI, graphPage("", identity, graphAgentIdentity(agent1, "b9000000-0000-4000-8000-000000000009")),
			callAgentIdentities + " answered the agentIdentity " + agent1 + " more than once, so one of its answers is kept and the others are not", identities, 1},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withBlueprint(s)
			s.on(blueprintsURI, ok(graphPage("", blueprint))...)
			s.on(agentIdentitiesURI, ok(graphPage("", identity))...)
			s.on(c.uri, ok(c.page)...)
			bundle := collected(t, s)
			want := []string{c.limit, seenSubscriptions}
			slices.Sort(want)
			if !slices.Equal(bundle.Limits, want) || len(bundle.Refused) != 0 {
				t.Fatalf("limits\n%s\nrefused %+v", strings.Join(bundle.Limits, "\n"), bundle.Refused)
			}
			if got := c.status(bundle); got != StatusPartial {
				t.Errorf("the list an item was left out of reads %s, not %s", got, StatusPartial)
			}
			if n := len(bundle.Blueprints.Items) + len(bundle.AgentIdentities.Items); n != 1+c.kept {
				t.Errorf("kept %+v and %+v", bundle.Blueprints.Items, bundle.AgentIdentities.Items)
			}
		})
	}
}

// Each of the two lists reaches every status: read whole, refused before
// anything was answered, and answered in part, each with its line.
func TestEachBlueprintListReachesEveryStatus(t *testing.T) {
	refused := reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}
	for _, l := range []struct {
		uri, call string
		status    func(b Bundle) string
		items     func(b Bundle) int
	}{
		{blueprintsURI, callBlueprints, func(b Bundle) string { return b.Blueprints.Status }, func(b Bundle) int { return len(b.Blueprints.Items) }},
		{agentIdentitiesURI, callAgentIdentities, func(b Bundle) string { return b.AgentIdentities.Status }, func(b Bundle) int { return len(b.AgentIdentities.Items) }},
	} {
		for _, c := range []struct {
			why     string
			script  func(s *stand)
			want    string
			refused []Refused
			items   int
		}{
			{"read", func(s *stand) {}, StatusRead, nil, 2},
			{"refused", func(s *stand) { s.on(l.uri, refused) }, StatusRefused,
				[]Refused{{Call: l.call, Code: "Authorization_RequestDenied", Message: "Insufficient privileges to complete the operation."}}, 0},
			{"partial", func(s *stand) {
				first := ok(graphPage(s.base+l.uri+"&$skiptoken=2", graphBlueprint(app3, app3AppID)))
				if l.uri == agentIdentitiesURI {
					first = ok(graphPage(s.base+l.uri+"&$skiptoken=2", graphAgentIdentity(agent1, app3AppID)))
				}
				s.on(l.uri, first...)
				s.on(l.uri+"&$skiptoken=2", refused)
			}, StatusPartial, []Refused{{Call: l.call, Code: "Authorization_RequestDenied", Message: "Insufficient privileges to complete the operation."}}, 1},
		} {
			t.Run(l.call+" "+c.why, func(t *testing.T) {
				s := newStand(t)
				withBlueprint(s)
				// both items of each list, so that read whole keeps two
				s.on(blueprintsURI, ok(graphPage("", graphBlueprint(app3, app3AppID), graphBlueprint("a9000000-0000-4000-8000-000000000009", "b9000000-0000-4000-8000-000000000009")))...)
				s.on(blueprintCredsURI(app3), ok(graphPage(""))...)
				// with the blueprints refused, app3 is not known to be
				// one, and its credentials are asked where an
				// application's are
				s.on(appCredsURI(app3), ok(graphPage(""))...)
				c.script(s)
				bundle := collected(t, s)
				if got := l.status(bundle); got != c.want {
					t.Errorf("status %s, want %s", got, c.want)
				}
				if got := l.items(bundle); got != c.items {
					t.Errorf("%d items kept, want %d", got, c.items)
				}
				if !slices.Equal(bundle.Refused, c.refused) {
					t.Errorf("refused %+v, want %+v", bundle.Refused, c.refused)
				}
			})
		}
	}
}

// TestABlueprintNotAmongTheApplicationsLeavesThemPartial: an
// agentIdentityBlueprint is an application of this tenant, so one that
// Graph's list of them names, by neither its object ID nor its appId among
// the applications Graph listed, is a door the collector never read: the
// applications are partial, and a line names it and says why. One named by
// its appId alone is answered as that application, and an applications
// list refused stays refused.
func TestABlueprintNotAmongTheApplicationsLeavesThemPartial(t *testing.T) {
	const unlisted = "a9000000-0000-4000-8000-000000000009"
	line := callApplications + " did not list the agentIdentityBlueprint " + unlisted + ", which " + callBlueprints +
		" lists among this tenant's agentIdentityBlueprint objects, each of which is an application, so its federated identity credentials were not read"
	for _, c := range []struct {
		why       string
		blueprint string
		apps      []reply
		status    string
		limit     bool
	}{
		{"by neither ID", graphBlueprint(unlisted, "b9000000-0000-4000-8000-000000000009"), nil, StatusPartial, true},
		{"by its appId alone", graphBlueprint(unlisted, strings.ToUpper(app3AppID)), nil, StatusRead, false},
		{"by its object ID alone", graphBlueprint(strings.ToUpper(app3), "b9000000-0000-4000-8000-000000000009"), nil, StatusRead, false},
		{"with the applications refused", graphBlueprint(unlisted, "b9000000-0000-4000-8000-000000000009"),
			[]reply{{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")}}, StatusRefused, false},
	} {
		t.Run(c.why, func(t *testing.T) {
			s := newStand(t)
			withBlueprint(s)
			s.on(blueprintsURI, ok(graphPage("", graphBlueprint(app3, app3AppID), c.blueprint))...)
			if c.apps != nil {
				s.on(appsURI, c.apps...)
			}
			bundle := collected(t, s)
			if bundle.Applications.Status != c.status {
				t.Errorf("the applications are %s, want %s", bundle.Applications.Status, c.status)
			}
			if got := slices.Contains(bundle.Limits, line); got != c.limit {
				t.Errorf("the line naming %s is there: %v, want %v; limits:\n%s", unlisted, got, c.limit, strings.Join(bundle.Limits, "\n"))
			}
		})
	}
}

// A list of blueprints or of agentIdentity objects that never ends stops
// at its cap and says so: the stand answers each page with the same item
// and a link to the next.
func TestABlueprintListThatNeverEndsStopsAtItsCapAndSaysSo(t *testing.T) {
	for _, c := range []struct {
		uri, call, item, noun, id string
		status                    func(b Bundle) string
	}{
		{blueprintsURI, callBlueprints, graphBlueprint(app3, app3AppID), "agentIdentityBlueprint", app3, func(b Bundle) string { return b.Blueprints.Status }},
		{agentIdentitiesURI, callAgentIdentities, graphAgentIdentity(agent1, app3AppID), "agentIdentity", agent1, func(b Bundle) string { return b.AgentIdentities.Status }},
	} {
		t.Run(c.noun, func(t *testing.T) {
			s := newStand(t)
			withBlueprint(s)
			s.on(c.uri, ok(graphPage(s.base+c.uri, c.item))...)
			bundle := collected(t, s)
			if n := s.count(c.uri); n != 9000 {
				t.Errorf("asked %d pages, want 9000", n)
			}
			want := []string{
				c.call + " was still paging after 9000 pages; Graph gives up to 100 " + c.noun + " objects a page, and a tenant's default quota is 300,000 directory objects, so the collector stopped there",
				c.call + " answered the " + c.noun + " " + c.id + " more than once, so one of its answers is kept and the others are not",
				seenSubscriptions,
			}
			slices.Sort(want)
			if !slices.Equal(bundle.Limits, want) {
				t.Errorf("limits\n%s\nwant\n%s", strings.Join(bundle.Limits, "\n"), strings.Join(want, "\n"))
			}
			if got := c.status(bundle); got != StatusPartial {
				t.Errorf("the capped list reads %s", got)
			}
		})
	}
}

// A person whose names stand inside a call or an ID the bundle holds is
// taken out of Microsoft's words, and never out of the call and the IDs a
// limit line names: the engine reads a limit's call and IDs as the bundle
// holds them.
func TestANameInsideABlueprintListsCallOrIDLeavesThemWhole(t *testing.T) {
	s := newStand(t)
	withBlueprint(s)
	s.on(agentIdentitiesURI, ok(graphPage("", graphAgentIdentity(agent1, app3AppID), graphAgentIdentity(agent1, app3AppID)))...)
	s.on(blueprintsURI, ok(graphPage("", graphBlueprint(app3, app3AppID), graphBlueprint(app3, app3AppID)))...)
	s.on(appCredsURI(app1), reply{status: 403, body: graphError("Authorization_RequestDenied", "graph ad0 is not an owner of this application.")})
	source := &tokens{give: func(resource Resource, n int) (Token, error) {
		person := jwt(map[string]any{"aud": string(resource), "tid": tenant, "name": "graph ad0", "given_name": "graph", "family_name": "ad0"})
		return Token{AccessToken: person, Tenant: tenant, ExpiresOn: stamp.Add(time.Hour)}, nil
	}}
	bundle, err := reader(s, source, nil).Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		callAgentIdentities + " answered the agentIdentity " + agent1 + " more than once, so one of its answers is kept and the others are not",
		callBlueprints + " answered the agentIdentityBlueprint " + app3 + " more than once, so one of its answers is kept and the others are not",
	} {
		if !slices.Contains(bundle.Limits, want) {
			t.Errorf("limits\n%s\nlack\n%s", strings.Join(bundle.Limits, "\n"), want)
		}
	}
	if len(bundle.Refused) != 1 || bundle.Refused[0].Message != "(removed) is not an owner of this application." {
		t.Errorf("refused %+v", bundle.Refused)
	}
}

// TestABlueprintTenantGivesTheSameBytesInAnyOrder: the blueprint, its
// agentIdentity objects and the applications answered in any order, and
// their calls finishing in any order, give one bundle, byte for byte.
func TestABlueprintTenantGivesTheSameBytesInAnyOrder(t *testing.T) {
	var first string
	for seed := range uint64(12) {
		s := newStand(t)
		withBlueprint(s)
		random := rand.New(rand.NewPCG(seed, 3))
		apps := []string{graphApp(app2, "b2000000-0000-4000-8000-000000000002", "billing"), graphApp(app3, app3AppID, "helper"), graphApp(app1, "b1000000-0000-4000-8000-000000000001", "deploy")}
		blueprints := []string{graphBlueprint(app3, app3AppID), graphBlueprint("a9000000-0000-4000-8000-000000000009", "b9000000-0000-4000-8000-000000000009")}
		identities := []string{graphAgentIdentity(agent2, app3AppID), graphAgentIdentity(agent1, app3AppID), graphAgentIdentity("ad000000-0000-4000-8000-000000000009", "b9000000-0000-4000-8000-000000000009")}
		for _, list := range [][]string{apps, blueprints, identities} {
			random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		}
		s.on(appsURI, ok(graphPage("", apps...))...)
		s.on(blueprintsURI, ok(graphPage("", blueprints...))...)
		s.on(agentIdentitiesURI, ok(graphPage("", identities...))...)
		s.on(blueprintCredsURI(app3), reply{status: 403, body: graphError("Authorization_RequestDenied", "Insufficient privileges to complete the operation.")})
		s.jitter = rand.New(rand.NewPCG(seed, 4))
		text := encoded(t, collected(t, s))
		if seed == 0 {
			first = text
			continue
		}
		if text != first {
			t.Fatalf("seed %d gives other bytes:\n%s\nthan seed 0:\n%s", seed, text, first)
		}
	}
	for _, in := range []string{
		fmt.Sprintf(`"agent_identity_blueprints": {
    "status": "read",
    "items": [
      {
        "id": "%s",`, app3),
		fmt.Sprintf(`"id": "%s",
        "agentIdentityBlueprintId": "%s"
      },
      {
        "id": "%s",`, agent1, app3AppID, agent2),
	} {
		if !strings.Contains(first, in) {
			t.Errorf("the lists are not in the order of their IDs:\n%s", first)
		}
	}
}
